package service

import (
	"context"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// registerMoreKeys adds key scheme translation (B0), ZMK import (BY), key
// forming from components (A4) and decimalisation table translation (LO).
func (h *HSM) registerMoreKeys() {
	h.handlers["B0"] = variantLMKOnly(h.translateScheme)
	h.handlers["BY"] = h.translateZMK
	h.handlers["A4"] = h.formKey
	h.handlers["LO"] = variantLMKOnly(h.translateDecTable)
}

// translateScheme serves B0: a key type 3H, a key (32H, 'X' + 32H or
// 'Y' + 48H; any variant scheme is accepted) and the new key scheme, which
// must be 'U' or 'T' for the key's length (26 otherwise). The key keeps its
// LMK pair and variant. Errors: 10 parity.
func (h *HSM) translateScheme(_ context.Context, r *fieldReader) (model.Response, error) {
	ktCode, err := r.readHex(3)
	if err != nil {
		return model.Response{}, err
	}
	kf, err := r.readKey(32)
	if err != nil {
		return model.Response{}, err
	}
	scheme, err := r.readN(1)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	kt, err := model.ParseKeyType(ktCode)
	if err != nil {
		return model.Response{}, err
	}
	if scheme[0] != 'U' && scheme[0] != 'T' {
		return model.Response{}, model.Errorf(model.ErrKeyScheme, "key scheme %q: only U and T are produced", scheme[0])
	}
	key, err := decryptLMK(h.lmk, kt, kf, model.ErrSourceParity)
	if err != nil {
		return model.Response{}, err
	}
	out, err := h.encodeLMK(kt, key, scheme[0])
	if err != nil {
		return model.Response{}, err
	}
	return model.Response{Data: []byte(out)}, nil
}

// translateZMK serves BY: the ZMK under which a new ZMK travels (ZMKi), the
// ZMK under the ZMKi, an optional Atalla variant, ';' + reserved '0' + key
// scheme (LMK) + KCV type, '%' + LMK ID and the '#' key block fields of A6.
// It returns the ZMK under the LMK and its 6H KCV, with the A6 rules (01 and
// the data when the ZMK's parity had to be corrected). Without a key scheme
// a variant ZMK is tagged by its length.
func (h *HSM) translateZMK(_ context.Context, r *fieldReader) (model.Response, error) {
	zf, err := r.readKey(h.zmkChars())
	if err != nil {
		return model.Response{}, err
	}
	kf, err := r.readKey(h.zmkChars())
	if err != nil {
		return model.Response{}, err
	}
	atalla := r.readAtalla()
	var scheme byte
	if r.accept(';') {
		opts, err := r.readN(3)
		if err != nil {
			return model.Response{}, err
		}
		if opts[0] != '0' || (opts[2] != '0' && opts[2] != '1') {
			return model.Response{}, inputErr("invalid reserved or KCV type field %q", opts)
		}
		if opts[1] != '0' {
			scheme = opts[1]
		}
	}
	if err := r.readLMKID(); err != nil {
		return model.Response{}, err
	}
	in, err := readImportFields(r, kf.isKeyBlock())
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if kf.isKeyBlock() && scheme == 0 && r.lmkID != VariantLMKID {
		scheme = 'S'
	}
	if kf.isKeyBlock() {
		if hdr := kf.Block; len(hdr) > 7 && !zmkUsages[hdr[5:7]] {
			return model.Response{}, model.Errorf(model.ErrKeyUsage, "key usage %s is not a ZMK", hdr[5:7])
		}
	}
	return h.finishImport(model.KeyZMK, scheme, zf, kf, atalla, in, r.lmkID)
}

// zmkUsages are the key block usages BY accepts for the ZMK.
var zmkUsages = map[string]bool{"K0": true, "K1": true, "52": true}

// formKey serves A4: the number of components 1N ('2'–'9', 03 otherwise), a
// key type 3H ('FFF' for key blocks), the key scheme (LMK), the components
// under the LMK, '%' + LMK ID and, for key blocks, '#' + key version number
// 2N + optional blocks. The key is the XOR of the components (odd parity
// forced for DES); it returns the key under the LMK and its 6H KCV.
//
// Key block components must share usage, algorithm, mode of use,
// exportability and LMK; their optional blocks are discarded. Errors: 10
// component parity, 27 components of different lengths.
func (h *HSM) formKey(_ context.Context, r *fieldReader) (model.Response, error) {
	nc, err := r.readDigits(1)
	if err != nil {
		return model.Response{}, err
	}
	n := int(nc[0] - '0')
	if n < 2 {
		return model.Response{}, model.Errorf(model.ErrInvalidComponents, "%d components; 2 to 9 are needed", n)
	}
	ktCode, err := r.readString(3)
	if err != nil {
		return model.Response{}, err
	}
	scheme, err := r.readN(1)
	if err != nil {
		return model.Response{}, err
	}
	comps := make([]keyField, n)
	for i := range comps {
		if comps[i], err = r.readKey(16); err != nil {
			return model.Response{}, err
		}
	}
	if err := r.readLMKID(); err != nil {
		return model.Response{}, err
	}
	var kvn string
	var opt []crypto.OptionalBlock
	blockFields := r.accept('#')
	if blockFields {
		if kvn, err = r.readDigits(2); err != nil {
			return model.Response{}, err
		}
		if opt, err = readOptionalBlocks(r, maxOptionalGen); err != nil {
			return model.Response{}, err
		}
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if scheme[0] == 'S' {
		if !blockFields {
			return model.Response{}, inputErr("key block fields required for key scheme S")
		}
		return h.formKeyBlock(comps, kvn, opt)
	}
	if r.lmkID != "" && r.lmkID != VariantLMKID {
		return model.Response{}, model.Errorf(model.ErrKeyScheme, "key scheme %q under key block LMK %s", scheme[0], r.lmkID)
	}
	kt, err := model.ParseKeyType(ktCode)
	if err != nil {
		return model.Response{}, err
	}
	var key []byte
	for _, c := range comps {
		k, err := decryptLMK(h.lmk, kt, c, model.ErrSourceParity)
		if err != nil {
			return model.Response{}, err
		}
		if key, err = xorComponent(key, k); err != nil {
			return model.Response{}, err
		}
	}
	key = crypto.FixParity(key)
	if (scheme[0] == '0' || scheme[0] == 'Z') && len(key) != 8 {
		return model.Response{}, model.Errorf(model.ErrKeyScheme, "key scheme %q needs a single-length key", scheme[0])
	}
	out, err := h.encodeLMK(kt, key, scheme[0])
	if err != nil {
		return model.Response{}, err
	}
	return model.Response{Data: []byte(out + kcv(key, 6))}, nil
}

// formKeyBlock combines key block components under their key block LMK.
func (h *HSM) formKeyBlock(comps []keyField, kvn string, opt []crypto.OptionalBlock) (model.Response, error) {
	var first crypto.KeyBlockHeader
	var lmk *KeyBlockLMK
	var key []byte
	for i, c := range comps {
		hdr, k, l, err := h.unwrapLMK(c)
		if err != nil {
			return model.Response{}, err
		}
		if i == 0 {
			first, lmk = hdr, l
		} else {
			switch {
			case l != lmk:
				return model.Response{}, model.Errorf(model.ErrLMKIdentifier, "components under different LMKs")
			case hdr.Usage != first.Usage:
				return model.Response{}, model.Errorf(model.ErrKeyUsage, "component key usages differ")
			case hdr.Algorithm != first.Algorithm:
				return model.Response{}, model.Errorf(model.ErrAlgorithm, "component algorithms differ")
			case hdr.ModeOfUse != first.ModeOfUse:
				return model.Response{}, model.Errorf(model.ErrModeOfUse, "component modes of use differ")
			case hdr.Exportability != first.Exportability:
				return model.Response{}, model.Errorf(model.ErrExportability, "component exportabilities differ")
			}
		}
		if hdr.Algorithm != 'A' && !crypto.IsOddParity(k) {
			return model.Response{}, model.Errorf(model.ErrSourceParity, "component %d parity error", i+1)
		}
		if key, err = xorComponent(key, k); err != nil {
			return model.Response{}, err
		}
	}
	if first.Algorithm != 'A' {
		key = crypto.FixParity(key)
	}
	first.KeyVersion, first.Optional = kvn, opt
	if err := checkHeader(first); err != nil {
		return model.Response{}, err
	}
	out, err := lmk.wrap(first, key)
	if err != nil {
		return model.Response{}, err
	}
	return model.Response{Data: []byte(out + kbKCV(first.Algorithm, key))}, nil
}

// xorComponent adds component c to key (nil for the first one); 27 if the
// lengths differ.
func xorComponent(key, c []byte) ([]byte, error) {
	if key == nil {
		return append([]byte(nil), c...), nil
	}
	if len(c) != len(key) {
		return nil, model.Errorf(model.ErrIncompatibleLength, "components of different lengths")
	}
	for i := range key {
		key[i] ^= c[i]
	}
	return key, nil
}

// translateDecTable serves LO: an encrypted decimalisation table 16H under
// the LMK in key change storage, re-encrypted under the current LMK. Errors:
// 33 no old LMK, 68 the AES key block LMK form ('L' + 32H).
func (h *HSM) translateDecTable(_ context.Context, r *fieldReader) (model.Response, error) {
	if r.peek() == 'L' {
		return model.Response{}, model.Errorf(model.ErrCommandDisabled, "AES key block LMK decimalisation tables are not supported")
	}
	enc, err := r.readHexBytes(16)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	old, err := h.oldLMK()
	if err != nil {
		return model.Response{}, err
	}
	clear, err := old.Decrypt(model.KeyDecTable, enc, crypto.SchemeZ)
	if err != nil {
		return model.Response{}, model.Wrap(model.ErrDecTable, err)
	}
	out, err := h.lmk.Encrypt(model.KeyDecTable, clear, crypto.SchemeZ)
	if err != nil {
		return model.Response{}, model.Wrap(model.ErrInternal, err)
	}
	return model.Response{Data: []byte(upperHex(out))}, nil
}
