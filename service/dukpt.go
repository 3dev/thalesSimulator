package service

import (
	"context"
	"fmt"
	"strings"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// registerDUKPT installs the DUKPT handlers: BI generates a BDK, DW and DY
// import and export one under a ZMK, and CI and G0 translate a DUKPT-encrypted
// PIN block to a ZPK. BI/DW/DY/CI use fixed layouts; the G0 layout follows
// public sources (see README.md).
func (h *HSM) registerDUKPT() {
	// BDK generation, import and export produce keys under the Variant LMK.
	h.handlers["BI"] = variantLMKOnly(h.generateBDK)
	h.handlers["DW"] = variantLMKOnly(h.importBDK)
	h.handlers["DY"] = variantLMKOnly(h.exportBDK)
	h.handlers["CI"] = h.translateDUKPT(false)
	h.handlers["G0"] = h.translateDUKPT(true)
}

// bdkKCV maps the BDK KCV type: '0'/'2' -> 8H, '1' -> 6H.
// The BDK commands have their own KCV type values, so the shared kcvDigits
// helper is not used. Any other value returns 15.
func bdkKCV(opt byte) (int, error) {
	switch opt {
	case '0', '2':
		return 8, nil
	case '1':
		return 6, nil
	}
	return 0, inputErr("invalid KCV type %q", opt)
}

// generateBDK: BI. Fields: [';' reserved scheme(LMK) reserved].
// Generates a random double-length BDK and returns it under LMK key type
// 009. An LMK scheme for another length returns 26. No KCV is returned.
func (h *HSM) generateBDK(_ context.Context, r *fieldReader) (model.Response, error) {
	opts, err := r.readOptions(3)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	n, err := schemeKeyLen(opts[1], 16)
	if err != nil {
		return model.Response{}, err
	}
	// TDES DUKPT (ANSI X9.24-1) uses a double-length BDK, and CI/G0 accept
	// nothing else, so a scheme for another length is refused here rather
	// than producing a BDK no command can use.
	if n != 16 {
		return model.Response{}, model.Errorf(model.ErrKeyScheme, "BDK must be double length")
	}
	bdk, err := newKey(n)
	if err != nil {
		return model.Response{}, err
	}
	out, err := h.encodeLMK(model.KeyBDK, bdk, opts[1])
	if err != nil {
		return model.Response{}, err
	}
	return ok(out)
}

// importBDK: DW. Fields: ZMK 32H, BDK under ZMK 32H, [Atalla], [';' reserved scheme(LMK) KCV type].
// Response: BDK under the LMK, KCV. A BDK that is not double length returns 27 and a BDK
// with bad parity 11. Without an explicit LMK scheme the output keeps the
// scheme tag of the input field (defaultTag).
func (h *HSM) importBDK(_ context.Context, r *fieldReader) (model.Response, error) {
	zf, err := r.readKey(32)
	if err != nil {
		return model.Response{}, err
	}
	kf, err := r.readKey(32)
	if err != nil {
		return model.Response{}, err
	}
	atalla := r.readAtalla()
	opts, err := r.readOptions(3)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	digits, err := bdkKCV(opts[2])
	if err != nil {
		return model.Response{}, err
	}
	zmk, err := h.zmkKey(zf, atalla)
	if err != nil {
		return model.Response{}, err
	}
	bdk, err := decryptKEK(zmk, kf)
	if err != nil {
		return model.Response{}, err
	}
	// Double length only, matching BI and the CI/G0 derivation (see above).
	if len(bdk) != 16 {
		return model.Response{}, model.Errorf(model.ErrIncompatibleLength, "BDK must be double length")
	}
	if !crypto.IsOddParity(bdk) {
		return model.Response{}, model.Errorf(model.ErrDestParity, "BDK parity error")
	}
	out, err := h.encodeLMK(model.KeyBDK, bdk, defaultTag(opts[1], kf))
	if err != nil {
		return model.Response{}, err
	}
	return ok(out, kcv(bdk, digits))
}

// exportBDK: DY. Fields: ZMK 32H, BDK under LMK 32H (or T+48H), [Atalla], [';' scheme(ZMK) reserved KCV type].
// Response: BDK under the ZMK, KCV. A BDK that is not double or triple
// length returns 27.
// Parity errors follow the export-command convention: 10 for the ZMK, 11 for
// the key being exported.
func (h *HSM) exportBDK(_ context.Context, r *fieldReader) (model.Response, error) {
	zf, err := r.readKey(32)
	if err != nil {
		return model.Response{}, err
	}
	kf, err := r.readKey(32)
	if err != nil {
		return model.Response{}, err
	}
	atalla := r.readAtalla()
	opts, err := r.readOptions(3)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	digits, err := bdkKCV(opts[2])
	if err != nil {
		return model.Response{}, err
	}
	zmk, err := h.zmkKey(zf, atalla)
	if err != nil {
		return model.Response{}, err
	}
	bdk, err := h.lmkKey(model.KeyBDK, kf, model.ErrDestParity)
	if err != nil {
		return model.Response{}, err
	}
	if len(bdk) != 16 && len(bdk) != 24 {
		return model.Response{}, model.Errorf(model.ErrIncompatibleLength, "BDK not double or triple length")
	}
	out, err := encodeKEK(zmk, bdk, defaultTag(opts[0], kf))
	if err != nil {
		return model.Response{}, err
	}
	return ok(out, kcv(bdk, digits))
}

// readKSN reads a 3H KSN descriptor and the KSN it describes. The first
// descriptor digit is the base derivation key identifier length, the second
// is reserved ('0') and the third is the device identifier length; the KSN is
// those lengths plus a 5 character counter. The KSN is left padded with 'F'
// to 20 characters (80 bits).
//
// Example: descriptor "A05" is a 10-character key set ID, a 5-character
// device ID and the counter: 20 characters, the full X9.24 register. "605"
// gives a 16-character KSN, which is stored as "FFFF" + KSN. Padding with 'F'
// matches the usual convention for short KSNs; the padding is part of the
// register the IPEK is derived from, so a terminal must have been loaded with
// the same padded KSN. A non-zero reserved digit or a length outside 12..20
// returns 15.
func readKSN(r *fieldReader) ([]byte, error) {
	d, err := r.readHex(3)
	if err != nil {
		return nil, err
	}
	n := hexVal(d[0]) + hexVal(d[2]) + 5
	if d[1] != '0' || n < 12 || n > 20 {
		return nil, inputErr("invalid KSN descriptor %q", d)
	}
	ksn, err := r.readHex(n)
	if err != nil {
		return nil, err
	}
	return hexBytes(strings.Repeat("F", 20-n) + ksn)
}

// translateDUKPT: CI (single-DES DUKPT) / G0 (3DES or AES DUKPT).
//
// CI fields: BDK, ZPK, KSN descriptor 3H, KSN, source PIN block 16H,
// destination format 2N, account.
// G0 fields: ['~' BDK-2 flag], BDK, ZPK, KSN descriptor 3H, KSN, source PIN
// block 16H, source format 2N, destination format 2N, account.
// The account is 12N, 18 characters if a format is 04, or the full number
// and ';' if a format is 48 (see account).
//
// A G0 key block BDK may be an AES key. Then the descriptor is ignored, the
// KSN is 24H, the source PIN block is 32H and in format 48, and the PIN key is
// the AES DUKPT PIN encryption key (see dukptPinKey). The destination ZPK may
// be DES or AES whatever the BDK.
//
// CI is the original single-DES DUKPT: a single-length PIN key, from the left
// half of the IPEK, with single-DES key generation. Its source block is always
// ISO format 0 and it can only output ISO 0 (01) or PLUS (04); other formats
// return 69 (PIN block format disabled). G0 is X9.24-1 TDES DUKPT with a
// double-length PIN key and takes the source format from the command. With
// '~' the BDK is a BDK-2 (key type 609) rather than a BDK-1 (009); the
// derivation is the same. Both need a double-length BDK (27 otherwise).
//
// A G0 destination key flag ('*', '~' or '!') asks for translation to another
// BDK, which needs a security setting that is off by default, so it returns
// 17 (PIN translation disabled).
// Response: PIN length 2N, PIN block under the ZPK 16H (32H for an AES ZPK),
// destination format 2N.
// A wrong KSN or BDK usually shows up as 20 (the decrypted block is not a
// valid PIN block).
func (h *HSM) translateDUKPT(tdes bool) handler {
	return func(_ context.Context, r *fieldReader) (model.Response, error) {
		bdkType := model.KeyBDK
		if tdes && r.accept('~') {
			bdkType = model.KeyBDK2
		}
		bf, err := r.readKey(32)
		if err != nil {
			return model.Response{}, err
		}
		if tdes && strings.IndexByte("*~!", r.peek()) >= 0 && r.remaining() > 0 {
			return model.Response{}, model.Errorf(model.ErrNotAuthorized, "PIN translation to BDK encryption is disabled")
		}
		zf, err := r.readKey(16)
		if err != nil {
			return model.Response{}, err
		}
		aesBDK := tdes && isAESField(bf)
		ksn, err := readDUKPTKSN(r, aesBDK)
		if err != nil {
			return model.Response{}, err
		}
		pb, err := readPinBlock(r, aesBDK)
		if err != nil {
			return model.Response{}, err
		}
		srcFmt := crypto.PinFormatISO0
		if tdes {
			if srcFmt, err = readPinFormat(r); err != nil {
				return model.Response{}, err
			}
		}
		dstFmt, err := readPinFormat(r)
		if err != nil {
			return model.Response{}, err
		}
		if !tdes && dstFmt != crypto.PinFormatISO0 && dstFmt != crypto.PinFormatPLUS {
			return model.Response{}, model.Errorf(model.ErrPinFormatDisabled, "PIN block format %s not allowed", dstFmt)
		}
		account, err := readAccount(r, srcFmt, dstFmt)
		if err != nil {
			return model.Response{}, err
		}
		if err := r.finish(); err != nil {
			return model.Response{}, err
		}
		src, err := h.dukptPinKey(tdes, bdkType, bf, ksn)
		if err != nil {
			return model.Response{}, err
		}
		zpk, err := h.pinKeyFor(model.KeyZPK, zf, model.ErrDestParity)
		if err != nil {
			return model.Response{}, err
		}
		pin, err := decryptPIN(src, pb, srcFmt, account)
		if err != nil {
			return model.Response{}, err
		}
		out, err := encryptPIN(zpk, pin, dstFmt, account)
		if err != nil {
			return model.Response{}, err
		}
		return ok(fmt.Sprintf("%02d", len(pin)), out, dstFmt)
	}
}

// readDUKPTKSN reads the KSN descriptor and KSN. For an AES BDK the
// descriptor is ignored and the KSN is always 24H; otherwise see readKSN.
func readDUKPTKSN(r *fieldReader, aesBDK bool) ([]byte, error) {
	if !aesBDK {
		return readKSN(r)
	}
	if _, err := r.readHex(3); err != nil {
		return nil, err
	}
	return r.readHexBytes(2 * crypto.AESDukptKSNLen)
}

// dukptPinKey decrypts the BDK and derives the PIN key for a KSN.
//
// A variant LMK BDK is a BDK-1 (009) or, with the '~' flag, a BDK-2 (609).
// A key block BDK is a BDK-1 (usage B0) or BDK-2 (41), and the flag is not
// needed. A TDES BDK must be double length (27 otherwise) and gives a
// double-length PIN key (single length for CI). An AES BDK gives an AES PIN
// key of the BDK's own length, derived with AES DUKPT; an invalid transaction
// counter returns 15.
func (h *HSM) dukptPinKey(tdes bool, bdkType model.KeyType, bf keyField, ksn []byte) (pinKey, error) {
	var bdk []byte
	var isAES bool
	var err error
	if tdes && bf.Tag == 'S' {
		bdk, isAES, err = h.usageKey(bf, model.ErrSourceParity, "B0", "41")
	} else {
		bdk, err = h.lmkKey(bdkType, bf, model.ErrSourceParity)
	}
	if err != nil {
		return pinKey{}, err
	}
	if isAES {
		kt, err := crypto.AESDukptKeyType(bdk)
		if err != nil {
			return pinKey{}, model.Wrap(model.ErrInternal, err)
		}
		k, err := crypto.AESDukptWorkingKey(bdk, ksn, crypto.DukptUsagePIN, kt)
		if err != nil {
			return pinKey{}, model.Wrap(model.ErrInvalidInput, err)
		}
		return pinKey{key: k, isAES: true}, nil
	}
	if len(bdk) != 16 {
		return pinKey{}, model.Errorf(model.ErrIncompatibleLength, "BDK not double length")
	}
	derive := crypto.DukptPinKeySingle
	if tdes {
		derive = crypto.DukptPinKey
	}
	k, err := derive(bdk, ksn)
	if err != nil {
		return pinKey{}, model.Wrap(model.ErrInternal, err)
	}
	return pinKey{key: k}, nil
}
