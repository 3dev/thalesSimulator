package service

import (
	"context"
	"fmt"
	"strings"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// registerKeyBlock registers the commands added for key block LMKs. A0 and
// A6 handle key blocks inside their existing handlers.
func (h *HSM) registerKeyBlock() {
	h.handlers["A8"] = h.exportKey
	h.handlers["BU"] = h.keyCheckValueAny
	h.handlers["BW"] = h.translateKeyOldLMK
	h.handlers["CS"] = h.modifyKeyBlockHeader
}

// exportOpts are the optional export fields of A0 mode 1 and A8 when the key
// is a key block: '$' + extra optional blocks for a TR-31 export, '&N' to
// make the exported key non-exportable, '!' + TR-31 key block version.
type exportOpts struct {
	extra   []crypto.OptionalBlock
	noMore  bool
	version byte
}

// readExportOpts reads the '$', '&' and '!' export fields, each at most once
// and in any order.
func readExportOpts(r *fieldReader) (exportOpts, error) {
	var o exportOpts
	seen := map[byte]bool{}
	for c := r.peek(); r.remaining() > 0 && strings.IndexByte("$&!", c) >= 0 && !seen[c]; c = r.peek() {
		seen[c] = true
		r.pos++
		switch c {
		case '$':
			b, err := readOptionalBlocks(r, 99)
			if err != nil {
				return o, err
			}
			o.extra = b
		case '&':
			b, err := r.readN(1)
			if err != nil {
				return o, err
			}
			if b[0] != 'N' {
				return o, model.Errorf(model.ErrExportability, "modified exportability must be N, got %q", b[0])
			}
			o.noMore = true
		case '!':
			v, err := readTR31Version(r, "ABCD")
			if err != nil {
				return o, err
			}
			o.version = v
		}
	}
	return o, nil
}

// readTR31Version reads a 1A TR-31 key block version from allowed (BE otherwise).
func readTR31Version(r *fieldReader, allowed string) (byte, error) {
	b, err := r.readN(1)
	if err != nil {
		return 0, err
	}
	if strings.IndexByte(allowed, b[0]) < 0 {
		return 0, model.Errorf(model.ErrKeyBlockHeaderID, "invalid key block version %q", b[0])
	}
	return b[0], nil
}

// tmkExportUsages are the key usages a TMK (usage 51) may export.
var tmkExportUsages = map[string]bool{"P0": true, "71": true, "M1": true, "M3": true, "M5": true,
	"M6": true, "23": true, "51": true, "B1": true}

// exportKB formats a key held in a key block for export under a KEK in the
// requested key scheme.
//
// Exportability rules: 'N' never exports (AA); 'E' exports only as a key
// block under a KEK that is itself a key block (AA otherwise); 'S' exports in
// any format. A DES key may go to a variant scheme, but not a DEK (29) nor
// an AES key or under an AES KEK (26).
func exportKB(kek []byte, kekAlg byte, kekIsBlock, tmk bool, scheme byte,
	hdr crypto.KeyBlockHeader, key []byte, o exportOpts) (string, error) {
	switch {
	case hdr.Exportability == 'N':
		return "", model.Errorf(model.ErrExportability, "key is not exportable")
	case tmk && !tmkExportUsages[hdr.Usage]:
		return "", model.Errorf(model.ErrKeyUsage, "a TMK cannot export key usage %s", hdr.Usage)
	}
	if scheme == 'S' || scheme == 'R' {
		if hdr.Exportability == 'E' && !kekIsBlock {
			return "", model.Errorf(model.ErrExportability, "key may only be exported under a key block KEK")
		}
		if o.noMore {
			hdr.Exportability = 'N'
		}
		if scheme == 'R' {
			for _, b := range o.extra {
				if _, dup := hdr.Block(b.ID); dup {
					return "", model.Errorf(model.ErrRepeatedOptional, "repeated optional block %s", b.ID)
				}
				hdr = hdr.WithBlock(b.ID, b.Data)
			}
		}
		return exportBlock(scheme, kek, kekAlg, hdr, key, o.version)
	}
	switch {
	case hdr.Exportability != 'S':
		return "", model.Errorf(model.ErrExportability, "key may only be exported in a key block")
	case hdr.Usage == "D0" || hdr.Usage == "21":
		return "", model.Errorf(model.ErrKeyFunction, "a DEK cannot be exported in a variant scheme")
	case hdr.Algorithm == 'A' || kekAlg == 'A':
		return "", model.Errorf(model.ErrKeyScheme, "key scheme %q needs DES keys", scheme)
	}
	return encodeKEK(kek, key, scheme)
}

// tr31Export holds the '&' fields that export a variant key in TR-31 format.
type tr31Export struct {
	f       kbFields
	version byte
}

// readTR31Export reads the '&' header fields (required) and the optional '!'
// version for a variant key exported as a TR-31 key block. The exportability
// must be 'N' or 'S' (AA).
func readTR31Export(r *fieldReader, maxOpt int, versions string) (tr31Export, error) {
	if !r.accept('&') {
		return tr31Export{}, inputErr("key block fields required for key scheme R")
	}
	f, err := readKBHeaderFields(r, false, maxOpt)
	if err != nil {
		return tr31Export{}, err
	}
	if f.export != 'N' && f.export != 'S' {
		return tr31Export{}, model.Errorf(model.ErrExportability, "exportability must be N or S, got %q", f.export)
	}
	t := tr31Export{f: f}
	if r.accept('!') {
		if t.version, err = readTR31Version(r, versions); err != nil {
			return tr31Export{}, err
		}
	}
	return t, nil
}

// export wraps a variant key of type kt as a TR-31 key block under kek. The
// usage must suit the key type (A6).
func (t tr31Export) export(kek []byte, kekAlg byte, key []byte, kt model.KeyType) (string, error) {
	hdr := t.f.header(desAlgorithm(key))
	if !model.UsageMatchesKeyType(hdr.Usage, kt) {
		return "", model.Errorf(model.ErrKeyUsage, "key usage %s does not suit key type %s", hdr.Usage, kt)
	}
	if err := checkHeader(hdr); err != nil {
		return "", err
	}
	return exportBlock('R', kek, kekAlg, hdr, key, t.version)
}

// readKEKField reads the optional ';' ZMK/TMK flag and the KEK field of A0
// mode 1 and A8, returning the KEK's variant key type.
func (h *HSM) readKEKField(r *fieldReader) (model.KeyType, keyField, error) {
	kt := model.KeyZMK
	if r.accept(';') {
		flag, err := r.readDigits(1)
		if err != nil {
			return kt, keyField{}, err
		}
		switch flag {
		case "0":
		case "1":
			kt = model.KeyTPK
		default:
			return kt, keyField{}, inputErr("invalid ZMK/TMK flag %q", flag)
		}
	}
	// A TMK is 16H when untagged, like the other TMK commands; a ZMK
	// follows the double-length-ZMK setting.
	chars := h.zmkChars()
	if kt == model.KeyTPK {
		chars = 16
	}
	kf, err := r.readKey(chars)
	return kt, kf, err
}

// generateKeyBlock is A0 with key scheme (LMK) 'S': it generates a key in a
// key block under a key block LMK and, in mode 1, exports it.
// Fields after the scheme: [mode 1: [';' flag] ZMK/TMK, key scheme (ZMK) 1A,
// [Atalla]], ['%' LMK ID], '#' usage 2A, algorithm 2A, mode of use 1A,
// key version 2N, exportability 1A, optional blocks, [mode 1: '$' blocks,
// '&N', '!' version].
func (h *HSM) generateKeyBlock(r *fieldReader, mode string) (model.Response, error) {
	var (
		kekType   model.KeyType
		kf        keyField
		kekScheme byte
		atalla    int
		err       error
	)
	if mode == "1" {
		if kekType, kf, err = h.readKEKField(r); err != nil {
			return model.Response{}, err
		}
		s, err := r.readN(1)
		if err != nil {
			return model.Response{}, err
		}
		kekScheme = s[0]
		if kekType == model.KeyZMK {
			atalla = r.readAtalla()
		}
	}
	if err := r.readLMKID(); err != nil {
		return model.Response{}, err
	}
	if !r.accept('#') {
		return model.Response{}, inputErr("key block fields required for key scheme S")
	}
	f, err := readKBHeaderFields(r, true, maxOptionalGen)
	if err != nil {
		return model.Response{}, err
	}
	var o exportOpts
	if mode == "1" {
		if o, err = readExportOpts(r); err != nil {
			return model.Response{}, err
		}
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	lmk, err := h.outputKBLMK(r.lmkID)
	if err != nil {
		return model.Response{}, err
	}
	hdr := f.header(f.alg.Algorithm)
	if err := checkHeader(hdr); err != nil {
		return model.Response{}, err
	}
	var key []byte
	if f.alg.Algorithm == 'A' {
		if key, err = crypto.RandomAESKey(f.alg.KeyLen); err != nil {
			return model.Response{}, model.Wrap(model.ErrInternal, err)
		}
	} else if key, err = newKey(f.alg.KeyLen); err != nil {
		return model.Response{}, err
	}
	underLMK, err := lmk.wrap(hdr, key)
	if err != nil {
		return model.Response{}, err
	}
	check := kbKCV(hdr.Algorithm, key)
	if mode == "0" {
		return ok(underLMK, check)
	}
	kek, kekAlg, err := h.kekKey(kf, kekType, "BEN", atalla)
	if err != nil {
		return model.Response{}, err
	}
	underKEK, err := exportKB(kek, kekAlg, kf.Tag == 'S', kekType == model.KeyTPK, kekScheme, hdr, key, o)
	if err != nil {
		return model.Response{}, err
	}
	return ok(underLMK, underKEK, check)
}

// exportKey: A8 (export a key under a ZMK or TMK).
// Fields: key type 3H, [';' ZMK/TMK flag 1N], ZMK/TMK, key, key scheme
// (ZMK) 1A, [Atalla], ['%' LMK ID], then for a key block key the optional
// '&N', '$' blocks and '!' version, or for a variant key exported with
// scheme 'R' the '&' TR-31 header fields and optional '!' version.
// Returns the key under the ZMK/TMK and a 6H KCV. Errors: 04/29 for a
// variant key type that is unknown or not exportable, 10 ZMK/TMK parity, 11
// key parity, and the key block codes (A6-AA, BB, BC).
func (h *HSM) exportKey(_ context.Context, r *fieldReader) (model.Response, error) {
	ktCode, err := r.readHex(3)
	if err != nil {
		return model.Response{}, err
	}
	kekType, zf, err := h.readKEKField(r)
	if err != nil {
		return model.Response{}, err
	}
	kf, err := r.readKey(16)
	if err != nil {
		return model.Response{}, err
	}
	s, err := r.readN(1)
	if err != nil {
		return model.Response{}, err
	}
	scheme := s[0]
	atalla := 0
	if kekType == model.KeyZMK {
		atalla = r.readAtalla()
	}
	if err := r.readLMKID(); err != nil {
		return model.Response{}, err
	}
	var (
		o    exportOpts
		tr31 tr31Export
	)
	switch {
	case kf.Tag == 'S':
		o, err = readExportOpts(r)
	case scheme == 'R':
		tr31, err = readTR31Export(r, 2, "ABCD")
	}
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	kek, kekAlg, err := h.kekKey(zf, kekType, "BEN", atalla)
	if err != nil {
		return model.Response{}, err
	}
	if kf.Tag == 'S' {
		hdr, key, _, err := h.unwrapLMK(kf)
		if err != nil {
			return model.Response{}, err
		}
		out, err := exportKB(kek, kekAlg, zf.Tag == 'S', kekType == model.KeyTPK, scheme, hdr, key, o)
		if err != nil {
			return model.Response{}, err
		}
		return ok(out, kbKCV(hdr.Algorithm, key))
	}
	kt, err := model.ParseKeyType(ktCode)
	if err != nil {
		return model.Response{}, err
	}
	perm, found := model.PermissionFor(kt.Code)
	if !found {
		return model.Response{}, model.Errorf(model.ErrKeyTypeCode, "key type %s not supported", kt)
	}
	if !perm.Export {
		return model.Response{}, model.Errorf(model.ErrKeyFunction, "export not permitted for %s", kt)
	}
	key, err := h.lmkKey(kt, kf, model.ErrDestParity)
	if err != nil {
		return model.Response{}, err
	}
	var out string
	switch {
	case scheme == 'R':
		out, err = tr31.export(kek, kekAlg, key, kt)
	case scheme == 'S':
		err = model.Errorf(model.ErrKeyScheme, "a variant key cannot be exported in key scheme S")
	case kekAlg == 'A':
		err = model.Errorf(model.ErrKeyScheme, "key scheme %q needs a DES KEK", scheme)
	default:
		out, err = encodeKEK(kek, key, scheme)
	}
	if err != nil {
		return model.Response{}, err
	}
	return ok(out, kcv(key, 6))
}

// importKeyBlockFields reads the '#' section of A6. For a key received in a
// key block it holds a modified key usage and extra optional blocks; for a
// key in a variant or X9.17 scheme it holds the full header fields.
type importFields struct {
	present  bool
	usage    string
	extra    []crypto.OptionalBlock
	f        kbFields
	fromKBlk bool
}

func readImportFields(r *fieldReader, fromBlock bool) (importFields, error) {
	in := importFields{fromKBlk: fromBlock}
	if !r.accept('#') {
		return in, nil
	}
	in.present = true
	var err error
	if fromBlock {
		if in.usage, err = r.readString(2); err != nil {
			return in, err
		}
		if in.extra, err = readOptionalBlocks(r, 6); err != nil {
			return in, err
		}
		for _, b := range in.extra {
			if b.ID == "KS" || b.ID == "KV" {
				return in, model.Errorf(model.ErrOptionalBlock, "optional block %s cannot be added", b.ID)
			}
		}
		return in, nil
	}
	if in.f, err = readKBHeaderFields(r, false, maxOptionalGen); err != nil {
		return in, err
	}
	if in.f.export != 'N' && in.f.export != 'S' {
		return in, model.Errorf(model.ErrExportability, "exportability must be N or S, got %q", in.f.export)
	}
	return in, nil
}

// importKeyAny decrypts the key of an A6 import: a key block ('S' or 'R')
// under the ZMK, or a key in a variant/X9.17 scheme. For a key block the
// header is returned with a TR-31 usage converted to its key block usage and
// any modified usage and extra blocks applied.
func importKeyAny(zmk []byte, zmkAlg byte, kf keyField, in importFields) (crypto.KeyBlockHeader, []byte, error) {
	if !kf.isKeyBlock() {
		if zmkAlg == 'A' {
			return crypto.KeyBlockHeader{}, nil, model.Errorf(model.ErrKeyScheme, "an AES ZMK needs a key block")
		}
		key, err := decryptKEK(zmk, kf)
		return crypto.KeyBlockHeader{}, key, err
	}
	hdr, key, err := unwrapKEK(zmk, kf)
	if err != nil {
		return hdr, nil, err
	}
	if strings.IndexByte("ADT", hdr.Algorithm) < 0 {
		return hdr, nil, model.Errorf(model.ErrAlgorithm, "cannot import algorithm %c", hdr.Algorithm)
	}
	if kf.Tag == 'R' {
		hdr.Usage = model.UsageForImport(hdr.Usage)
	}
	if in.usage != "" {
		hdr.Usage = in.usage
	}
	for _, b := range in.extra {
		hdr = hdr.WithBlock(b.ID, b.Data)
	}
	return hdr, key, nil
}

// importToKeyBlock finishes an A6 import with key scheme (LMK) 'S'.
func (h *HSM) importToKeyBlock(lmkID string, kf keyField, in importFields, hdr crypto.KeyBlockHeader, key []byte) (model.Response, error) {
	lmk, err := h.outputKBLMK(lmkID)
	if err != nil {
		return model.Response{}, err
	}
	if !kf.isKeyBlock() {
		if !in.present {
			return model.Response{}, inputErr("key block fields required for key scheme S")
		}
		hdr = in.f.header(desAlgorithm(key))
		if hdr.Usage == "D0" || hdr.Usage == "21" {
			return model.Response{}, model.Errorf(model.ErrKeyFunction, "a DEK cannot be imported from a variant scheme")
		}
	}
	if err := checkHeader(hdr); err != nil {
		return model.Response{}, err
	}
	code := model.ErrNone
	if hdr.Algorithm != 'A' && !crypto.IsOddParity(key) {
		key, code = crypto.FixParity(key), model.ErrVerification
	}
	out, err := lmk.wrap(hdr, key)
	if err != nil {
		return model.Response{}, err
	}
	return model.Response{ErrorCode: code, Data: []byte(out + kbKCV(hdr.Algorithm, key)), ForceData: true}, nil
}

// keyTypeFromCode turns a 2-digit key type code (the 3-digit code without
// its middle digit) into a key type; error 04 if it is not one.
func keyTypeFromCode(code2 string) (model.KeyType, error) {
	return model.ParseKeyType(code2[:1] + "0" + code2[1:])
}

// keyFieldChars is the untagged key length set by a key length flag.
func keyFieldChars(flag string) (int, error) {
	switch flag {
	case "0":
		return 16, nil
	case "1":
		return 32, nil
	case "2":
		return 48, nil
	}
	return 0, model.Errorf(model.ErrKeyLengthFlag, "invalid key length flag %q", flag)
}

// readTypeAndKey reads the leading fields shared by BU and BW: 2-digit key
// type code, key length flag, key and, when the code is 'FF', the ';' +
// 3-digit key type. The key type is nil for a key block, whose type fields
// are reserved ('FF', 'F', 'FFF').
func readTypeAndKey(r *fieldReader) (*model.KeyType, keyField, error) {
	code, err := r.readHex(2)
	if err != nil {
		return nil, keyField{}, err
	}
	flag, err := r.readString(1)
	if err != nil {
		return nil, keyField{}, err
	}
	chars := 16
	if flag != "F" {
		if chars, err = keyFieldChars(flag); err != nil {
			return nil, keyField{}, err
		}
	}
	kf, err := r.readKey(chars)
	if err != nil {
		return nil, keyField{}, err
	}
	// With code FF the first ';' always introduces the 3-digit key type
	// ('FFF' for a key block).
	full := ""
	if code == "FF" && r.accept(';') {
		if full, err = r.readHex(3); err != nil {
			return nil, keyField{}, err
		}
	}
	if kf.isKeyBlock() {
		return nil, kf, nil
	}
	if flag == "F" {
		return nil, keyField{}, model.Errorf(model.ErrKeyLengthFlag, "key length flag F needs a key block")
	}
	var kt model.KeyType
	switch {
	case code != "FF":
		kt, err = keyTypeFromCode(code)
	case full == "":
		err = model.Errorf(model.ErrKeyTypeCode, "key type code FF needs a 3-digit key type")
	default:
		kt, err = model.ParseKeyType(full)
	}
	if err != nil {
		return nil, keyField{}, err
	}
	return &kt, kf, nil
}

// keyCheckValueAny: BU (generate a key check value).
// Fields: 2-digit key type code 2H, key length flag 1N, key, [';' 3-digit
// key type 3H when the code is FF], [';' output key length flag 1A,
// masqueraded key check flag 1A, KCV type 1A], ['%' LMK ID].
// Returns [key length in bits 4N] and the KCV: 16H or 6H for a variant key;
// for a key block always 6 significant digits, left-padded with zeros when
// 16 are requested. Errors: 04 key type, 05 key length flag, 10 parity, 75
// a double or triple-length DES key whose parts are equal.
func (h *HSM) keyCheckValueAny(_ context.Context, r *fieldReader) (model.Response, error) {
	kt, kf, err := readTypeAndKey(r)
	if err != nil {
		return model.Response{}, err
	}
	opts := []byte("000")
	if r.accept(';') {
		b, err := r.readN(3)
		if err != nil {
			return model.Response{}, err
		}
		copy(opts, b)
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	digits, err := kcvDigits(opts[2])
	if err != nil {
		return model.Response{}, err
	}
	var key []byte
	var check string
	if kt == nil {
		hdr, k, _, err := h.unwrapLMK(kf)
		if err != nil {
			return model.Response{}, err
		}
		if hdr.Algorithm != 'A' && !crypto.IsOddParity(k) {
			return model.Response{}, model.Errorf(model.ErrSourceParity, "key parity error")
		}
		key, check = k, strings.Repeat("0", digits-kbKCVDigits)+kbKCV(hdr.Algorithm, k)
	} else {
		if key, err = h.lmkKey(*kt, kf, model.ErrSourceParity); err != nil {
			return model.Response{}, err
		}
		check = kcv(key, digits)
	}
	if opts[1] == '1' && masqueraded(key) {
		return model.Response{}, model.Errorf(model.ErrMasqueradedKey, "single-length key masquerading as a longer key")
	}
	if opts[0] == '1' {
		return ok(fmt.Sprintf("%04d", len(key)*8), check)
	}
	return ok(check)
}

// masqueraded reports whether a double or triple-length DES key is really a
// single-length key repeated.
func masqueraded(key []byte) bool {
	if len(key) != 16 && len(key) != 24 {
		return false
	}
	for i := 8; i < len(key); i += 8 {
		if string(key[i:i+8]) != string(key[:8]) {
			return false
		}
	}
	return true
}

// translateKeyOldLMK: BW (translate a key from the old LMK to the current
// LMK). Fields: 2-digit key type code, key length flag, key, [';' 3-digit key
// type], [';' '0' key scheme (LMK) '0'], ['%' LMK ID], ['#' usage, mode of
// use, key version, exportability, optional blocks], ['!' '1' KCV type].
//
// A variant key is decrypted under the LMK in key change storage (33 if none)
// and re-encrypted under the Variant LMK, or, with key scheme 'S' or the '#'
// fields, put in a key block under a key block LMK. A key block key is
// moved from the key block LMK of its version to the selected one (for
// example from the 3DES to the AES key block LMK), keeping its header.
func (h *HSM) translateKeyOldLMK(_ context.Context, r *fieldReader) (model.Response, error) {
	kt, kf, err := readTypeAndKey(r)
	if err != nil {
		return model.Response{}, err
	}
	scheme := byte('0')
	if r.accept(';') {
		b, err := r.readN(3)
		if err != nil {
			return model.Response{}, err
		}
		if b[0] != '0' || b[2] != '0' {
			return model.Response{}, inputErr("reserved fields must be 0")
		}
		scheme = b[1]
	}
	if err := r.readLMKID(); err != nil {
		return model.Response{}, err
	}
	var f kbFields
	hasFields := r.accept('#')
	if hasFields {
		if f, err = readKBHeaderFields(r, false, maxOptionalGen); err != nil {
			return model.Response{}, err
		}
		if f.export != 'N' && f.export != 'S' {
			return model.Response{}, model.Errorf(model.ErrExportability, "exportability must be N or S, got %q", f.export)
		}
	}
	kcvType := byte(0)
	if r.accept('!') {
		b, err := r.readN(2)
		if err != nil {
			return model.Response{}, err
		}
		if b[0] != '1' {
			return model.Response{}, inputErr("key check return flag must be 1")
		}
		kcvType = b[1]
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	var out, check string
	if kt == nil {
		hdr, key, _, err := h.unwrapLMK(kf)
		if err != nil {
			return model.Response{}, err
		}
		lmk, err := h.outputKBLMK(r.lmkID)
		if err != nil {
			return model.Response{}, err
		}
		if out, err = lmk.wrap(hdr, key); err != nil {
			return model.Response{}, err
		}
		check = kbKCV(hdr.Algorithm, key)
		if kcvType == '0' {
			check = strings.Repeat("0", 10) + check
		}
	} else {
		old, err := h.oldLMK()
		if err != nil {
			return model.Response{}, err
		}
		key, err := decryptLMK(old, *kt, kf, model.ErrSourceParity)
		if err != nil {
			return model.Response{}, err
		}
		toBlock := scheme == 'S' || hasFields || (r.lmkID != "" && r.lmkID != VariantLMKID)
		if toBlock {
			if !hasFields {
				return model.Response{}, inputErr("key block fields required")
			}
			hdr := f.header(desAlgorithm(key))
			if !model.UsageMatchesKeyType(hdr.Usage, *kt) {
				return model.Response{}, model.Errorf(model.ErrKeyUsage, "key usage %s does not suit key type %s", hdr.Usage, kt)
			}
			if err := checkHeader(hdr); err != nil {
				return model.Response{}, err
			}
			lmk, err := h.outputKBLMK(r.lmkID)
			if err != nil {
				return model.Response{}, err
			}
			if out, err = lmk.wrap(hdr, key); err != nil {
				return model.Response{}, err
			}
			check = kbKCV(hdr.Algorithm, key)
			if kcvType == '0' {
				check = strings.Repeat("0", 10) + check
			}
		} else {
			if out, err = h.encodeLMK(*kt, key, defaultTag(scheme, kf)); err != nil {
				return model.Response{}, err
			}
			if kcvType != 0 {
				digits, err := kcvDigits(kcvType)
				if err != nil {
					return model.Response{}, err
				}
				check = kcv(key, digits)
			}
		}
	}
	if kcvType == 0 {
		check = ""
	} else if kcvType != '0' && kcvType != '1' {
		return model.Response{}, inputErr("invalid key check value type %q", kcvType)
	}
	return ok(out, check)
}

// modifyKeyBlockHeader: CS (modify a key block header).
// Fields: key 'S' + nA, change field 1N, old value nA, ';', new value nA,
// ['%' LMK ID]. Only changes that restrict the key are allowed:
//
//	field 2 exportability: E or S -> N
//	field 1 mode of use: B or N -> D or E; C or N -> G or V;
//	        N -> X for EMV master keys (E0-E7); N -> C for C0, V1, V2
//	field 0 key status block: P -> E, L or R; L -> E or R
//
// Errors: B7 change field, B8 old value differs from the key block, B9 new
// value not allowed, BA no key status block.
func (h *HSM) modifyKeyBlockHeader(_ context.Context, r *fieldReader) (model.Response, error) {
	kf, err := r.readKey(16)
	if err != nil {
		return model.Response{}, err
	}
	if kf.Tag != 'S' {
		return model.Response{}, model.Errorf(model.ErrKeyScheme, "CS needs a key block")
	}
	field, err := r.readString(1)
	if err != nil {
		return model.Response{}, err
	}
	oldVal := string(r.readUntil(";"))
	if !r.accept(';') {
		return model.Response{}, inputErr("missing ';' after the old value")
	}
	newVal := string(r.readUntil("%"))
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	hdr, key, lmk, err := h.unwrapLMK(kf)
	if err != nil {
		if model.CodeOf(err) != model.ErrKeyStatus || field != "0" {
			return model.Response{}, err
		}
		// A pending key cannot be used, but its status may be changed.
		if hdr, key, lmk, err = h.unwrapAnyStatus(kf); err != nil {
			return model.Response{}, err
		}
	}
	if hdr, err = changeHeader(hdr, field, oldVal, newVal); err != nil {
		return model.Response{}, err
	}
	out, err := lmk.wrap(hdr, key)
	if err != nil {
		return model.Response{}, err
	}
	return ok(out)
}

// unwrapAnyStatus is unwrapLMK without the key status check.
func (h *HSM) unwrapAnyStatus(kf keyField) (crypto.KeyBlockHeader, []byte, *KeyBlockLMK, error) {
	l, err := h.kbLMKFor(kf.Block[0])
	if err != nil {
		return crypto.KeyBlockHeader{}, nil, nil, err
	}
	hdr, key, err := crypto.UnwrapKeyBlock(crypto.KeyBlockThales, l.key, kf.Block)
	if err != nil {
		return crypto.KeyBlockHeader{}, nil, nil, kbErr(err)
	}
	return hdr, key, l, nil
}

// changeHeader applies one CS change to a header.
func changeHeader(hdr crypto.KeyBlockHeader, field, oldVal, newVal string) (crypto.KeyBlockHeader, error) {
	allowed := func(pairs map[string]string) error {
		if !strings.Contains(pairs[oldVal], newVal) || len(newVal) != 1 {
			return model.Errorf(model.ErrNewValue, "cannot change %q to %q", oldVal, newVal)
		}
		return nil
	}
	switch field {
	case "2":
		if oldVal != string(hdr.Exportability) {
			return hdr, model.Errorf(model.ErrOldValue, "exportability is %c", hdr.Exportability)
		}
		if err := allowed(map[string]string{"E": "N", "S": "N"}); err != nil {
			return hdr, err
		}
		hdr.Exportability = newVal[0]
	case "1":
		if oldVal != string(hdr.ModeOfUse) {
			return hdr, model.Errorf(model.ErrOldValue, "mode of use is %c", hdr.ModeOfUse)
		}
		rules := map[string]string{"B": "DE", "C": "GV", "N": "DEGV"}
		switch {
		case hdr.Usage[0] == 'E' && hdr.Usage[1] >= '0' && hdr.Usage[1] <= '7':
			rules["N"] += "X"
		case hdr.Usage == "C0" || hdr.Usage == "V1" || hdr.Usage == "V2":
			rules["N"] += "C"
		}
		if err := allowed(rules); err != nil {
			return hdr, err
		}
		if u, ok := model.LookupKeyUsage(hdr.Usage); ok && !u.AllowsMode(newVal[0]) {
			return hdr, model.Errorf(model.ErrNewValue, "mode of use %s not permitted for usage %s", newVal, hdr.Usage)
		}
		hdr.ModeOfUse = newVal[0]
	case "0":
		st, found := hdr.Block("00")
		if !found {
			return hdr, model.Errorf(model.ErrNoKeyStatusBlock, "no key status block")
		}
		if oldVal != st {
			return hdr, model.Errorf(model.ErrOldValue, "key status is %s", st)
		}
		if err := allowed(map[string]string{"P": "ELR", "L": "ER"}); err != nil {
			return hdr, err
		}
		hdr = hdr.WithBlock("00", newVal)
	default:
		return hdr, model.Errorf(model.ErrChangeField, "invalid change field %q", field)
	}
	return hdr, nil
}
