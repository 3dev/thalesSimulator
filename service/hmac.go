package service

import (
	"context"
	gocrypto "crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"strconv"
	"strings"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// Error codes of the HMAC commands.
const (
	errTransportFormat = "03" // invalid transport (LU, LW) or output (LY) format
	errHMACLength      = "04" // key or HMAC length
	errHMACUsage       = "06" // key usage
	errHMACFormat      = "07" // key format
	errHMACKey         = "08" // the key does not decrypt to a valid HMAC key
	maxHMACKeyLen      = 256
)

// HMAC key formats under the LMK.
const (
	hmacVariant  = "00"
	hmacKeyBlock = "04"
)

// hmacHash is a hash an HMAC key is bound to, with its identifier in the
// variant commands, its key block usage and its TR-31 'HM' block value.
type hmacHash struct {
	id, usage, tr31 string
	h               gocrypto.Hash
}

var hmacHashes = []hmacHash{
	{"01", "61", "10", gocrypto.SHA1},
	{"05", "62", "20", gocrypto.SHA224},
	{"06", "63", "21", gocrypto.SHA256},
	{"07", "64", "22", gocrypto.SHA384},
	{"08", "65", "23", gocrypto.SHA512},
}

func findHash(match func(hmacHash) bool) (hmacHash, bool) {
	for _, h := range hmacHashes {
		if match(h) {
			return h, true
		}
	}
	return hmacHash{}, false
}

func hashByID(id string) (hmacHash, error) {
	h, ok := findHash(func(h hmacHash) bool { return h.id == id })
	if !ok {
		return h, model.Errorf(errHashID, "invalid hash identifier %q", id)
	}
	return h, nil
}

// hmacKey is a clear HMAC key with its hash and permitted use: '1'
// generation, '2' verification, '3' both. A key from a key block keeps its
// header.
type hmacKey struct {
	hash hmacHash
	use  byte
	key  []byte
	hdr  *crypto.KeyBlockHeader
}

func (k hmacKey) canGenerate() bool { return k.use == '1' || k.use == '3' }
func (k hmacKey) canVerify() bool   { return k.use == '2' || k.use == '3' }

// modes returns the key block modes of use that match the key's use.
func (k hmacKey) modes() string {
	switch k.use {
	case '1':
		return "GN"
	case '2':
		return "VN"
	}
	return "CGVN"
}

// pack is the simulator's own HMAC key structure, used both under the LMK
// (format 00) and under a ZMK (transport format 00): hash identifier (2),
// use ('0' + 1 digit), key length (2 bytes), key, zero padding to 8 bytes.
func (k hmacKey) pack() []byte {
	b := append([]byte(k.hash.id), '0', k.use, byte(len(k.key)>>8), byte(len(k.key)))
	b = append(b, k.key...)
	return zeroPad8(b)
}

func zeroPad8(b []byte) []byte {
	for len(b)%8 != 0 {
		b = append(b, 0)
	}
	return b
}

// unpackHMAC parses the own HMAC key structure (08 if it does not parse).
func unpackHMAC(b []byte) (hmacKey, error) {
	bad := model.Errorf(errHMACKey, "HMAC key does not decrypt to a valid key")
	if len(b) < 8 {
		return hmacKey{}, bad
	}
	h, err := hashByID(string(b[:2]))
	if err != nil || b[2] != '0' || b[3] < '1' || b[3] > '3' {
		return hmacKey{}, bad
	}
	n := int(b[4])<<8 | int(b[5])
	if n == 0 || 6+n > len(b) || len(b)-(6+n) >= 8 {
		return hmacKey{}, bad
	}
	for _, c := range b[6+n:] {
		if c != 0 {
			return hmacKey{}, bad
		}
	}
	return hmacKey{hash: h, use: b[3], key: append([]byte(nil), b[6:6+n]...)}, nil
}

// fromHeader turns a key block holding an HMAC key into an hmacKey: usage
// 61–65 and algorithm 'H', or 06.
func fromHeader(hdr crypto.KeyBlockHeader, key []byte) (hmacKey, error) {
	h, ok := findHash(func(h hmacHash) bool { return h.usage == hdr.Usage })
	if !ok || hdr.Algorithm != 'H' {
		return hmacKey{}, model.Errorf(errHMACUsage, "key block %s/%c is not an HMAC key", hdr.Usage, hdr.Algorithm)
	}
	use := byte('3')
	switch hdr.ModeOfUse {
	case 'G':
		use = '1'
	case 'V':
		use = '2'
	case 'C', 'N':
	default:
		use = 0
	}
	return hmacKey{hash: h, use: use, key: key, hdr: &hdr}, nil
}

// hmacField is an HMAC key field under an LMK, before decryption.
type hmacField struct {
	format string
	enc    []byte   // format 00
	block  keyField // format 04
}

// readHMACField reads an HMAC key length and key: 4N + binary for format
// 00, 'FFFF' + a key block (its 'S' tag optional) for format 04. Another
// format returns 07.
func readHMACField(r *fieldReader, format string) (hmacField, error) {
	f := hmacField{format: format}
	switch format {
	case hmacVariant:
		n, err := readLen(r, 4)
		if err != nil {
			return f, err
		}
		f.enc, err = r.readN(n)
		return f, err
	case hmacKeyBlock:
		if s, err := r.readString(4); err != nil || s != "FFFF" {
			return f, inputErr("key block HMAC key length must be FFFF")
		}
		var err error
		f.block, err = readBareBlock(r, 'S')
		return f, err
	}
	return f, model.Errorf(errHMACFormat, "invalid HMAC key format %q", format)
}

// readLen reads an n-digit decimal length.
func readLen(r *fieldReader, n int) (int, error) {
	s, err := r.readDigits(n)
	if err != nil {
		return 0, err
	}
	v, _ := strconv.Atoi(s)
	return v, nil
}

// readBareBlock reads a key block written with or without its tag.
func readBareBlock(r *fieldReader, tag byte) (keyField, error) {
	if r.peek() == tag {
		return r.readKeyBlock(tag)
	}
	if r.remaining() < 5 {
		return keyField{}, inputErr("key block truncated at offset %d", r.pos)
	}
	n, err := strconv.Atoi(string(r.b[r.pos+1 : r.pos+5]))
	if err != nil || n < 5 {
		return keyField{}, model.Errorf(model.ErrKeyBlockFormat, "invalid key block length %q", r.b[r.pos+1:r.pos+5])
	}
	b, err := r.readString(n)
	return keyField{Tag: tag, Block: b}, err
}

// checkFormatLMK requires the Variant LMK for format 00 and a key block LMK
// for format 04 when '%' selects an LMK; code otherwise.
func checkFormatLMK(format, lmkID, code string) error {
	switch {
	case format != hmacVariant && format != hmacKeyBlock:
		return model.Errorf(code, "invalid HMAC key format %q", format)
	case lmkID == "":
		return nil
	case (format == hmacVariant) != (lmkID == VariantLMKID):
		return model.Errorf(code, "HMAC key format %s does not suit LMK %s", format, lmkID)
	}
	return nil
}

// openHMAC decrypts an HMAC key field under the current LMK (format 00 under
// lmk).
func (h *HSM) openHMAC(f hmacField, lmk LMKProvider) (hmacKey, error) {
	if f.format == hmacVariant {
		if len(f.enc) == 0 || len(f.enc)%8 != 0 {
			return hmacKey{}, model.Errorf(errHMACKey, "HMAC key length %d", len(f.enc))
		}
		clear, err := lmk.DecryptData(model.KeyHMAC, f.enc)
		if err != nil {
			return hmacKey{}, model.Wrap(errHMACKey, err)
		}
		return unpackHMAC(clear)
	}
	hdr, key, _, err := h.unwrapLMK(f.block)
	if err != nil {
		return hmacKey{}, err
	}
	return fromHeader(hdr, key)
}

// sealHMAC encrypts an HMAC key under the current LMK: 4N length + binary
// for format 00, 'FFFF' + key block (without its tag) for format 04. hdr is
// the key block header for format 04.
func (h *HSM) sealHMAC(format, lmkID string, k hmacKey, hdr crypto.KeyBlockHeader) (string, error) {
	if format == hmacVariant {
		enc, err := h.lmk.EncryptData(model.KeyHMAC, k.pack())
		if err != nil {
			return "", model.Wrap(model.ErrInternal, err)
		}
		return fmt.Sprintf("%04d", len(enc)) + string(enc), nil
	}
	lmk, err := h.outputKBLMK(lmkID)
	if err != nil {
		return "", err
	}
	if err := checkHeader(hdr); err != nil {
		return "", err
	}
	out, err := lmk.wrap(hdr, k.key)
	if err != nil {
		return "", err
	}
	return "FFFF" + out[1:], nil
}

// blockHeader builds the key block header of an HMAC key from the '#'
// fields: the usage must be the key's hash (06) and the mode of use must
// suit the key's use (A8).
func blockHeader(f *kbFields, k hmacKey) (crypto.KeyBlockHeader, error) {
	if f == nil {
		if k.hdr != nil {
			return *k.hdr, nil
		}
		return crypto.KeyBlockHeader{}, inputErr("key block fields ('#') required")
	}
	if f.usage != k.hash.usage {
		return crypto.KeyBlockHeader{}, model.Errorf(errHMACUsage, "key usage %s does not suit hash %s", f.usage, k.hash.id)
	}
	if strings.IndexByte(k.modes(), f.mode) < 0 {
		return crypto.KeyBlockHeader{}, model.Errorf(model.ErrModeOfUse, "mode of use %c does not suit the key", f.mode)
	}
	return f.header('H'), nil
}

// readHashFields reads an optional '#' + key usage, mode of use, key version
// number, exportability and optional blocks.
func readHashFields(r *fieldReader) (*kbFields, error) {
	if !r.accept('#') {
		return nil, nil
	}
	f, err := readKBHeaderFields(r, false, maxOptionalGen)
	if err != nil {
		return nil, err
	}
	return &f, nil
}

// registerHMAC adds the HMAC key and HMAC commands.
func (h *HSM) registerHMAC() {
	h.handlers["L0"] = h.generateHMACKey
	h.handlers["LQ"] = h.hmacGenerate
	h.handlers["LS"] = h.hmacVerify
	h.handlers["LU"] = h.importHMACKey
	h.handlers["LW"] = h.exportHMACKey
	h.handlers["LY"] = h.translateHMACKey
}

// generateHMACKey serves L0: hash identifier 2N, key use 2N ('01'
// generation, '02' verification, '03' both), key length 4N (from half the
// hash length to 256 bytes, 04 otherwise), key format 2N, '%' + LMK ID and,
// for format 04, '#' + usage (61–65), algorithm ('H0'), mode of use, key
// version number, exportability and optional blocks. With format 04 the hash
// and use fields are ignored ('FF').
func (h *HSM) generateHMACKey(_ context.Context, r *fieldReader) (model.Response, error) {
	hashID, err := r.readString(2)
	if err != nil {
		return model.Response{}, err
	}
	useField, err := r.readString(2)
	if err != nil {
		return model.Response{}, err
	}
	n, err := readLen(r, 4)
	if err != nil {
		return model.Response{}, err
	}
	format, err := r.readDigits(2)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.readLMKID(); err != nil {
		return model.Response{}, err
	}
	var f *kbFields
	if r.accept('#') {
		var kf kbFields
		if kf.usage, err = r.readString(2); err != nil {
			return model.Response{}, err
		}
		alg, err := r.readString(2)
		if err != nil {
			return model.Response{}, err
		}
		if alg != "H0" {
			return model.Response{}, model.Errorf(model.ErrAlgorithm, "algorithm %q: only H0", alg)
		}
		rest, err := readKBHeaderRest(r)
		if err != nil {
			return model.Response{}, err
		}
		rest.usage = kf.usage
		f = &rest
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if err := checkFormatLMK(format, r.lmkID, errHMACFormat); err != nil {
		return model.Response{}, err
	}
	k := hmacKey{use: '3'}
	if format == hmacVariant {
		if f != nil {
			return model.Response{}, inputErr("key block fields with format 00")
		}
		if k.hash, err = hashByID(hashID); err != nil {
			return model.Response{}, err
		}
		if useField != "01" && useField != "02" && useField != "03" {
			return model.Response{}, model.Errorf(errHMACUsage, "invalid HMAC key usage %q", useField)
		}
		k.use = useField[1]
	} else {
		if f == nil {
			return model.Response{}, inputErr("key block fields ('#') required for format 04")
		}
		var ok bool
		if k.hash, ok = findHash(func(h hmacHash) bool { return h.usage == f.usage }); !ok {
			return model.Response{}, model.Errorf(errHMACUsage, "key usage %s is not an HMAC usage", f.usage)
		}
	}
	if n < k.hash.h.Size()/2 || n > maxHMACKeyLen {
		return model.Response{}, model.Errorf(errHMACLength, "HMAC key length %d", n)
	}
	k.key = make([]byte, n)
	if _, err := rand.Read(k.key); err != nil {
		return model.Response{}, model.Wrap(model.ErrInternal, err)
	}
	var hdr crypto.KeyBlockHeader
	if format == hmacKeyBlock {
		if hdr, err = blockHeader(f, k); err != nil {
			return model.Response{}, err
		}
	}
	out, err := h.sealHMAC(format, r.lmkID, k, hdr)
	if err != nil {
		return model.Response{}, err
	}
	return model.Response{Data: []byte(out)}, nil
}

// readKBHeaderRest reads mode of use, key version number, exportability and
// optional blocks (the key block fields after usage and algorithm).
func readKBHeaderRest(r *fieldReader) (kbFields, error) {
	var f kbFields
	m, err := r.readN(1)
	if err != nil {
		return f, err
	}
	f.mode = m[0]
	if f.kvn, err = r.readString(2); err != nil {
		return f, err
	}
	e, err := r.readN(1)
	if err != nil {
		return f, err
	}
	f.export = e[0]
	f.optional, err = readOptionalBlocks(r, maxOptionalGen)
	return f, err
}

// hmacRequest holds the fields LQ and LS share.
type hmacRequest struct {
	key  hmacKey
	t    int
	mac  []byte
	data []byte
}

// readHMACRequest reads hash identifier 2N, HMAC length 4N, [the HMAC to
// verify], key format, key length and key, [';'], data length 5N, data and
// '%' + LMK ID, and decrypts the key. The HMAC length must be from half the
// hash length to the hash length (04).
func (h *HSM) readHMACRequest(r *fieldReader, verify bool) (hmacRequest, error) {
	var q hmacRequest
	hashID, err := r.readString(2)
	if err != nil {
		return q, err
	}
	if q.t, err = readLen(r, 4); err != nil {
		return q, err
	}
	if verify {
		if q.mac, err = r.readN(q.t); err != nil {
			return q, err
		}
	}
	format, err := r.readDigits(2)
	if err != nil {
		return q, err
	}
	f, err := readHMACField(r, format)
	if err != nil {
		return q, err
	}
	r.accept(';')
	n, err := readLen(r, 5)
	if err != nil {
		return q, err
	}
	if q.data, err = r.readN(n); err != nil {
		return q, err
	}
	if err := r.finish(); err != nil {
		return q, err
	}
	if err := checkFormatLMK(format, r.lmkID, errHMACFormat); err != nil {
		return q, err
	}
	if q.key, err = h.openHMAC(f, h.lmk); err != nil {
		return q, err
	}
	if format == hmacVariant {
		want, err := hashByID(hashID)
		if err != nil {
			return q, err
		}
		if want.id != q.key.hash.id {
			return q, model.Errorf(errHashID, "hash %s does not match the key's hash %s", hashID, q.key.hash.id)
		}
	}
	if size := q.key.hash.h.Size(); q.t < size/2 || q.t > size {
		return q, model.Errorf(errHMACLength, "HMAC length %d", q.t)
	}
	return q, nil
}

func (q hmacRequest) sum() []byte {
	m := hmac.New(q.key.hash.h.New, q.key.key)
	m.Write(q.data)
	return m.Sum(nil)[:q.t]
}

// hmacGenerate serves LQ: it returns the HMAC length 4N and the HMAC.
func (h *HSM) hmacGenerate(_ context.Context, r *fieldReader) (model.Response, error) {
	q, err := h.readHMACRequest(r, false)
	if err != nil {
		return model.Response{}, err
	}
	if !q.key.canGenerate() {
		return model.Response{}, model.Errorf(errHMACUsage, "key is not for HMAC generation")
	}
	return model.Response{Data: append([]byte(fmt.Sprintf("%04d", q.t)), q.sum()...)}, nil
}

// hmacVerify serves LS: 01 when the HMAC does not verify.
func (h *HSM) hmacVerify(_ context.Context, r *fieldReader) (model.Response, error) {
	q, err := h.readHMACRequest(r, true)
	if err != nil {
		return model.Response{}, err
	}
	if !q.key.canVerify() {
		return model.Response{}, model.Errorf(errHMACUsage, "key is not for HMAC verification")
	}
	if subtle.ConstantTimeCompare(q.sum(), q.mac) != 1 {
		return model.Response{}, model.Errorf(model.ErrVerification, "HMAC verification failed")
	}
	return model.Response{}, nil
}

// readTransportKey reads the HMAC key under a ZMK: 4N length + binary + ';'
// for transport formats 00–03, or 'FFFF' + a key block (Thales, its 'S' tag
// optional, or 'R' + TR-31) for 04 and 05.
func readTransportKey(r *fieldReader) ([]byte, *keyField, error) {
	if r.remaining() >= 4 && string(r.b[r.pos:r.pos+4]) == "FFFF" {
		r.pos += 4
		var kf keyField
		var err error
		if r.peek() == 'R' {
			kf, err = r.readKeyBlock('R')
		} else {
			kf, err = readBareBlock(r, 'S')
		}
		return nil, &kf, err
	}
	n, err := readLen(r, 4)
	if err != nil {
		return nil, nil, err
	}
	enc, err := r.readN(n)
	if err != nil {
		return nil, nil, err
	}
	if !r.accept(';') {
		return nil, nil, inputErr("';' expected after the HMAC key")
	}
	return enc, nil, nil
}

// importHMACKey serves LU: ZMK, the HMAC key under the ZMK, transport
// format 2N, key format (LMK) 2N, for transport formats 01–03 the hash
// identifier 2N, key use 2N and key length 4N, '%' + LMK ID and '#' + key
// block fields (usage, mode of use, key version number, exportability,
// optional blocks), required for key format 04 unless the key arrives in a
// key block.
//
// Transport formats: 00 the simulator's own structure (as under the LMK)
// encrypted with TDES-CBC and a zero IV; 01 and 03 the key zero-padded and
// encrypted with TDES-ECB; 02 the same with TDES-CBC; 04 a Thales key block;
// 05 a TR-31 key block with usage M7, algorithm H and an 'HM' block naming
// the hash. Formats 04 and 05 need key format 04.
func (h *HSM) importHMACKey(_ context.Context, r *fieldReader) (model.Response, error) {
	zf, err := r.readKey(32)
	if err != nil {
		return model.Response{}, err
	}
	enc, blk, err := readTransportKey(r)
	if err != nil {
		return model.Response{}, err
	}
	transport, err := r.readDigits(2)
	if err != nil {
		return model.Response{}, err
	}
	format, err := r.readDigits(2)
	if err != nil {
		return model.Response{}, err
	}
	var hashID, useField string
	var n int
	if transport == "01" || transport == "02" || transport == "03" {
		if hashID, err = r.readDigits(2); err != nil {
			return model.Response{}, err
		}
		if useField, err = r.readDigits(2); err != nil {
			return model.Response{}, err
		}
		if n, err = readLen(r, 4); err != nil {
			return model.Response{}, err
		}
	}
	if err := r.readLMKID(); err != nil {
		return model.Response{}, err
	}
	f, err := readHashFields(r)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if err := checkFormatLMK(format, r.lmkID, errHMACFormat); err != nil {
		return model.Response{}, err
	}
	isBlock := transport == "04" || transport == "05"
	switch {
	case transport > "05":
		return model.Response{}, model.Errorf(errTransportFormat, "invalid transport format %q", transport)
	case isBlock != (blk != nil):
		return model.Response{}, model.Errorf(errTransportFormat, "transport format %s does not match the key field", transport)
	case isBlock && format == hmacVariant:
		return model.Response{}, model.Errorf(errTransportFormat, "transport format %s needs a key block LMK", transport)
	}
	zmk, zmkAlg, err := h.kekKey(zf, model.KeyZMK, "BDN", 0)
	if err != nil {
		return model.Response{}, err
	}
	var k hmacKey
	switch transport {
	case "04", "05":
		if k, err = unwrapHMAC(zmk, *blk); err != nil {
			return model.Response{}, err
		}
	default:
		if zmkAlg == 'A' {
			return model.Response{}, model.Errorf(model.ErrKeyScheme, "an AES ZMK needs a key block transport format")
		}
		if len(enc) == 0 || len(enc)%8 != 0 {
			return model.Response{}, model.Errorf(errHMACKey, "HMAC key length %d", len(enc))
		}
		var clear []byte
		if transport == "00" || transport == "02" {
			clear, err = crypto.DecryptCBC(zmk, nil, enc)
		} else {
			clear, err = crypto.DecryptECB(zmk, enc)
		}
		if err != nil {
			return model.Response{}, model.Wrap(errHMACKey, err)
		}
		if transport == "00" {
			k, err = unpackHMAC(clear)
		} else {
			k, err = transportedKey(clear, hashID, useField, n)
		}
		if err != nil {
			return model.Response{}, err
		}
	}
	var hdr crypto.KeyBlockHeader
	if format == hmacKeyBlock {
		if f != nil {
			if f.export != 'N' && f.export != 'S' {
				return model.Response{}, model.Errorf(model.ErrExportability, "exportability must be N or S")
			}
		}
		if hdr, err = blockHeader(f, k); err != nil {
			return model.Response{}, err
		}
	}
	out, err := h.sealHMAC(format, r.lmkID, k, hdr)
	if err != nil {
		return model.Response{}, err
	}
	return model.Response{Data: []byte(out)}, nil
}

// transportedKey checks the fields of a key received in transport format
// 01–03 and cuts the key from its zero padding.
func transportedKey(clear []byte, hashID, useField string, n int) (hmacKey, error) {
	hh, err := hashByID(hashID)
	if err != nil {
		return hmacKey{}, err
	}
	if useField != "01" && useField != "02" && useField != "03" {
		return hmacKey{}, model.Errorf(errHMACUsage, "invalid HMAC key usage %q", useField)
	}
	if n < hh.h.Size()/2 || n > maxHMACKeyLen {
		return hmacKey{}, model.Errorf(errHMACLength, "HMAC key length %d", n)
	}
	if len(zeroPad8(make([]byte, n))) != len(clear) {
		return hmacKey{}, model.Errorf(errHMACKey, "HMAC key length %d does not match the data", n)
	}
	return hmacKey{hash: hh, use: useField[1], key: clear[:n]}, nil
}

// unwrapHMAC opens an HMAC key block under a ZMK. A TR-31 block must have
// usage M7, algorithm H and an 'HM' block; it is given the matching key
// block usage and loses the 'HM' block.
func unwrapHMAC(zmk []byte, kf keyField) (hmacKey, error) {
	hdr, key, err := unwrapKEK(zmk, kf)
	if err != nil {
		return hmacKey{}, err
	}
	if kf.Tag == 'R' {
		hm, _ := hdr.Block("HM")
		hh, ok := findHash(func(h hmacHash) bool { return h.tr31 == hm })
		if hdr.Usage != "M7" || !ok {
			return hmacKey{}, model.Errorf(errHMACUsage, "TR-31 key block %s/HM %q is not an HMAC key", hdr.Usage, hm)
		}
		hdr.Usage = hh.usage
		var opt []crypto.OptionalBlock
		for _, b := range hdr.Optional {
			if b.ID != "HM" && b.ID != "PB" {
				opt = append(opt, b)
			}
		}
		hdr.Optional = opt
	}
	return fromHeader(hdr, key)
}

// exportHMACKey serves LW: ZMK, key format (LMK) 2N, transport format 2N,
// key length and key under the LMK, '%' + LMK ID and '&' + 'N' (the
// exported key block becomes non-exportable). It returns the key under the
// ZMK as LU takes it: 4N length + binary (with hash identifier, use and key
// length for 01–03), or a 4H length + key block for 04 and 'R' + TR-31 key
// block for 05. A key block with exportability 'N' does not export (AA);
// 'E' exports only in a key block.
func (h *HSM) exportHMACKey(_ context.Context, r *fieldReader) (model.Response, error) {
	zf, err := r.readKey(32)
	if err != nil {
		return model.Response{}, err
	}
	format, err := r.readDigits(2)
	if err != nil {
		return model.Response{}, err
	}
	transport, err := r.readDigits(2)
	if err != nil {
		return model.Response{}, err
	}
	f, err := readHMACField(r, format)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.readLMKID(); err != nil {
		return model.Response{}, err
	}
	noExport := false
	if r.accept('&') {
		c, err := r.readN(1)
		if err != nil {
			return model.Response{}, err
		}
		if c[0] != 'N' {
			return model.Response{}, model.Errorf(model.ErrExportability, "modified exportability must be N")
		}
		noExport = true
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if err := checkFormatLMK(format, r.lmkID, errHMACFormat); err != nil {
		return model.Response{}, err
	}
	isBlock := transport == "04" || transport == "05"
	switch {
	case transport > "05":
		return model.Response{}, model.Errorf(errTransportFormat, "invalid transport format %q", transport)
	case isBlock && format == hmacVariant:
		return model.Response{}, model.Errorf(errTransportFormat, "transport format %s needs a key block LMK", transport)
	}
	k, err := h.openHMAC(f, h.lmk)
	if err != nil {
		return model.Response{}, err
	}
	if k.hdr != nil {
		switch {
		case k.hdr.Exportability == 'N':
			return model.Response{}, model.Errorf(model.ErrExportability, "key is not exportable")
		case k.hdr.Exportability == 'E' && !isBlock:
			return model.Response{}, model.Errorf(model.ErrExportability, "key may only be exported in a key block")
		}
	}
	zmk, zmkAlg, err := h.kekKey(zf, model.KeyZMK, "BEN", 0)
	if err != nil {
		return model.Response{}, err
	}
	if isBlock {
		hdr := *k.hdr
		if noExport {
			hdr.Exportability = 'N'
		}
		out, err := wrapHMAC(transport, zmk, zmkAlg, hdr, k)
		if err != nil {
			return model.Response{}, err
		}
		return model.Response{Data: []byte(out)}, nil
	}
	if zmkAlg == 'A' {
		return model.Response{}, model.Errorf(model.ErrKeyScheme, "an AES ZMK needs a key block transport format")
	}
	plain := k.pack()
	if transport != "00" {
		plain = zeroPad8(append([]byte(nil), k.key...))
	}
	var enc []byte
	if transport == "00" || transport == "02" {
		enc, err = crypto.EncryptCBC(zmk, nil, plain)
	} else {
		enc, err = crypto.EncryptECB(zmk, plain)
	}
	if err != nil {
		return model.Response{}, model.Wrap(model.ErrInternal, err)
	}
	out := fmt.Sprintf("%04d", len(enc)) + string(enc)
	if transport != "00" {
		out += fmt.Sprintf("%s0%c%04d", k.hash.id, k.use, len(k.key))
	}
	return model.Response{Data: []byte(out)}, nil
}

// wrapHMAC exports an HMAC key block under a ZMK: a Thales key block (04)
// or a TR-31 key block with usage M7 and an 'HM' block (05), each after its
// 4H length.
func wrapHMAC(transport string, zmk []byte, zmkAlg byte, hdr crypto.KeyBlockHeader, k hmacKey) (string, error) {
	if transport == "04" {
		b, err := exportBlock('S', zmk, zmkAlg, hdr, k.key, 0)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%04X", len(b)-1) + b[1:], nil
	}
	if len(zmk) == 8 {
		return "", model.Errorf(model.ErrWrappingKey, "a single-length key cannot wrap a key block")
	}
	hdr.Usage = "M7"
	hdr = hdr.WithBlock("HM", k.hash.tr31)
	hdr.Version, hdr.Reserved = 'B', "00"
	if zmkAlg == 'A' {
		hdr.Version = 'D'
	}
	b, err := crypto.WrapKeyBlock(crypto.KeyBlockTR31, zmk, hdr, k.key)
	if err != nil {
		return "", kbErr(err)
	}
	return fmt.Sprintf("%04X", len(b)) + "R" + b, nil
}

// translateHMACKey serves LY: input key format 2N (under the LMK in key
// change storage), output key format 2N (under the current LMK; 03 if
// invalid), key length and key, '%' + LMK ID and '#' + key block fields for
// output format 04. Only the Variant LMK can be in key change storage, so
// input format 04 returns 33.
func (h *HSM) translateHMACKey(_ context.Context, r *fieldReader) (model.Response, error) {
	in, err := r.readDigits(2)
	if err != nil {
		return model.Response{}, err
	}
	out, err := r.readDigits(2)
	if err != nil {
		return model.Response{}, err
	}
	fld, err := readHMACField(r, in)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.readLMKID(); err != nil {
		return model.Response{}, err
	}
	f, err := readHashFields(r)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if err := checkFormatLMK(out, r.lmkID, errTransportFormat); err != nil {
		return model.Response{}, err
	}
	if in == hmacKeyBlock {
		return model.Response{}, model.Errorf(model.ErrKeyChangeStorage, "no old key block LMK in key change storage")
	}
	old, err := h.oldLMK()
	if err != nil {
		return model.Response{}, err
	}
	k, err := h.openHMAC(fld, old)
	if err != nil {
		return model.Response{}, err
	}
	var hdr crypto.KeyBlockHeader
	if out == hmacKeyBlock {
		if hdr, err = blockHeader(f, k); err != nil {
			return model.Response{}, err
		}
	} else if f != nil {
		return model.Response{}, inputErr("key block fields with output format 00")
	}
	res, err := h.sealHMAC(out, r.lmkID, k, hdr)
	if err != nil {
		return model.Response{}, err
	}
	return model.Response{Data: []byte(res)}, nil
}
