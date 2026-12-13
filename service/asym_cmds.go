package service

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"math/big"
	"strconv"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// registerAsym registers the RSA and ECC commands.
func (h *HSM) registerAsym() {
	h.handlers["EI"] = h.generateRSA
	h.handlers["FY"] = h.generateECC
	h.handlers["EO"] = h.importPublicKey
	h.handlers["EW"] = h.sign
	h.handlers["EY"] = h.verifySignature
	h.handlers["GI"] = h.importUnderRSA
	h.handlers["GK"] = h.exportUnderRSA
}

const (
	rsaMaxBitsVariant = 2048 // larger keys need the AES key block LMK (48)
	defaultExponent   = 65537
)

// generateRSA: EI (generate an RSA key pair).
// Fields: key type indicator 1N ('0'-'5'), modulus length 4N (bits),
// public key encoding 2N ('01' unsigned, '02' two's complement), optional
// exponent length 4N (bits) and exponent nB (default 65537), ['%' LMK ID],
// ['#' key version number 2N, optional blocks], ['&' exportability].
// Returns the DER public key, then the private key: 4N length and the key
// under LMK pair 34-35, or 'FFFF' and a key block. Errors: 03 encoding, 04
// modulus length, 05 key type, 06 exponent length, 08 even exponent, 48 a
// key over 2048 bits without the AES key block LMK.
func (h *HSM) generateRSA(_ context.Context, r *fieldReader) (model.Response, error) {
	kti, err := r.readN(1)
	if err != nil {
		return model.Response{}, err
	}
	if kti[0] < rsaSignOnly || kti[0] > rsaPIN {
		return model.Response{}, model.Errorf(errHashID, "invalid key type indicator %q", kti)
	}
	s, err := r.readDigits(4)
	if err != nil {
		return model.Response{}, model.Errorf(errPrivateKeyFlag, "invalid modulus length")
	}
	bits, _ := strconv.Atoi(s)
	if bits < crypto.RSAMinBits || bits > crypto.RSAMaxBits {
		return model.Response{}, model.Errorf(errPrivateKeyFlag, "modulus length %d out of range", bits)
	}
	enc, err := r.readString(2)
	if err != nil || (enc != "01" && enc != "02") {
		return model.Response{}, model.Errorf(errPrivateKeyType, "invalid public key encoding %q", enc)
	}
	e := big.NewInt(defaultExponent)
	if c := r.peek(); c >= '0' && c <= '9' {
		if e, err = readExponent(r); err != nil {
			return model.Response{}, err
		}
	}
	if err := r.readLMKID(); err != nil {
		return model.Response{}, err
	}
	f := kbFields{kvn: "00", export: 'N'}
	block := r.accept('#')
	if block {
		if f.kvn, err = r.readDigits(2); err != nil {
			return model.Response{}, model.Errorf(model.ErrKeyVersionNumber, "invalid key version number")
		}
		if f.optional, err = readOptionalBlocks(r, maxOptionalGen); err != nil {
			return model.Response{}, err
		}
	}
	if r.accept('&') {
		x, err := r.readN(1)
		if err != nil {
			return model.Response{}, err
		}
		if f.export = x[0]; f.export != 'N' && f.export != 'S' {
			return model.Response{}, model.Errorf(model.ErrExportability, "invalid exportability %q", x)
		}
		block = true
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	var lmk *KeyBlockLMK
	if block || (r.lmkID != "" && r.lmkID != VariantLMKID) {
		if lmk, err = h.outputKBLMK(r.lmkID); err != nil {
			return model.Response{}, err
		}
	}
	if bits > rsaMaxBitsVariant && (lmk == nil || lmk.version != crypto.KeyBlockVersionAES) {
		return model.Response{}, model.Errorf(model.ErrAESUnderDESLMK, "a %d-bit key needs the AES key block LMK", bits)
	}
	k, err := crypto.GenerateRSAKey(bits, e)
	if err != nil {
		return model.Response{}, model.Wrap(model.ErrInternal, err)
	}
	pub := string(crypto.MarshalRSAPublicKey(&k.PublicKey, enc == "02"))
	if lmk == nil {
		priv, err := h.variantPrivate(kti[0], k)
		if err != nil {
			return model.Response{}, err
		}
		return ok(pub, priv)
	}
	f.usage, f.mode = privKeyUsage(kti[0])
	priv, err := wrapPrivate(lmk, f.header('R'), x509.MarshalPKCS1PrivateKey(k))
	if err != nil {
		return model.Response{}, err
	}
	return ok(pub, "FFFF", priv)
}

// readExponent reads EI's public exponent: a 4N length in bits and the
// exponent, big-endian, in as many bytes as the length needs.
func readExponent(r *fieldReader) (*big.Int, error) {
	s, err := r.readDigits(4)
	if err != nil {
		return nil, model.Errorf(errSignatureID, "invalid exponent length")
	}
	n, _ := strconv.Atoi(s)
	if n < 2 || n > 31 {
		return nil, model.Errorf(errSignatureID, "public exponent of %d bits is not supported", n)
	}
	b, err := r.readN((n + 7) / 8)
	if err != nil {
		return nil, err
	}
	e := new(big.Int).SetBytes(b)
	if e.Bit(0) == 0 {
		return nil, model.Errorf(errEvenExponent, "public exponent is even")
	}
	if e.BitLen() != n || e.Cmp(big.NewInt(3)) < 0 {
		return nil, model.Errorf(errSignatureID, "public exponent does not have %d bits", n)
	}
	return e, nil
}

// generateECC: FY (generate an ECC key pair). It needs the AES key block
// LMK (A1).
// Fields: version '01', curve reference 2H ('00' P-256, '01' P-384, '02'
// P-521), [';' key generation method 1N], key encoding '03', ['%' LMK
// ID], '#' mode of use 1A, key version number 2N, exportability 1A,
// optional blocks. Returns the public key length 4N, the SubjectPublicKeyInfo
// DER and the private key block (usage 03, algorithm E). Errors: D2 curve,
// D3 encoding, E0 version, E1 generation method.
func (h *HSM) generateECC(_ context.Context, r *fieldReader) (model.Response, error) {
	v, err := r.readString(2)
	if err != nil || v != "01" {
		return model.Response{}, model.Errorf(errCommandVersion, "invalid command version %q", v)
	}
	ref, err := r.readHex(2)
	if err != nil {
		return model.Response{}, model.Errorf(errCurve, "invalid curve reference")
	}
	curve, err := crypto.ECCCurve(ref)
	if err != nil {
		return model.Response{}, model.Wrap(errCurve, err)
	}
	if r.accept(';') {
		m, err := r.readN(1)
		if err != nil || (m[0] != '0' && m[0] != '1') {
			return model.Response{}, model.Errorf(errKeyGenMethod, "invalid key generation method")
		}
	}
	if enc, err := r.readString(2); err != nil || enc != "03" {
		return model.Response{}, model.Errorf(errKeyEncoding, "invalid key encoding %q", enc)
	}
	if err := r.readLMKID(); err != nil {
		return model.Response{}, err
	}
	if !r.accept('#') {
		return model.Response{}, inputErr("key block fields required")
	}
	f, err := readKBTail(r)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	lmk, err := h.requireAESKeyBlockLMK(r.lmkID)
	if err != nil {
		return model.Response{}, err
	}
	k, err := crypto.GenerateECCKey(curve)
	if err != nil {
		return model.Response{}, model.Wrap(model.ErrInternal, err)
	}
	pub, err := crypto.MarshalECCPublicKey(&k.PublicKey)
	if err != nil {
		return model.Response{}, model.Wrap(model.ErrInternal, err)
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return model.Response{}, model.Wrap(model.ErrInternal, err)
	}
	f.usage = "03"
	priv, err := wrapPrivate(lmk, f.header('E'), der)
	if err != nil {
		return model.Response{}, err
	}
	return ok(fmt.Sprintf("%04d", len(pub)), string(pub), priv)
}

// readKBTail reads mode of use 1A, key version number 2N, exportability 1A
// and the optional blocks: the key block fields of the asymmetric commands,
// which take the usage from the key.
func readKBTail(r *fieldReader) (kbFields, error) {
	var f kbFields
	m, err := r.readN(1)
	if err != nil {
		return f, err
	}
	f.mode = m[0]
	if f.kvn, err = r.readString(2); err != nil {
		return f, err
	}
	x, err := r.readN(1)
	if err != nil {
		return f, err
	}
	f.export = x[0]
	f.optional, err = readOptionalBlocks(r, maxOptionalGen)
	return f, err
}

// importPublicKey: EO (import a public key).
// Fields: encoding 2N ('01'/'02' RSA, '03' ECC), the DER public key, then
// for the Variant LMK optional authentication data ['~'], ['%' LMK ID], or
// for a key block LMK '#' mode of use 1A, key version number 2N,
// exportability 1A and optional blocks. Returns the 4B MAC and the public
// key, or the public key block (usage 02). Errors: 03 encoding, 04 an RSA
// key that does not follow the encoding, D4 an invalid ECC key.
func (h *HSM) importPublicKey(_ context.Context, r *fieldReader) (model.Response, error) {
	enc, err := r.readString(2)
	if err != nil || (enc != "01" && enc != "02" && enc != "03") {
		return model.Response{}, model.Errorf(errPrivateKeyType, "invalid public key encoding %q", enc)
	}
	bad := errPrivateKeyFlag
	if enc == "03" {
		bad = errECCPublicKey
	}
	der, err := readDER(r, bad)
	if err != nil {
		return model.Response{}, err
	}
	alg := byte('R')
	if enc == "03" {
		alg = 'E'
		if _, err := crypto.ParseECCPublicKey(der); err != nil {
			return model.Response{}, model.Errorf(errECCPublicKey, "invalid ECC public key")
		}
	} else if _, err := crypto.ParseRSAPublicKey(der, enc == "02"); err != nil {
		return model.Response{}, model.Errorf(errPrivateKeyFlag, "public key does not follow encoding %s", enc)
	}
	var auth []byte
	if c := r.peek(); c != '%' && c != '#' {
		auth = r.readUntil("~")
	}
	r.accept('~')
	if err := r.readLMKID(); err != nil {
		return model.Response{}, err
	}
	if !r.accept('#') {
		if err := r.finish(); err != nil {
			return model.Response{}, err
		}
		if r.lmkID != "" && r.lmkID != VariantLMKID {
			return model.Response{}, inputErr("key block fields required")
		}
		mac, err := h.publicKeyMAC(der, auth)
		if err != nil {
			return model.Response{}, err
		}
		return ok(string(mac), string(der))
	}
	f, err := readKBTail(r)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	lmk, err := h.outputKBLMK(r.lmkID)
	if err != nil {
		return model.Response{}, err
	}
	if alg == 'E' && lmk.version != crypto.KeyBlockVersionAES {
		return model.Response{}, model.Errorf(model.ErrLMKScheme, "ECC keys need the AES key block LMK")
	}
	b, err := wrapPublic(lmk, f.header(alg), der)
	if err != nil {
		return model.Response{}, err
	}
	return ok(b)
}

// sigParams are the hash and signature fields of EW and EY.
type sigParams struct {
	hash  string
	ecc   bool
	pad   string // RSA pad mode
	plain bool   // ECDSA r || s rather than DER
}

// readSigParams reads hash identifier 2N, signature identifier 2N ('01'
// RSA, '02' ECDSA), then the pad mode 2N ('01' PKCS#1 v1.5, '04' PSS) for
// RSA or the signature format 1N ('0' r || s, '1' DER) for ECDSA.
func readSigParams(r *fieldReader) (sigParams, error) {
	var p sigParams
	var err error
	if p.hash, err = r.readString(2); err != nil {
		return p, err
	}
	if _, err := crypto.Digest(p.hash, nil); err != nil {
		return p, model.Errorf(errHashID, "invalid hash identifier %q", p.hash)
	}
	id, err := r.readString(2)
	if err != nil {
		return p, err
	}
	switch id {
	case "01":
		if p.pad, err = r.readString(2); err != nil {
			return p, err
		}
		if p.pad != crypto.RSAPadPKCS1 && p.pad != crypto.RSAPadPSS {
			return p, model.Errorf(errPadMode, "invalid pad mode %q", p.pad)
		}
	case "02":
		p.ecc = true
		f, err := r.readN(1)
		if err != nil {
			return p, err
		}
		if f[0] != '0' && f[0] != '1' {
			return p, model.Errorf(errSigFormat, "invalid signature format %q", f)
		}
		p.plain = f[0] == '0'
	default:
		return p, model.Errorf(errSignatureID, "invalid signature identifier %q", id)
	}
	return p, nil
}

// sign: EW (generate a signature).
// Fields: hash identifier 2N, signature identifier 2N, pad mode 2N (RSA)
// or signature format 1N (ECDSA), data length 4N, data, ';', private key
// flag 2N ('99'), private key length 4N or 'FFFF', private key, ['%' LMK
// ID]. Returns the signature length 4N and the signature. Errors: 03 a key
// that cannot sign, 04 private key flag, 05 hash, 06 signature identifier,
// 07 pad mode, 74 DigestInfo (no-hash mode), 78 private key, 80 data
// length, DC signature format.
func (h *HSM) sign(_ context.Context, r *fieldReader) (model.Response, error) {
	p, err := readSigParams(r)
	if err != nil {
		return model.Response{}, err
	}
	data, err := readLengthData(r, model.ErrDataLength, false)
	if err != nil {
		return model.Response{}, err
	}
	k, err := h.readPrivateKey(r)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if !k.sign || (p.ecc && k.ecc == nil) || (!p.ecc && k.rsa == nil) {
		return model.Response{}, model.Errorf(errPrivateKeyType, "private key cannot make this signature")
	}
	var sig []byte
	if p.ecc {
		sig, err = crypto.SignECDSA(k.ecc, p.hash, p.plain, data)
	} else {
		sig, err = crypto.SignRSA(k.rsa, p.hash, p.pad, data)
	}
	if err != nil {
		return model.Response{}, asymErr(err)
	}
	return ok(fmt.Sprintf("%04d", len(sig)), string(sig))
}

// verifySignature: EY (validate a signature).
// Fields: hash identifier 2N, signature identifier 2N, pad mode 2N (RSA)
// or signature format 1N (ECDSA), signature length 4N, signature, ';', data
// length 4N, data, ';', then the 4B MAC, DER public key and optional
// authentication data ['~'] (Variant LMK) or a public key block (key
// block LMK), ['%' LMK ID]. Errors: 01 public key MAC, 02 signature, 04
// public key, 05 hash, 06 signature identifier, 07 pad mode, 74
// DigestInfo, 76 signature length, 77 signature block, 79 hash OID, 80
// data length, DC signature format.
func (h *HSM) verifySignature(_ context.Context, r *fieldReader) (model.Response, error) {
	p, err := readSigParams(r)
	if err != nil {
		return model.Response{}, err
	}
	sig, err := readLengthData(r, errLength76, false)
	if err != nil {
		return model.Response{}, err
	}
	data, err := readLengthData(r, model.ErrDataLength, false)
	if err != nil {
		return model.Response{}, err
	}
	modes := "VBN"
	if p.ecc {
		modes = "VN"
	}
	pub, err := h.readPublicKey(r, p.ecc, modes, "~", errPrivateKeyFlag)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if p.ecc {
		err = crypto.VerifyECDSA(pub.ecc, p.hash, p.plain, data, sig)
	} else {
		err = crypto.VerifyRSA(pub.rsa, p.hash, p.pad, data, sig)
	}
	if err != nil {
		return model.Response{}, asymErr(err)
	}
	return ok()
}

// rsaTransport are the encryption fields of GI and GK.
type rsaTransport struct {
	pad  string
	oaep crypto.OAEPParams
}

// readRSATransport reads encryption identifier '01', pad mode 2N ('01'
// PKCS#1 v1.5, '02' OAEP) and, for OAEP, MGF '01', MGF hash 2N and the
// encoding parameters: length 2N, parameters, ';'.
func readRSATransport(r *fieldReader) (rsaTransport, error) {
	var t rsaTransport
	if id, err := r.readString(2); err != nil || id != "01" {
		return t, model.Errorf(errSignatureID, "invalid encryption identifier %q", id)
	}
	var err error
	if t.pad, err = r.readString(2); err != nil {
		return t, err
	}
	switch t.pad {
	case crypto.RSAEncPKCS1:
		return t, nil
	case crypto.RSAEncOAEP:
	default:
		return t, model.Errorf(errPadMode, "invalid pad mode %q", t.pad)
	}
	if m, err := r.readString(2); err != nil || m != "01" {
		return t, model.Errorf(errOAEPMGF, "invalid mask generation function %q", m)
	}
	hid, err := r.readString(2)
	if err != nil {
		return t, err
	}
	if t.oaep.Hash, err = crypto.HashFor(hid); err != nil {
		return t, model.Errorf(errOAEPHash, "invalid MGF hash %q", hid)
	}
	s, err := r.readDigits(2)
	if err != nil {
		return t, model.Errorf(errOAEPParam, "invalid parameter length")
	}
	n, _ := strconv.Atoi(s)
	if t.oaep.Label, err = r.readN(n); err != nil || !r.accept(';') {
		return t, model.Errorf(errOAEPParam, "invalid encoding parameters")
	}
	return t, nil
}

// readTransportKeyType reads the 'PPVV' key type of GI and GK (LMK pair and
// variant), or 'FFFF' for a key block LMK, which returns a zero KeyType.
func readTransportKeyType(r *fieldReader) (model.KeyType, bool, error) {
	s, err := r.readString(4)
	if err != nil {
		return model.KeyType{}, false, err
	}
	if s == "FFFF" {
		return model.KeyType{}, true, nil
	}
	pair, err1 := strconv.Atoi(s[:2])
	v, err2 := strconv.Atoi(s[2:])
	if err1 != nil || err2 != nil || !isDigitsOnly([]byte(s)) {
		return model.KeyType{}, false, model.Errorf(errHashID, "invalid key type %q", s)
	}
	kt, err := model.KeyTypeForPair(pair, v)
	if err != nil {
		return model.KeyType{}, false, model.Wrap(errHashID, err)
	}
	return kt, false, nil
}

// legacyKeyData is key data block type 01: the key and an IV.
type legacyKeyData struct {
	Key []byte
	IV  []byte
}

// readKeyDataBlockType reads the optional '=' (GI) or ';' (GK) and key data
// block type. Types 01 (key and IV), 03 (key only) and, for GK, 05 (key and
// an 8-byte IV) are supported; 02 and 04 return 81.
func readKeyDataBlockType(r *fieldReader, delim byte, allowed string) (string, error) {
	if !r.accept(delim) {
		return "01", nil
	}
	t, err := r.readString(2)
	if err != nil {
		return "", err
	}
	for i := 0; i+2 <= len(allowed); i += 2 {
		if allowed[i:i+2] == t {
			return t, nil
		}
	}
	return "", model.Errorf(errKeyDataBlock, "key data block type %q is not supported", t)
}

// importUnderRSA: GI (import a key, or data, encrypted under an RSA public
// key).
// Fields: encryption identifier '01', pad mode 2N, [OAEP fields], key type
// 'PPVV' or 'FFFF', data block length 4N, data block, ';', private key flag
// '99', private key length and key, [';' import key type 1N ('0' DES, '1'
// AES), key scheme 1A, [KCV type 1N]], ['=' key data block type 2N],
// ['%' LMK ID], ['#' usage 2A, mode of use 1A, key version number 2N,
// exportability 1A, optional blocks]. Returns the IV (type 01), the key
// under the LMK and its check value; with a data private key (type '4',
// usage 06) the data length 4N and the data. Signature and HMAC fields are
// not supported.
func (h *HSM) importUnderRSA(_ context.Context, r *fieldReader) (model.Response, error) {
	t, err := readRSATransport(r)
	if err != nil {
		return model.Response{}, err
	}
	kt, toBlock, err := readTransportKeyType(r)
	if err != nil {
		return model.Response{}, err
	}
	if r.peek() == '=' {
		return model.Response{}, inputErr("signed key import is not supported")
	}
	enc, err := readLengthData(r, model.ErrDataLength, false)
	if err != nil {
		return model.Response{}, err
	}
	k, err := h.readPrivateKey(r)
	if err != nil {
		return model.Response{}, err
	}
	isAES, scheme, kcvDigits := false, byte(0), 16
	if r.accept(';') {
		x, err := r.readN(2)
		if err != nil {
			return model.Response{}, err
		}
		if x[0] != '0' && x[0] != '1' {
			return model.Response{}, model.Errorf(errHashID, "invalid import key type %q", x[:1])
		}
		isAES, scheme = x[0] == '1', x[1]
		if c := r.peek(); c == '0' || c == '1' {
			r.pos++
			if c == '1' {
				kcvDigits = 6
			}
		}
	}
	if r.peek() == '|' {
		return model.Response{}, inputErr("HMAC key import is not supported")
	}
	kdb, err := readKeyDataBlockType(r, '=', "0103")
	if err != nil {
		return model.Response{}, err
	}
	if err := r.readLMKID(); err != nil {
		return model.Response{}, err
	}
	var f kbFields
	if toBlock {
		if !r.accept('#') {
			return model.Response{}, inputErr("key block fields required")
		}
		if f, err = readKBHeaderFields(r, false, maxOptionalGen); err != nil {
			return model.Response{}, err
		}
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if isAES && !toBlock {
		return model.Response{}, model.Errorf(errHashID, "AES keys need a key block LMK")
	}
	if k.rsa == nil || !k.decrypt {
		return model.Response{}, model.Errorf(errPrivateKeyType, "private key cannot decrypt")
	}
	clear, err := crypto.RSADecrypt(k.rsa, t.pad, t.oaep, enc)
	if err != nil {
		code := errClearBlock
		if t.pad == crypto.RSAEncOAEP {
			code = errOAEP
		}
		return model.Response{}, model.Wrap(code, err)
	}
	if k.data {
		return ok(fmt.Sprintf("%04d", len(clear)), string(clear))
	}
	key, iv, err := parseKeyData(kdb, clear, isAES)
	if err != nil {
		return model.Response{}, err
	}
	var underLMK string
	if toBlock {
		lmk, err := h.outputKBLMK(r.lmkID)
		if err != nil {
			return model.Response{}, err
		}
		alg := byte('A')
		if !isAES {
			key, alg = crypto.FixParity(key), desAlgorithm(key)
		}
		hdr := f.header(alg)
		if err := checkHeader(hdr); err != nil {
			return model.Response{}, err
		}
		if underLMK, err = lmk.wrap(hdr, key); err != nil {
			return model.Response{}, err
		}
	} else {
		key = crypto.FixParity(key)
		if underLMK, err = h.encodeLMK(kt, key, scheme); err != nil {
			return model.Response{}, err
		}
	}
	return ok(upperHex(iv), underLMK, checkOf(key, isAES, kcvDigits))
}

// parseKeyData extracts the key (and IV) from a decrypted key data block.
func parseKeyData(kdb string, clear []byte, isAES bool) (key, iv []byte, err error) {
	ivLen := crypto.BlockSize
	if isAES {
		ivLen = crypto.AESBlockSize
	}
	key = clear
	if kdb == "01" {
		var d legacyKeyData
		rest, err := asn1.Unmarshal(clear, &d)
		if err != nil || len(rest) != 0 || len(d.IV) != ivLen {
			return nil, nil, model.Errorf(errClearBlock, "invalid key data block")
		}
		key, iv = d.Key, d.IV
	}
	n := len(key)
	if (isAES && n != 16 && n != 24 && n != 32) || (!isAES && n != 8 && n != 16 && n != 24) {
		return nil, nil, model.Errorf(errClearBlock, "invalid key length %d", n)
	}
	return key, iv, nil
}

// exportUnderRSA: GK (export a key encrypted under an RSA public key).
// Fields: encryption identifier '01', pad mode 2N, [OAEP fields], key type
// 'PPVV' or 'FFFF', DES key flag 1N ('0'-'2', single to triple length) or
// 'F' (key block), the key under the LMK, its check value (16H DES, 6H
// AES), the 4B MAC, DER public key and optional authentication data ['~']
// or a public key block, [';' key data block type 2N], ['%' LMK ID].
// Returns the IV (types 01 and 05), the encrypted key length 4N and the
// encrypted key. Errors: 01 public key MAC, 02 check value, 10 key parity,
// 50 public key, 56 DES key flag, 76 key data too long, 81 key data block
// type. Signature and HMAC fields are not supported.
func (h *HSM) exportUnderRSA(_ context.Context, r *fieldReader) (model.Response, error) {
	t, err := readRSATransport(r)
	if err != nil {
		return model.Response{}, err
	}
	kt, fromBlock, err := readTransportKeyType(r)
	if err != nil {
		return model.Response{}, err
	}
	if r.peek() == '=' {
		return model.Response{}, inputErr("signed key export is not supported")
	}
	flag, err := r.readN(1)
	if err != nil {
		return model.Response{}, err
	}
	var key []byte
	isAES := false
	if fromBlock {
		if flag[0] != 'F' || r.peek() != 'S' {
			return model.Response{}, model.Errorf(errDESKeyFlag, "invalid DES key flag %q", flag)
		}
		kf, err := r.readKey(0)
		if err != nil {
			return model.Response{}, err
		}
		hdr, k, _, err := h.unwrapLMK(kf)
		if err != nil {
			return model.Response{}, err
		}
		if hdr.Exportability == 'N' {
			return model.Response{}, model.Errorf(model.ErrExportability, "key is not exportable")
		}
		if hdr.Algorithm != 'A' && hdr.Algorithm != 'D' && hdr.Algorithm != 'T' {
			return model.Response{}, model.Errorf(model.ErrAlgorithm, "algorithm %c is not DES or AES", hdr.Algorithm)
		}
		key, isAES = k, hdr.Algorithm == 'A'
	} else {
		if flag[0] < '0' || flag[0] > '2' {
			return model.Response{}, model.Errorf(errDESKeyFlag, "invalid DES key flag %q", flag)
		}
		want := 8 * int(flag[0]-'0'+1)
		kf, err := r.readKey(2 * want)
		if err != nil {
			return model.Response{}, err
		}
		if key, err = h.lmkKey(kt, kf, model.ErrSourceParity); err != nil {
			return model.Response{}, err
		}
		if len(key) != want {
			return model.Response{}, model.Errorf(errDESKeyFlag, "DES key flag %q does not match a %d-byte key", flag, len(key))
		}
	}
	digits := 16
	if isAES {
		digits = kbKCVDigits
	}
	check, err := r.readHex(digits)
	if err != nil {
		return model.Response{}, err
	}
	if check != checkOf(key, isAES, digits) {
		return model.Response{}, model.Errorf(errSignature, "check value does not verify")
	}
	pub, err := h.readPublicKey(r, false, "EBN", "~;", errPublicKeyRules)
	if err != nil {
		return model.Response{}, err
	}
	r.accept('~')
	kdb, err := readKeyDataBlockType(r, ';', "010305")
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	block, iv := key, []byte(nil)
	if kdb != "03" {
		n := crypto.BlockSize
		if isAES && kdb == "01" {
			n = crypto.AESBlockSize
		}
		if iv, err = crypto.RandomBytes(n); err != nil {
			return model.Response{}, model.Wrap(model.ErrInternal, err)
		}
		if block, err = asn1.Marshal(legacyKeyData{Key: key, IV: iv}); err != nil {
			return model.Response{}, model.Wrap(model.ErrInternal, err)
		}
	}
	enc, err := crypto.RSAEncrypt(pub.rsa, t.pad, t.oaep, block)
	if err != nil {
		return model.Response{}, model.Wrap(errLength76, err)
	}
	return ok(upperHex(iv), fmt.Sprintf("%04d", len(enc)), string(enc))
}

// checkOf is the check value of a DES or AES key with the given digits.
func checkOf(key []byte, isAES bool, digits int) string {
	if isAES {
		v, err := crypto.AESCheckValue(key, digits)
		if err != nil {
			return ""
		}
		return v
	}
	return kcv(key, digits)
}
