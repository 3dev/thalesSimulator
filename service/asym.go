package service

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// Shared support for the RSA and ECC commands (EI, FY, EO, EW, EY, GI, GK).
//
// RSA private keys under the Variant LMK use the simulator's own format:
// the key type indicator, a 2-byte length and the PKCS#1 DER of the key,
// zero padded and encrypted with 3DES-CBC under LMK pair 34-35. Under a key
// block LMK, private keys are key blocks (algorithm 'R' or 'E') holding the
// PKCS#1 or SEC 1 DER. Public keys are authenticated, not encrypted: under
// the Variant LMK by a 4-byte MAC with LMK pair 36-37, under a key block LMK
// by a key block whose key data is the clear DER.

// Error codes of the asymmetric commands. Their meaning depends on the
// command, so they are named by their most common use.
const (
	errSignature      = "02" // signature (or check value) verification failure
	errPrivateKeyType = "03" // private key type; public key encoding (EI, EO)
	errPrivateKeyFlag = "04" // private key flag; public key encoding rules (EO, EW, EY); key length (EI)
	errHashID         = "05" // hash identifier; key type (EI, GI, GK)
	errSignatureID    = "06" // signature or encryption identifier; exponent length (EI)
	errPadMode        = "07" // pad mode
	errEvenExponent   = "08" // public exponent is even (EI)
	errPublicKeyRules = "50" // public key encoding (GI, GK)
	errDESKeyFlag     = "56" // DES key flag (GK)
	errDigestInfo     = "74" // DigestInfo syntax (no-hash mode)
	errLength76       = "76" // public key, hash or key data block length
	errClearBlock     = "77" // clear data block
	errPrivateKeyLen  = "78" // private key length
	errHashOID        = "79" // hash algorithm OID
	errKeyDataBlock   = "81" // key data block type
	errOAEPMGF        = "85"
	errOAEPHash       = "86"
	errOAEPParam      = "87"
	errOAEP           = "88"
	errCurve          = "D2" // curve reference
	errKeyEncoding    = "D3" // key encoding (FY)
	errECCPublicKey   = "D4" // ECC public key (EO)
	errPublicKeyBlock = "DA" // public key block (EY)
	errSigFormat      = "DC" // ECDSA signature format
	errCommandVersion = "E0"
	errKeyGenMethod   = "E1"
)

// RSA key type indicators: what a private key may be used for.
const (
	rsaSignOnly = '0'
	rsaKeyMgmt  = '1'
	rsaBoth     = '2'
	rsaICC      = '3'
	rsaData     = '4' // e.g. TLS pre-master secrets
	rsaPIN      = '5'
)

// privKeyUsage maps a key type indicator to the key block usage and mode of
// use of the private key.
func privKeyUsage(kti byte) (usage string, mode byte) {
	switch kti {
	case rsaICC:
		return "04", 'S'
	case rsaPIN:
		return "05", 'D'
	case rsaData:
		return "06", 'N'
	case rsaKeyMgmt:
		return "03", 'D'
	case rsaBoth:
		return "03", 'N'
	}
	return "03", 'S'
}

// asymKey is a decrypted private key with what it may be used for.
type asymKey struct {
	rsa     *rsa.PrivateKey
	ecc     *ecdsa.PrivateKey
	sign    bool // may sign
	decrypt bool // may decrypt (import keys or data)
	data    bool // decrypts data rather than keys (type '4', usage 06)
}

// variantPrivate encrypts an RSA private key under LMK pair 34-35 in the
// simulator's format and returns the 4N length and the key.
func (h *HSM) variantPrivate(kti byte, k *rsa.PrivateKey) (string, error) {
	der := x509.MarshalPKCS1PrivateKey(k)
	clear := append([]byte{kti, 0, 0}, der...)
	binary.BigEndian.PutUint16(clear[1:], uint16(len(der)))
	for len(clear)%crypto.BlockSize != 0 {
		clear = append(clear, 0)
	}
	enc, err := h.lmk.EncryptData(model.KeyRSAPrivate, clear)
	if err != nil {
		return "", model.Wrap(model.ErrInternal, err)
	}
	return fmt.Sprintf("%04d", len(enc)) + string(enc), nil
}

// readPrivateKey reads the private key flag ('99' only: there is no key
// storage, so an index returns 04), the key length (4N, or 'FFFF' before a
// key block) and the key, and decrypts it.
func (h *HSM) readPrivateKey(r *fieldReader) (asymKey, error) {
	flag, err := r.readDigits(2)
	if err != nil {
		return asymKey{}, err
	}
	if flag != "99" {
		return asymKey{}, model.Errorf(errPrivateKeyFlag, "private key flag %s: no stored private keys", flag)
	}
	if r.peek() == 'F' {
		if s, err := r.readString(4); err != nil || s != "FFFF" {
			return asymKey{}, model.Errorf(errPrivateKeyLen, "invalid private key length")
		}
		if r.peek() != 'S' {
			return asymKey{}, model.Errorf(model.ErrKeyScheme, "private key is not a key block")
		}
		kf, err := r.readKeyBlock('S')
		if err != nil {
			return asymKey{}, err
		}
		return h.blockPrivate(kf)
	}
	n, err := r.readDigits(4)
	if err != nil {
		return asymKey{}, model.Errorf(errPrivateKeyLen, "invalid private key length")
	}
	l, _ := strconv.Atoi(n)
	enc, err := r.readN(l)
	if err != nil {
		return asymKey{}, model.Errorf(errPrivateKeyLen, "private key shorter than %d bytes", l)
	}
	return h.decryptVariantPrivate(enc)
}

// decryptVariantPrivate decrypts a private key in the simulator's Variant
// LMK format.
func (h *HSM) decryptVariantPrivate(enc []byte) (asymKey, error) {
	if len(enc) == 0 || len(enc)%crypto.BlockSize != 0 {
		return asymKey{}, model.Errorf(errPrivateKeyLen, "private key length %d", len(enc))
	}
	clear, err := h.lmk.DecryptData(model.KeyRSAPrivate, enc)
	if err != nil {
		return asymKey{}, model.Wrap(model.ErrInternal, err)
	}
	n := int(binary.BigEndian.Uint16(clear[1:3]))
	if n > len(clear)-3 {
		return asymKey{}, model.Errorf(errPrivateKeyLen, "private key does not decrypt")
	}
	k, err := x509.ParsePKCS1PrivateKey(clear[3 : 3+n])
	if err != nil {
		return asymKey{}, model.Errorf(errPrivateKeyLen, "private key does not decrypt: %v", err)
	}
	switch kti := clear[0]; kti {
	case rsaSignOnly, rsaICC:
		return asymKey{rsa: k, sign: true}, nil
	case rsaKeyMgmt, rsaPIN:
		return asymKey{rsa: k, decrypt: true}, nil
	case rsaBoth:
		return asymKey{rsa: k, sign: true, decrypt: true}, nil
	case rsaData:
		return asymKey{rsa: k, decrypt: true, data: true}, nil
	}
	return asymKey{}, model.Errorf(errPrivateKeyType, "invalid private key type")
}

// blockPrivate decrypts a private key held in a key block under the LMK.
func (h *HSM) blockPrivate(kf keyField) (asymKey, error) {
	hdr, der, _, err := h.unwrapLMK(kf)
	if err != nil {
		return asymKey{}, err
	}
	if hdr.Usage < "03" || hdr.Usage > "06" {
		return asymKey{}, model.Errorf(model.ErrKeyUsage, "key usage %s is not a private key", hdr.Usage)
	}
	var k asymKey
	switch hdr.Algorithm {
	case 'R':
		k.rsa, err = x509.ParsePKCS1PrivateKey(der)
	case 'E':
		k.ecc, err = x509.ParseECPrivateKey(der)
	default:
		return asymKey{}, model.Errorf(model.ErrAlgorithm, "algorithm %c is not RSA or ECC", hdr.Algorithm)
	}
	if err != nil {
		return asymKey{}, model.Errorf(errPrivateKeyLen, "private key does not decode: %v", err)
	}
	m := hdr.ModeOfUse
	k.sign = m == 'S' || m == 'N' || m == 'B'
	k.decrypt = m == 'D' || m == 'N' || m == 'B'
	k.data = hdr.Usage == "06"
	return k, nil
}

// wrapPrivate protects a private key under a key block LMK.
func wrapPrivate(lmk *KeyBlockLMK, hdr crypto.KeyBlockHeader, der []byte) (string, error) {
	if err := checkHeader(hdr); err != nil {
		return "", err
	}
	return lmk.wrap(hdr, der)
}

// publicKeyMAC is the 4-byte MAC that authenticates a public key and its
// authentication data under the Variant LMK.
func (h *HSM) publicKeyMAC(der, auth []byte) ([]byte, error) {
	mac, err := h.lmk.MAC(model.KeyPublicMAC, append(append([]byte{}, der...), auth...))
	if err != nil {
		return nil, model.Wrap(model.ErrInternal, err)
	}
	return mac[:4], nil
}

// pubKey is a public key from a command: exactly one of rsa and ecc is set.
type pubKey struct {
	rsa *rsa.PublicKey
	ecc *ecdsa.PublicKey
}

// readDER reads a DER element and returns it.
func readDER(r *fieldReader, code string) ([]byte, error) {
	n, err := crypto.DERLength(r.b[r.pos:])
	if err != nil {
		return nil, model.Errorf(code, "public key is not DER")
	}
	return r.readN(n)
}

// readPublicKey reads an authenticated public key: under the Variant LMK a
// 4B MAC, the DER key and authentication data up to one of stop (or the
// end); under a key block LMK an 'S' public key block (usage 02) whose mode
// of use is in modes. ecc selects the key's algorithm. badKey is the
// command's error for a key that does not decode.
func (h *HSM) readPublicKey(r *fieldReader, ecc bool, modes, stop, badKey string) (pubKey, error) {
	// A MAC is binary, so it could begin like a key block; also requiring a
	// key block version and a 4-digit length makes that vanishingly rare.
	if r.peek() == 'S' && r.remaining() > 6 && (r.b[r.pos+1] == crypto.KeyBlockVersionDES ||
		r.b[r.pos+1] == crypto.KeyBlockVersionAES) && isDigitsOnly(r.b[r.pos+2:r.pos+6]) {
		kf, err := r.readKeyBlock('S')
		if err != nil {
			return pubKey{}, err
		}
		return h.blockPublic(kf, ecc, modes, badKey)
	}
	mac, err := r.readN(4)
	if err != nil {
		return pubKey{}, err
	}
	der, err := readDER(r, badKey)
	if err != nil {
		return pubKey{}, err
	}
	auth := r.readUntil(stop)
	want, err := h.publicKeyMAC(der, auth)
	if err != nil {
		return pubKey{}, err
	}
	if subtle.ConstantTimeCompare(want, mac) != 1 {
		return pubKey{}, model.Errorf(model.ErrVerification, "public key MAC does not verify")
	}
	return parsePublic(der, ecc, badKey)
}

// parsePublic decodes a DER public key: an RSAPublicKey in either INTEGER
// form, or an ECC SubjectPublicKeyInfo.
func parsePublic(der []byte, ecc bool, badKey string) (pubKey, error) {
	if ecc {
		k, err := crypto.ParseECCPublicKey(der)
		if err != nil {
			return pubKey{}, model.Errorf(badKey, "invalid ECC public key")
		}
		return pubKey{ecc: k}, nil
	}
	k, err := crypto.ParseRSAPublicKey(der, true)
	if err != nil {
		if k, err = crypto.ParseRSAPublicKey(der, false); err != nil {
			return pubKey{}, model.Errorf(badKey, "invalid RSA public key")
		}
	}
	return pubKey{rsa: k}, nil
}

// blockPublic authenticates a public key block under its LMK.
func (h *HSM) blockPublic(kf keyField, ecc bool, modes, badKey string) (pubKey, error) {
	l, err := h.kbLMKFor(kf.Block[0])
	if err != nil {
		return pubKey{}, err
	}
	hdr, der, err := crypto.UnwrapClearKeyBlock(crypto.KeyBlockThales, l.key, kf.Block)
	if err != nil {
		return pubKey{}, kbErr(err)
	}
	alg := byte('R')
	if ecc {
		alg = 'E'
	}
	switch {
	case hdr.Usage != "02":
		return pubKey{}, model.Errorf(model.ErrKeyUsage, "key usage %s is not a public key", hdr.Usage)
	case hdr.Algorithm != alg:
		return pubKey{}, model.Errorf(model.ErrAlgorithm, "public key algorithm %c, want %c", hdr.Algorithm, alg)
	case strings.IndexByte(modes, hdr.ModeOfUse) < 0:
		return pubKey{}, model.Errorf(model.ErrModeOfUse, "mode of use %c not permitted", hdr.ModeOfUse)
	}
	return parsePublic(der, ecc, badKey)
}

// wrapPublic protects a public key under a key block LMK: usage 02, the DER
// in the clear, authenticated by the key block MAC.
func wrapPublic(lmk *KeyBlockLMK, hdr crypto.KeyBlockHeader, der []byte) (string, error) {
	hdr.Usage = "02"
	if err := checkHeader(hdr); err != nil {
		return "", err
	}
	hdr.Version, hdr.Reserved = lmk.version, lmk.id
	b, err := crypto.WrapClearKeyBlock(crypto.KeyBlockThales, lmk.key, hdr, der)
	if err != nil {
		return "", kbErr(err)
	}
	return "S" + b, nil
}

// readLengthData reads a 4N length, that many bytes and the ';' after them.
// badLen is the error for a length that is zero or runs past the message.
func readLengthData(r *fieldReader, badLen string, allowEmpty bool) ([]byte, error) {
	s, err := r.readDigits(4)
	if err != nil {
		return nil, model.Errorf(badLen, "invalid length")
	}
	n, _ := strconv.Atoi(s)
	if n == 0 && !allowEmpty {
		return nil, model.Errorf(badLen, "zero length")
	}
	b, err := r.readN(n)
	if err != nil {
		return nil, model.Errorf(badLen, "data shorter than %d bytes", n)
	}
	if !r.accept(';') {
		return nil, inputErr("missing ';' after %d bytes", n)
	}
	return b, nil
}

// asymErr maps a crypto error of a signature operation to an error code.
func asymErr(err error) error {
	code := model.ErrInternal
	switch {
	case errors.Is(err, crypto.ErrHashID):
		code = errHashID
	case errors.Is(err, crypto.ErrDigestInfo):
		code = errDigestInfo
	case errors.Is(err, crypto.ErrSignatureLength):
		code = errLength76
	case errors.Is(err, crypto.ErrClearBlock):
		code = errClearBlock
	case errors.Is(err, crypto.ErrHashOID):
		code = errHashOID
	case errors.Is(err, crypto.ErrSignature):
		code = errSignature
	case errors.Is(err, rsa.ErrMessageTooLong):
		code = model.ErrDataLength
	}
	return model.Wrap(code, err)
}

// requireAESKeyBlockLMK returns the AES key block LMK that ECC keys need: the
// one selected, or the loaded one (A1 if it is not an AES key block LMK).
func (h *HSM) requireAESKeyBlockLMK(id string) (*KeyBlockLMK, error) {
	if id == "" {
		id = KeyBlockAESID
	}
	for _, l := range h.kbLMKs {
		if l.id == id && l.version == crypto.KeyBlockVersionAES {
			return l, nil
		}
	}
	return nil, model.Errorf(model.ErrLMKScheme, "function requires an AES key block LMK")
}
