package crypto

import (
	"bytes"
	gocrypto "crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5" //nolint:gosec // MD5 signatures are a supported host option
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // SHA-1 signatures are a supported host option
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
)

// Asymmetric key support: RSA key pairs, public key encodings, signatures
// and key transport; ECC (NIST prime curves) key pairs and ECDSA.

// RSA modulus limits of the host commands. Moduli under 1024 bits need the
// rsa1024min=0 GODEBUG setting, which go.mod sets.
const (
	RSAMinBits = 320
	RSAMaxBits = 4096
)

// Asymmetric errors, mapped to HSM error codes by the service layer.
var (
	ErrHashID           = errors.New("unsupported hash identifier")
	ErrDigestInfo       = errors.New("invalid DigestInfo syntax")
	ErrPublicKeyEncode  = errors.New("public key does not conform to the encoding rules")
	ErrSignature        = errors.New("signature verification failed")
	ErrSignatureLength  = errors.New("signature length does not match the key")
	ErrClearBlock       = errors.New("recovered signature block is not PKCS#1 v1.5")
	ErrHashOID          = errors.New("signature is for another hash algorithm")
	ErrRSAExponent      = errors.New("invalid RSA public exponent")
	ErrUnsupportedCurve = errors.New("unsupported curve")
)

// Hash identifiers of the host commands.
const (
	HashSHA1   = "01"
	HashMD5    = "02"
	HashMDC2   = "03" // MDC-2, the ISO/IEC 10118-2 double-length hash
	HashNone   = "04"
	HashSHA224 = "05"
	HashSHA256 = "06"
	HashSHA384 = "07"
	HashSHA512 = "08"
)

var hashes = map[string]gocrypto.Hash{
	HashSHA1: gocrypto.SHA1, HashMD5: gocrypto.MD5, HashSHA224: gocrypto.SHA224,
	HashSHA256: gocrypto.SHA256, HashSHA384: gocrypto.SHA384, HashSHA512: gocrypto.SHA512,
}

// HashFor returns the standard library hash of an identifier, for PSS and
// OAEP. HashNone and HashMDC2 have none and return ErrHashID.
func HashFor(id string) (gocrypto.Hash, error) {
	h, ok := hashes[id]
	if !ok {
		return 0, fmt.Errorf("%w: %s", ErrHashID, id)
	}
	return h, nil
}

// Digest hashes data with the hash of an identifier. With HashNone the data
// is returned unchanged.
func Digest(id string, data []byte) ([]byte, error) {
	switch id {
	case HashNone:
		return data, nil
	case HashSHA1:
		d := sha1.Sum(data) //nolint:gosec // see import
		return d[:], nil
	case HashMD5:
		d := md5.Sum(data) //nolint:gosec // see import
		return d[:], nil
	case HashMDC2:
		return MDC2(data), nil
	case HashSHA224:
		d := sha256.Sum224(data)
		return d[:], nil
	case HashSHA256:
		d := sha256.Sum256(data)
		return d[:], nil
	case HashSHA384:
		d := sha512.Sum384(data)
		return d[:], nil
	case HashSHA512:
		d := sha512.Sum512(data)
		return d[:], nil
	}
	return nil, fmt.Errorf("%w: %s", ErrHashID, id)
}

// GenerateRSAKey generates an RSA key pair with a modulus of exactly bits
// bits and the public exponent e (odd, at least 3, below 2^31).
func GenerateRSAKey(bits int, e *big.Int) (*rsa.PrivateKey, error) {
	if bits < RSAMinBits || bits > RSAMaxBits {
		return nil, fmt.Errorf("RSA modulus of %d bits is outside %d..%d", bits, RSAMinBits, RSAMaxBits)
	}
	if e.Bit(0) == 0 || e.Cmp(big.NewInt(3)) < 0 || e.BitLen() > 31 {
		return nil, ErrRSAExponent
	}
	one := big.NewInt(1)
	for {
		p, err := rand.Prime(rand.Reader, (bits+1)/2)
		if err != nil {
			return nil, err
		}
		q, err := rand.Prime(rand.Reader, bits/2)
		if err != nil {
			return nil, err
		}
		n := new(big.Int).Mul(p, q)
		if p.Cmp(q) == 0 || n.BitLen() != bits {
			continue
		}
		p1, q1 := new(big.Int).Sub(p, one), new(big.Int).Sub(q, one)
		g := new(big.Int).GCD(nil, nil, p1, q1)
		lambda := new(big.Int).Div(new(big.Int).Mul(p1, q1), g)
		d := new(big.Int).ModInverse(e, lambda)
		if d == nil {
			continue // e shares a factor with p-1 or q-1
		}
		k := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: n, E: int(e.Int64())}, D: d, Primes: []*big.Int{p, q}}
		k.Precompute()
		if err := k.Validate(); err != nil {
			return nil, err
		}
		return k, nil
	}
}

// RSA public key encodings: a DER SEQUENCE of the modulus and exponent,
// whose INTEGERs are either unsigned (no leading zero byte, the high bit may
// be set) or two's complement (standard DER, a zero byte added when the high
// bit would be set).

// MarshalRSAPublicKey encodes a public key, in two's complement form if twos
// is set, else unsigned.
func MarshalRSAPublicKey(pub *rsa.PublicKey, twos bool) []byte {
	integer := func(v *big.Int) []byte {
		b := v.Bytes()
		if twos && b[0]&0x80 != 0 {
			b = append([]byte{0}, b...)
		}
		return derTLV(0x02, b)
	}
	body := append(integer(pub.N), integer(big.NewInt(int64(pub.E)))...)
	return derTLV(0x30, body)
}

// ParseRSAPublicKey decodes a public key in the given INTEGER form and
// returns ErrPublicKeyEncode if it does not follow it exactly.
func ParseRSAPublicKey(der []byte, twos bool) (*rsa.PublicKey, error) {
	tag, body, rest, err := readTLV(der)
	if err != nil || tag != 0x30 || len(rest) != 0 {
		return nil, ErrPublicKeyEncode
	}
	var ints [2]*big.Int
	for i := range ints {
		var v []byte
		if tag, v, body, err = readTLV(body); err != nil || tag != 0x02 || len(v) == 0 {
			return nil, ErrPublicKeyEncode
		}
		switch {
		case twos && v[0]&0x80 != 0, // negative
			twos && v[0] == 0 && (len(v) == 1 || v[1]&0x80 == 0), // not minimal
			!twos && v[0] == 0: // unsigned values have no leading zero
			return nil, ErrPublicKeyEncode
		}
		ints[i] = new(big.Int).SetBytes(v)
	}
	if len(body) != 0 || ints[1].BitLen() > 31 || ints[1].Bit(0) == 0 || ints[1].Cmp(big.NewInt(3)) < 0 {
		return nil, ErrPublicKeyEncode
	}
	return &rsa.PublicKey{N: ints[0], E: int(ints[1].Int64())}, nil
}

// DERLength returns the length of the DER element at the start of b, header
// included, so a variable-length key can be cut from a command.
func DERLength(b []byte) (int, error) {
	_, _, rest, err := readTLV(b)
	if err != nil {
		return 0, err
	}
	return len(b) - len(rest), nil
}

// readTLV splits off the first DER element: its tag, its contents and what
// follows. Lengths must use the shortest form.
func readTLV(b []byte) (tag byte, body, rest []byte, err error) {
	if len(b) < 2 {
		return 0, nil, nil, ErrPublicKeyEncode
	}
	tag, n, i := b[0], int(b[1]), 2
	if n&0x80 != 0 {
		k := n & 0x7F
		if k == 0 || k > 3 || len(b) < 2+k {
			return 0, nil, nil, ErrPublicKeyEncode
		}
		n = 0
		for _, c := range b[2 : 2+k] {
			n = n<<8 | int(c)
		}
		if n < 0x80 || (k > 1 && n < 1<<(8*(k-1))) {
			return 0, nil, nil, ErrPublicKeyEncode
		}
		i += k
	}
	if len(b)-i < n {
		return 0, nil, nil, ErrPublicKeyEncode
	}
	return tag, b[i : i+n], b[i+n:], nil
}

// derTLV encodes one DER element.
func derTLV(tag byte, body []byte) []byte {
	n := len(body)
	out := []byte{tag}
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, body...)
}

// RSA signature pad modes.
const (
	RSAPadPKCS1 = "01"
	RSAPadPSS   = "04"
)

// digestInfoPrefix is the DER DigestInfo up to the digest, by hash.
var digestInfoPrefix = map[string]string{
	HashSHA1:   "3021300906052B0E03021A05000414",
	HashMD5:    "3020300C06082A864886F70D020505000410",
	HashMDC2:   "301B300706035A430405000410",
	HashSHA224: "302D300D06096086480165030402040500041C",
	HashSHA256: "3031300D060960864801650304020105000420",
	HashSHA384: "3041300D060960864801650304020205000430",
	HashSHA512: "3051300D060960864801650304020305000440",
}

// digestInfo returns the DigestInfo a PKCS#1 v1.5 signature covers: the
// DER of the hash of data, or with HashNone the data itself, which must
// then be a DigestInfo (ErrDigestInfo otherwise).
func digestInfo(hashID string, data []byte) ([]byte, error) {
	if hashID == HashNone {
		if !isDigestInfo(data) {
			return nil, ErrDigestInfo
		}
		return data, nil
	}
	d, err := Digest(hashID, data)
	if err != nil {
		return nil, err
	}
	p, _ := hex.DecodeString(digestInfoPrefix[hashID])
	return append(p, d...), nil
}

// isDigestInfo reports whether b is exactly one DER DigestInfo.
func isDigestInfo(b []byte) bool {
	var di struct {
		Algorithm pkix.AlgorithmIdentifier
		Digest    []byte
	}
	rest, err := asn1.Unmarshal(b, &di)
	return err == nil && len(rest) == 0 && len(di.Digest) > 0
}

// pssHash returns the hash and digest of a PSS signature, which needs a
// standard hash.
func pssHash(hashID string, data []byte) (gocrypto.Hash, []byte, error) {
	h, err := HashFor(hashID)
	if err != nil {
		return 0, nil, err
	}
	d, err := Digest(hashID, data)
	return h, d, err
}

// SignRSA signs a message with PKCS#1 v1.5 or PSS (salt as long as the
// hash).
func SignRSA(priv *rsa.PrivateKey, hashID, pad string, data []byte) ([]byte, error) {
	switch pad {
	case RSAPadPKCS1:
		di, err := digestInfo(hashID, data)
		if err != nil {
			return nil, err
		}
		return rsa.SignPKCS1v15(rand.Reader, priv, 0, di)
	case RSAPadPSS:
		h, d, err := pssHash(hashID, data)
		if err != nil {
			return nil, err
		}
		return rsa.SignPSS(rand.Reader, priv, h, d, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	}
	return nil, fmt.Errorf("unsupported pad mode %s", pad)
}

// VerifyRSA checks a PKCS#1 v1.5 or PSS signature. A signature whose length
// differs from the modulus returns ErrSignatureLength. For PKCS#1 v1.5 a
// recovered block that is not well formed returns ErrClearBlock, and one
// for another hash algorithm ErrHashOID; any other failure is ErrSignature.
func VerifyRSA(pub *rsa.PublicKey, hashID, pad string, data, sig []byte) error {
	if len(sig) != pub.Size() {
		return ErrSignatureLength
	}
	switch pad {
	case RSAPadPKCS1:
		want, err := digestInfo(hashID, data)
		if err != nil {
			return err
		}
		return checkPKCS1Block(pub, sig, hashID, want)
	case RSAPadPSS:
		h, d, err := pssHash(hashID, data)
		if err != nil {
			return err
		}
		if rsa.VerifyPSS(pub, h, d, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) != nil {
			return ErrSignature
		}
		return nil
	}
	return fmt.Errorf("unsupported pad mode %s", pad)
}

// checkPKCS1Block recovers the block of a PKCS#1 v1.5 signature,
// 00 01 FF..FF 00 DigestInfo, and compares its DigestInfo with want.
func checkPKCS1Block(pub *rsa.PublicKey, sig []byte, hashID string, want []byte) error {
	s := new(big.Int).SetBytes(sig)
	if s.Cmp(pub.N) >= 0 {
		return ErrSignature
	}
	em := new(big.Int).Exp(s, big.NewInt(int64(pub.E)), pub.N).FillBytes(make([]byte, pub.Size()))
	i := 2
	for i < len(em) && em[i] == 0xFF {
		i++
	}
	if em[0] != 0 || em[1] != 1 || i < 10 || i == len(em) || em[i] != 0 {
		return ErrClearBlock
	}
	got := em[i+1:]
	if !isDigestInfo(got) {
		return ErrClearBlock
	}
	if hashID != HashNone {
		p, _ := hex.DecodeString(digestInfoPrefix[hashID])
		if !bytes.HasPrefix(got, p) {
			return ErrHashOID
		}
	}
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return ErrSignature
	}
	return nil
}

// RSA encryption pad modes.
const (
	RSAEncPKCS1 = "01"
	RSAEncOAEP  = "02"
)

// OAEPParams are the OAEP options: the MGF1 hash (also used for the label)
// and the label (the encoding parameters).
type OAEPParams struct {
	Hash  gocrypto.Hash
	Label []byte
}

// RSAEncrypt encrypts data under a public key with PKCS#1 v1.5 or OAEP.
func RSAEncrypt(pub *rsa.PublicKey, pad string, oaep OAEPParams, data []byte) ([]byte, error) {
	if pad == RSAEncOAEP {
		return rsa.EncryptOAEP(oaep.Hash.New(), rand.Reader, pub, data, oaep.Label)
	}
	return rsa.EncryptPKCS1v15(rand.Reader, pub, data) //nolint:staticcheck // key transport format of the host commands
}

// RSADecrypt decrypts data under a private key with PKCS#1 v1.5 or OAEP.
func RSADecrypt(priv *rsa.PrivateKey, pad string, oaep OAEPParams, data []byte) ([]byte, error) {
	if pad == RSAEncOAEP {
		return rsa.DecryptOAEP(oaep.Hash.New(), rand.Reader, priv, data, oaep.Label)
	}
	return rsa.DecryptPKCS1v15(rand.Reader, priv, data) //nolint:staticcheck // key transport format of the host commands
}

// ECC curves by curve reference. Only the NIST prime curves are available;
// the Brainpool references (03-08) return ErrUnsupportedCurve.
func ECCCurve(ref string) (elliptic.Curve, error) {
	switch ref {
	case "00":
		return elliptic.P256(), nil
	case "01":
		return elliptic.P384(), nil
	case "02":
		return elliptic.P521(), nil
	}
	return nil, fmt.Errorf("%w: %s", ErrUnsupportedCurve, ref)
}

// GenerateECCKey generates an ECC key pair on a curve.
func GenerateECCKey(c elliptic.Curve) (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(c, rand.Reader)
}

// MarshalECCPublicKey encodes a public key as an X9.62 SubjectPublicKeyInfo
// with an uncompressed point.
func MarshalECCPublicKey(pub *ecdsa.PublicKey) ([]byte, error) {
	return x509.MarshalPKIXPublicKey(pub)
}

// ParseECCPublicKey decodes a SubjectPublicKeyInfo holding an ECC public key
// on a supported curve.
func ParseECCPublicKey(der []byte) (*ecdsa.PublicKey, error) {
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, ErrPublicKeyEncode
	}
	pub, ok := k.(*ecdsa.PublicKey)
	if !ok {
		return nil, ErrPublicKeyEncode
	}
	return pub, nil
}

// ecdsaSig is the X9.62 ASN.1 form of an ECDSA signature.
type ecdsaSig struct{ R, S *big.Int }

// SignECDSA signs a message: the hash of the data, or the data itself with
// HashNone. With plain set the signature is r || s, each the size of the
// curve order; otherwise the X9.62 DER SEQUENCE.
func SignECDSA(priv *ecdsa.PrivateKey, hashID string, plain bool, data []byte) ([]byte, error) {
	digest, err := Digest(hashID, data)
	if err != nil {
		return nil, err
	}
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest)
	if err != nil || !plain {
		return sig, err
	}
	var rs ecdsaSig
	if _, err := asn1.Unmarshal(sig, &rs); err != nil {
		return nil, err
	}
	n := (priv.Curve.Params().N.BitLen() + 7) / 8
	out := make([]byte, 2*n)
	rs.R.FillBytes(out[:n])
	rs.S.FillBytes(out[n:])
	return out, nil
}

// VerifyECDSA checks an ECDSA signature in plain or X9.62 form. It returns
// ErrSignature on any failure.
func VerifyECDSA(pub *ecdsa.PublicKey, hashID string, plain bool, data, sig []byte) error {
	digest, err := Digest(hashID, data)
	if err != nil {
		return err
	}
	if plain {
		n := (pub.Curve.Params().N.BitLen() + 7) / 8
		if len(sig) != 2*n {
			return ErrSignature
		}
		rs := ecdsaSig{R: new(big.Int).SetBytes(sig[:n]), S: new(big.Int).SetBytes(sig[n:])}
		if sig, err = asn1.Marshal(rs); err != nil {
			return ErrSignature
		}
	}
	if !ecdsa.VerifyASN1(pub, digest, sig) {
		return ErrSignature
	}
	return nil
}
