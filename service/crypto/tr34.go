package crypto

import (
	"bytes"
	gocrypto "crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // default OAEP hash when no parameters are given
	"crypto/sha256"
	"crypto/subtle"
	"encoding/asn1"
	"errors"
	"fmt"
	"hash"
	"slices"
)

// TR-34 key transport (ASC X9 TR-34:2019): a key and its X9.143 key block
// header travel in a CMS EnvelopedData, encrypted under an ephemeral key that
// is itself encrypted with RSA-OAEP under the receiving device's (KRD)
// public key. The sending host (KDH) signs a set of authenticated attributes
// that hold the key block header, a nonce or time stamp and the SHA-256 of
// the EnvelopedData.
//
// The structures follow the TR-34 and CMS definitions. They are built and
// read only by this simulator, so the exact encoding cannot be checked
// against other implementations.

// TR-34 errors, mapped to command error codes by the service layer.
var (
	ErrTR34Envelope     = errors.New("enveloped data is not DER")
	ErrTR34Recipient    = errors.New("recipient info not found")
	ErrTR34KeyAlg       = errors.New("key encryption algorithm not found")
	ErrTR34EncKey       = errors.New("encrypted key not found")
	ErrTR34Content      = errors.New("encrypted content info not found")
	ErrTR34ContentType  = errors.New("content type not found")
	ErrTR34NotData      = errors.New("content type is not data")
	ErrTR34ContentAlg   = errors.New("content encryption algorithm not found")
	ErrTR34EncContent   = errors.New("encrypted content not found")
	ErrTR34Attributes   = errors.New("authenticated attributes are not DER")
	ErrTR34SigLength    = errors.New("signature length differs from the KDH modulus")
	ErrTR34EnvHash      = errors.New("enveloped data hash differs from the authenticated attributes")
	ErrTR34Signature    = errors.New("signature does not verify")
	ErrTR34Decrypt      = errors.New("ephemeral key does not decrypt")
	ErrTR34Ephemeral    = errors.New("invalid ephemeral key length")
	ErrTR34KeyBlock     = errors.New("recovered key block is not DER")
	ErrTR34Version      = errors.New("recovered key block version is not 1")
	ErrTR34HeaderDiffer = errors.New("recovered key block header differs from the authenticated attributes")
)

// Object identifiers.
var (
	oidData          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidEnvelopedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}
	oidContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSigningTime   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}
	oidRandomNonce   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 25, 3}
	oidRSAESOAEP     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 7}
	oidMGF1          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	oidPSpecified    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 9}
	oidSHA1          = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA256        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidDESEDE3CBC    = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}
	oidAES128CBC     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
)

// TR34Scheme selects the EnvelopedData layout and hash.
type TR34Scheme int

const (
	// TR34HashContent hashes the EnvelopedData without its outer tag and
	// length, and nests the encrypted content in the algorithm identifier.
	TR34HashContent TR34Scheme = iota
	// TR34HashWhole hashes the whole EnvelopedData, content nested.
	TR34HashWhole
	// TR34Corrigendum hashes the whole EnvelopedData and places the
	// encrypted content beside the algorithm identifier, as CMS does.
	TR34Corrigendum
)

// TR34Export holds what B8 puts into a token.
type TR34Export struct {
	Scheme    TR34Scheme
	AES       bool   // AES-128 ephemeral key, else triple-length DES
	KDHCred   []byte // DER IssuerAndSerialNumber of the KDH
	KRDCred   []byte // DER IssuerAndSerialNumber of the KRD
	KRDPub    *rsa.PublicKey
	OAEPLabel []byte
	KDHPriv   *rsa.PrivateKey
	Header    string // X9.143 key block header, length field "0000"
	Key       []byte
	Time      string // UTCTime YYMMDDHHMMSSZ, or ""
	Nonce     []byte // used when Time is ""
}

// TR34Token is a signed TR-34 key token in the three parts the commands
// carry.
type TR34Token struct {
	Envelope   []byte // DER EnvelopedData
	Attributes []byte // DER SET OF Attribute
	Signature  []byte
}

// TR34Header encodes a key block header for a TR-34 token: no padding block,
// and a length field of "0000" as the token carries no full key block.
func TR34Header(h KeyBlockHeader) (string, error) {
	opts, err := encodeOptional(&h, 1, randomPrintable)
	if err != nil {
		return "", err
	}
	return encodeHeader(h, 0, opts), nil
}

// BuildTR34 builds a TR-34 key token.
func BuildTR34(p TR34Export) (TR34Token, error) {
	var eph []byte
	var err error
	alg, ivLen := oidDESEDE3CBC, BlockSize
	if p.AES {
		alg, ivLen = oidAES128CBC, AESBlockSize
		eph, err = RandomBytes(16)
	} else {
		eph, err = RandomKey(24)
	}
	if err != nil {
		return TR34Token{}, err
	}
	iv, err := RandomBytes(ivLen)
	if err != nil {
		return TR34Token{}, err
	}
	keyBlock := derTLV(0x30, cat(mustMarshal(1), p.KDHCred, derTLV(0x04, p.Key),
		derTLV(0x30, cat(mustMarshal(oidData), derTLV(0x31, derTLV(0x04, []byte(p.Header)))))))
	enc, err := cmsEncrypt(p.AES, eph, iv, keyBlock)
	if err != nil {
		return TR34Token{}, err
	}
	encKey, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, p.KRDPub, eph, p.OAEPLabel)
	if err != nil {
		return TR34Token{}, err
	}
	ktri := derTLV(0x30, cat(mustMarshal(0), p.KRDCred, oaepAlgorithm(p.OAEPLabel), derTLV(0x04, encKey)))
	algID := cat(mustMarshal(alg), derTLV(0x04, iv))
	var eci []byte
	if p.Scheme == TR34Corrigendum {
		eci = derTLV(0x30, cat(mustMarshal(oidData), derTLV(0x30, algID), derTLV(0x80, enc)))
	} else {
		eci = derTLV(0x30, cat(mustMarshal(oidData), derTLV(0x30, cat(algID, derTLV(0x80, enc)))))
	}
	env := derTLV(0x30, cat(mustMarshal(0), derTLV(0x31, ktri), eci))

	attrs := [][]byte{
		attribute(oidContentType, mustMarshal(oidEnvelopedData)),
		attribute(oidData, derTLV(0x04, []byte(p.Header))),
		attribute(oidMessageDigest, derTLV(0x04, envelopeHash(env, p.Scheme == TR34HashContent))),
	}
	if p.Time != "" {
		attrs = append(attrs, attribute(oidSigningTime, derTLV(0x17, []byte(p.Time))))
	} else if len(p.Nonce) > 0 {
		attrs = append(attrs, attribute(oidRandomNonce, derTLV(0x04, p.Nonce)))
	}
	slices.SortFunc(attrs, bytes.Compare) // DER orders a SET OF by encoding
	set := derTLV(0x31, cat(attrs...))
	digest := sha256.Sum256(set)
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.KDHPriv, gocrypto.SHA256, digest[:])
	if err != nil {
		return TR34Token{}, err
	}
	return TR34Token{Envelope: env, Attributes: set, Signature: sig}, nil
}

// TR34Import is what a token delivers.
type TR34Import struct {
	Header  string
	Key     []byte
	KDHCred []byte
	Time    string
	Nonce   []byte
}

// OpenTR34 verifies a TR-34 token with the KDH public key, decrypts it with
// the KRD private key and returns its contents. A non-empty label replaces
// the OAEP label of the EnvelopedData.
func OpenTR34(t TR34Token, kdh *rsa.PublicKey, krd *rsa.PrivateKey, label []byte) (TR34Import, error) {
	env, err := parseEnvelope(t.Envelope)
	if err != nil {
		return TR34Import{}, err
	}
	attrs, err := parseAttributes(t.Attributes)
	if err != nil {
		return TR34Import{}, err
	}
	if len(t.Signature) != kdh.Size() {
		return TR34Import{}, ErrTR34SigLength
	}
	whole, inner := envelopeHash(t.Envelope, false), envelopeHash(t.Envelope, true)
	if subtle.ConstantTimeCompare(attrs.digest, whole) != 1 && subtle.ConstantTimeCompare(attrs.digest, inner) != 1 {
		return TR34Import{}, ErrTR34EnvHash
	}
	set := append([]byte{0x31}, t.Attributes[1:]...) // signed as a SET OF, even if sent tagged [0]
	digest := sha256.Sum256(set)
	if rsa.VerifyPKCS1v15(kdh, gocrypto.SHA256, digest[:], t.Signature) != nil {
		return TR34Import{}, ErrTR34Signature
	}
	if len(label) > 0 {
		env.label = label
	}
	eph, err := rsa.DecryptOAEP(env.oaepHash(), rand.Reader, krd, env.encKey, env.label)
	if err != nil {
		return TR34Import{}, ErrTR34Decrypt
	}
	if (env.aes && len(eph) != 16) || (!env.aes && len(eph) != 24) {
		return TR34Import{}, ErrTR34Ephemeral
	}
	clear, err := cmsDecrypt(env.aes, eph, env.iv, env.content)
	if err != nil {
		return TR34Import{}, fmt.Errorf("%w: %v", ErrTR34KeyBlock, err)
	}
	out, hdr, err := parseKeyBlock(clear)
	if err != nil {
		return TR34Import{}, err
	}
	if hdr != attrs.header {
		return TR34Import{}, ErrTR34HeaderDiffer
	}
	out.Header, out.Time, out.Nonce = hdr, attrs.time, attrs.nonce
	return out, nil
}

// envelope is the part of an EnvelopedData OpenTR34 needs.
type envelope struct {
	encKey  []byte
	sha1    bool // OAEP hash is SHA-1 (no parameters given)
	label   []byte
	aes     bool
	iv      []byte
	content []byte
}

func (e envelope) oaepHash() hash.Hash {
	if e.sha1 {
		return sha1.New() //nolint:gosec // OAEP default
	}
	return sha256.New()
}

// parseEnvelope reads an EnvelopedData with one KeyTransRecipientInfo, with
// the encrypted content either inside the content encryption algorithm
// identifier or beside it.
func parseEnvelope(der []byte) (envelope, error) {
	var e envelope
	tag, body, rest, err := readTLV(der)
	if err != nil || tag != 0x30 || len(rest) != 0 {
		return e, ErrTR34Envelope
	}
	if tag, _, body, err = readTLV(body); err != nil || tag != 0x02 {
		return e, ErrTR34Envelope
	}
	var ris, ri, eci []byte
	if tag, ris, body, err = readTLV(body); err != nil || tag != 0x31 {
		return e, ErrTR34Recipient
	}
	if tag, ri, _, err = readTLV(ris); err != nil || tag != 0x30 {
		return e, ErrTR34Recipient
	}
	// KeyTransRecipientInfo: version, rid, keyEncryptionAlgorithm, encryptedKey.
	var alg []byte
	if _, _, ri, err = readTLV(ri); err != nil {
		return e, ErrTR34Recipient
	}
	if _, _, ri, err = readTLV(ri); err != nil {
		return e, ErrTR34Recipient
	}
	if tag, alg, ri, err = readTLV(ri); err != nil || tag != 0x30 {
		return e, ErrTR34KeyAlg
	}
	if err := e.readOAEP(alg); err != nil {
		return e, err
	}
	if tag, e.encKey, _, err = readTLV(ri); err != nil || tag != 0x04 {
		return e, ErrTR34EncKey
	}
	if tag, eci, _, err = readTLV(body); err != nil || tag != 0x30 {
		return e, ErrTR34Content
	}
	var ct []byte
	if tag, ct, eci, err = readTLV(eci); err != nil || tag != 0x06 {
		return e, ErrTR34ContentType
	}
	var oid asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(derTLV(0x06, ct), &oid); err != nil || !oid.Equal(oidData) {
		return e, ErrTR34NotData
	}
	var calg []byte
	if tag, calg, eci, err = readTLV(eci); err != nil || tag != 0x30 {
		return e, ErrTR34ContentAlg
	}
	var aoid, iv []byte
	if tag, aoid, calg, err = readTLV(calg); err != nil || tag != 0x06 {
		return e, ErrTR34ContentAlg
	}
	if _, err := asn1.Unmarshal(derTLV(0x06, aoid), &oid); err != nil {
		return e, ErrTR34ContentAlg
	}
	switch {
	case oid.Equal(oidDESEDE3CBC):
	case oid.Equal(oidAES128CBC):
		e.aes = true
	default:
		return e, ErrTR34ContentAlg
	}
	if tag, iv, calg, err = readTLV(calg); err != nil || tag != 0x04 {
		return e, ErrTR34ContentAlg
	}
	e.iv = iv
	where := eci // beside the algorithm identifier (CMS, corrigendum)
	if len(calg) > 0 {
		where = calg // inside it (original TR-34 layout)
	}
	if tag, e.content, _, err = readTLV(where); err != nil || (tag != 0x80 && tag != 0xA0) {
		return e, ErrTR34EncContent
	}
	if tag == 0xA0 { // constructed: one OCTET STRING inside
		if tag, e.content, _, err = readTLV(e.content); err != nil || tag != 0x04 {
			return e, ErrTR34EncContent
		}
	}
	return e, nil
}

// readOAEP reads the RSAES-OAEP AlgorithmIdentifier: SHA-256 or SHA-1 with
// MGF1, and an optional label.
func (e *envelope) readOAEP(alg []byte) error {
	tag, o, params, err := readTLV(alg)
	var oid asn1.ObjectIdentifier
	if err != nil || tag != 0x06 {
		return ErrTR34KeyAlg
	}
	if _, err := asn1.Unmarshal(derTLV(0x06, o), &oid); err != nil || !oid.Equal(oidRSAESOAEP) {
		return ErrTR34KeyAlg
	}
	e.sha1 = true
	if len(params) == 0 {
		return nil
	}
	tag, body, _, err := readTLV(params)
	if err != nil || (tag != 0x30 && tag != 0x05) {
		return ErrTR34KeyAlg
	}
	for len(body) > 0 {
		var field []byte
		if tag, field, body, err = readTLV(body); err != nil {
			return ErrTR34KeyAlg
		}
		// Each field is [n] EXPLICIT SEQUENCE { algorithm OID, parameters }.
		_, seq, _, err := readTLV(field)
		if err != nil {
			return ErrTR34KeyAlg
		}
		t, o, rest, err := readTLV(seq)
		if err != nil || t != 0x06 {
			return ErrTR34KeyAlg
		}
		id := derTLV(0x06, o)
		switch tag {
		case 0xA0: // hash algorithm
			switch {
			case bytes.Equal(id, mustMarshal(oidSHA256)):
				e.sha1 = false
			case !bytes.Equal(id, mustMarshal(oidSHA1)):
				return ErrTR34KeyAlg
			}
		case 0xA2: // pSourceAlgorithm: pSpecified with the label
			t, v, _, err := readTLV(rest)
			if err != nil || t != 0x04 || !bytes.Equal(id, mustMarshal(oidPSpecified)) {
				return ErrTR34KeyAlg
			}
			e.label = v
		}
	}
	return nil
}

// tr34Attrs are the authenticated attributes OpenTR34 checks.
type tr34Attrs struct {
	digest []byte
	header string
	time   string
	nonce  []byte
}

// parseAttributes reads the authenticated attributes, a SET OF (or a [0]
// IMPLICIT SET OF) Attribute.
func parseAttributes(der []byte) (tr34Attrs, error) {
	var a tr34Attrs
	tag, body, rest, err := readTLV(der)
	if err != nil || (tag != 0x31 && tag != 0xA0) || len(rest) != 0 {
		return a, ErrTR34Attributes
	}
	for len(body) > 0 {
		var attr, o, vals, v []byte
		if tag, attr, body, err = readTLV(body); err != nil || tag != 0x30 {
			return a, ErrTR34Attributes
		}
		if tag, o, attr, err = readTLV(attr); err != nil || tag != 0x06 {
			return a, ErrTR34Attributes
		}
		if tag, vals, _, err = readTLV(attr); err != nil || tag != 0x31 {
			return a, ErrTR34Attributes
		}
		if tag, v, _, err = readTLV(vals); err != nil {
			return a, ErrTR34Attributes
		}
		var oid asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(derTLV(0x06, o), &oid); err != nil {
			return a, ErrTR34Attributes
		}
		switch {
		case oid.Equal(oidMessageDigest) && tag == 0x04:
			a.digest = v
		case oid.Equal(oidData) && tag == 0x04:
			a.header = string(v)
		case oid.Equal(oidSigningTime) && tag == 0x17:
			a.time = string(v)
		case oid.Equal(oidRandomNonce) && tag == 0x04:
			a.nonce = v
		}
	}
	if a.digest == nil || a.header == "" {
		return a, ErrTR34Attributes
	}
	return a, nil
}

// parseKeyBlock reads the decrypted TR-34 key block: version 1, the KDH
// identifier, the key and the key block header attribute.
func parseKeyBlock(b []byte) (TR34Import, string, error) {
	var out TR34Import
	tag, body, _, err := readTLV(b)
	if err != nil || tag != 0x30 {
		return out, "", ErrTR34KeyBlock
	}
	var ver, cred, attr, o, vals, hdr []byte
	if tag, ver, body, err = readTLV(body); err != nil || tag != 0x02 {
		return out, "", ErrTR34KeyBlock
	}
	start := body
	if tag, _, body, err = readTLV(body); err != nil || tag != 0x30 {
		return out, "", ErrTR34KeyBlock
	}
	cred = start[:len(start)-len(body)]
	if tag, out.Key, body, err = readTLV(body); err != nil || tag != 0x04 {
		return out, "", ErrTR34KeyBlock
	}
	if tag, attr, _, err = readTLV(body); err != nil || tag != 0x30 {
		return out, "", ErrTR34KeyBlock
	}
	if tag, o, attr, err = readTLV(attr); err != nil || tag != 0x06 || !bytes.Equal(derTLV(0x06, o), mustMarshal(oidData)) {
		return out, "", ErrTR34KeyBlock
	}
	if tag, vals, _, err = readTLV(attr); err != nil || tag != 0x31 {
		return out, "", ErrTR34KeyBlock
	}
	if tag, hdr, _, err = readTLV(vals); err != nil || tag != 0x04 {
		return out, "", ErrTR34KeyBlock
	}
	if len(ver) != 1 || ver[0] != 1 {
		return out, "", ErrTR34Version
	}
	out.KDHCred = cred
	return out, string(hdr), nil
}

// IsCredential reports whether b is exactly one DER IssuerAndSerialNumber:
// a SEQUENCE of a Name (SEQUENCE) and a serial number (INTEGER).
func IsCredential(b []byte) bool {
	tag, body, rest, err := readTLV(b)
	if err != nil || tag != 0x30 || len(rest) != 0 {
		return false
	}
	if tag, _, body, err = readTLV(body); err != nil || tag != 0x30 {
		return false
	}
	tag, _, body, err = readTLV(body)
	return err == nil && tag == 0x02 && len(body) == 0
}

// envelopeHash is the SHA-256 of the EnvelopedData, or of its contents
// without the outer tag and length.
func envelopeHash(env []byte, contentOnly bool) []byte {
	if contentOnly {
		if _, body, _, err := readTLV(env); err == nil {
			env = body
		}
	}
	d := sha256.Sum256(env)
	return d[:]
}

// oaepAlgorithm is the RSAES-OAEP AlgorithmIdentifier with SHA-256, MGF1
// with SHA-256 and the label, if any.
func oaepAlgorithm(label []byte) []byte {
	sha := derTLV(0x30, cat(mustMarshal(oidSHA256), []byte{0x05, 0x00}))
	params := cat(derTLV(0xA0, sha), derTLV(0xA1, derTLV(0x30, cat(mustMarshal(oidMGF1), sha))))
	if len(label) > 0 {
		params = cat(params, derTLV(0xA2, derTLV(0x30, cat(mustMarshal(oidPSpecified), derTLV(0x04, label)))))
	}
	return derTLV(0x30, cat(mustMarshal(oidRSAESOAEP), derTLV(0x30, params)))
}

// attribute encodes an Attribute with one value.
func attribute(oid asn1.ObjectIdentifier, value []byte) []byte {
	return derTLV(0x30, cat(mustMarshal(oid), derTLV(0x31, value)))
}

// cmsEncrypt pads data (PKCS#7) and encrypts it with CBC.
func cmsEncrypt(aes bool, key, iv, data []byte) ([]byte, error) {
	bs := BlockSize
	if aes {
		bs = AESBlockSize
	}
	n := bs - len(data)%bs
	padded := append(append([]byte{}, data...), bytes.Repeat([]byte{byte(n)}, n)...)
	if aes {
		return aesCBC(key, iv, padded, true)
	}
	return EncryptCBC(key, iv, padded)
}

// cmsDecrypt decrypts CBC data and removes its PKCS#7 padding.
func cmsDecrypt(aes bool, key, iv, data []byte) ([]byte, error) {
	var out []byte
	var err error
	if aes {
		out, err = aesCBC(key, iv, data, false)
	} else {
		out, err = DecryptCBC(key, iv, data)
	}
	if err != nil {
		return nil, err
	}
	n := int(out[len(out)-1])
	if n == 0 || n > len(out) || !bytes.Equal(out[len(out)-n:], bytes.Repeat([]byte{byte(n)}, n)) {
		return nil, errors.New("invalid padding")
	}
	return out[:len(out)-n], nil
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func mustMarshal(v any) []byte {
	b, err := asn1.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
