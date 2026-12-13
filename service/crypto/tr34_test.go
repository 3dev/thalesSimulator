package crypto

import (
	"crypto/rsa"
	"math/big"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var testKRDKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := GenerateRSAKey(2048, big.NewInt(65537))
	if err != nil {
		panic(err)
	}
	return k
})

// credential builds an IssuerAndSerialNumber with a one-attribute name.
func credential(cn string, serial int) []byte {
	name := derTLV(0x30, derTLV(0x31, derTLV(0x30, cat(mustMarshal(oidData), derTLV(0x13, []byte(cn))))))
	return derTLV(0x30, cat(name, mustMarshal(serial)))
}

func tr34Params(t *testing.T) TR34Export {
	t.Helper()
	h, err := TR34Header(KeyBlockHeader{Version: 'D', Usage: "P0", Algorithm: 'A', ModeOfUse: 'E',
		KeyVersion: "00", Exportability: 'N', Reserved: "00",
		Optional: []OptionalBlock{{ID: "KS", Data: "00604B120F9292800000"}}})
	require.NoError(t, err)
	return TR34Export{
		KDHCred: credential("KDH", 1), KRDCred: credential("KRD", 2),
		KRDPub: &testKRDKey().PublicKey, KDHPriv: testRSAKey(),
		Header: h, Key: h2b(t, "000102030405060708090A0B0C0D0E0F"),
		Nonce: []byte("12345678"),
	}
}

func TestTR34Header(t *testing.T) {
	h, err := TR34Header(KeyBlockHeader{Version: 'B', Usage: "K0", Algorithm: 'T', ModeOfUse: 'B',
		KeyVersion: "00", Exportability: 'E', Reserved: "00"})
	require.NoError(t, err)
	assert.Equal(t, "B0000K0TB00E0000", h)
	_, err = TR34Header(KeyBlockHeader{Optional: []OptionalBlock{{ID: "KS"}, {ID: "KS"}}})
	assert.Error(t, err)
}

func TestTR34RoundTrip(t *testing.T) {
	krd := testKRDKey()
	for _, scheme := range []TR34Scheme{TR34HashContent, TR34HashWhole, TR34Corrigendum} {
		for _, aes := range []bool{false, true} {
			p := tr34Params(t)
			p.Scheme, p.AES = scheme, aes
			if aes {
				p.Time, p.Nonce, p.OAEPLabel = "261212120000Z", nil, []byte("label")
			}
			tok, err := BuildTR34(p)
			require.NoError(t, err)
			assert.Equal(t, byte(0x31), tok.Attributes[0])
			got, err := OpenTR34(tok, &testRSAKey().PublicKey, krd, nil)
			require.NoError(t, err, "scheme %d aes %v", scheme, aes)
			assert.Equal(t, p.Key, got.Key)
			assert.Equal(t, p.KDHCred, got.KDHCred)
			assert.True(t, IsCredential(got.KDHCred))
			assert.Equal(t, p.Time, got.Time)
			assert.Equal(t, p.Nonce, got.Nonce)
			assert.Equal(t, p.Header, got.Header)
		}
	}
}

func TestTR34Errors(t *testing.T) {
	krd, kdh := testKRDKey(), &testRSAKey().PublicKey
	tok, err := BuildTR34(tr34Params(t))
	require.NoError(t, err)
	open := func(tk TR34Token) error {
		_, err := OpenTR34(tk, kdh, krd, nil)
		return err
	}
	mod := func(f func(*TR34Token)) TR34Token {
		c := TR34Token{Envelope: append([]byte{}, tok.Envelope...),
			Attributes: append([]byte{}, tok.Attributes...), Signature: append([]byte{}, tok.Signature...)}
		f(&c)
		return c
	}
	// Signed attributes may also be sent with the [0] IMPLICIT tag.
	assert.NoError(t, open(mod(func(c *TR34Token) { c.Attributes[0] = 0xA0 })))

	assert.ErrorIs(t, open(mod(func(c *TR34Token) { c.Envelope = c.Envelope[:10] })), ErrTR34Envelope)
	assert.ErrorIs(t, open(mod(func(c *TR34Token) { c.Attributes = []byte{0x31, 0x00} })), ErrTR34Attributes)
	assert.ErrorIs(t, open(mod(func(c *TR34Token) { c.Attributes = []byte{0x04, 0x00} })), ErrTR34Attributes)
	assert.ErrorIs(t, open(mod(func(c *TR34Token) { c.Signature = c.Signature[1:] })), ErrTR34SigLength)
	assert.ErrorIs(t, open(mod(func(c *TR34Token) { c.Signature[5] ^= 1 })), ErrTR34Signature)
	// Changing the encrypted key changes the envelope hash.
	assert.ErrorIs(t, open(mod(func(c *TR34Token) { c.Envelope[len(c.Envelope)-1] ^= 1 })), ErrTR34EnvHash)
	_, err = OpenTR34(tok, kdh, krd, []byte("wrong label"))
	assert.ErrorIs(t, err, ErrTR34Decrypt)

	// A header in the attributes that differs from the key block.
	p := tr34Params(t)
	good, err := BuildTR34(p)
	require.NoError(t, err)
	p.Header = "D0000P0AE00N0000"
	other, err := BuildTR34(p)
	require.NoError(t, err)
	_, err = OpenTR34(TR34Token{Envelope: good.Envelope, Attributes: other.Attributes, Signature: other.Signature}, kdh, krd, nil)
	assert.ErrorIs(t, err, ErrTR34EnvHash, "the digest covers the other envelope")
}

func TestTR34ParseErrors(t *testing.T) {
	env := func(parts ...[]byte) []byte { return derTLV(0x30, cat(parts...)) }
	ver := mustMarshal(0)
	cred := credential("KRD", 2)
	ktri := func(alg, key []byte) []byte {
		return derTLV(0x31, derTLV(0x30, cat(ver, cred, alg, key)))
	}
	oaep := oaepAlgorithm(nil)
	key := derTLV(0x04, []byte{1, 2})
	data := mustMarshal(oidData)
	des := derTLV(0x30, cat(mustMarshal(oidDESEDE3CBC), derTLV(0x04, make([]byte, 8)), derTLV(0x80, make([]byte, 8))))
	for name, c := range map[string]struct {
		der  []byte
		want error
	}{
		"not a sequence":     {[]byte{0x04, 0x00}, ErrTR34Envelope},
		"no version":         {env(cred), ErrTR34Envelope},
		"no recipients":      {env(ver, cred), ErrTR34Recipient},
		"empty recipients":   {env(ver, derTLV(0x31, nil)), ErrTR34Recipient},
		"short recipient":    {env(ver, derTLV(0x31, derTLV(0x30, ver))), ErrTR34Recipient},
		"no rid":             {env(ver, derTLV(0x31, derTLV(0x30, nil))), ErrTR34Recipient},
		"no algorithm":       {env(ver, ktri(key, key)), ErrTR34KeyAlg},
		"other algorithm":    {env(ver, ktri(derTLV(0x30, data), key)), ErrTR34KeyAlg},
		"algorithm not oid":  {env(ver, ktri(derTLV(0x30, key), key)), ErrTR34KeyAlg},
		"bad params":         {env(ver, ktri(derTLV(0x30, cat(mustMarshal(oidRSAESOAEP), key)), key)), ErrTR34KeyAlg},
		"no encrypted key":   {env(ver, ktri(oaep, ver)), ErrTR34EncKey},
		"no content info":    {env(ver, ktri(oaep, key), key), ErrTR34Content},
		"no content type":    {env(ver, ktri(oaep, key), derTLV(0x30, key)), ErrTR34ContentType},
		"not data":           {env(ver, ktri(oaep, key), derTLV(0x30, mustMarshal(oidSHA1))), ErrTR34NotData},
		"no content alg":     {env(ver, ktri(oaep, key), derTLV(0x30, cat(data, key))), ErrTR34ContentAlg},
		"content alg no oid": {env(ver, ktri(oaep, key), derTLV(0x30, cat(data, derTLV(0x30, key)))), ErrTR34ContentAlg},
		"other cipher":       {env(ver, ktri(oaep, key), derTLV(0x30, cat(data, derTLV(0x30, data)))), ErrTR34ContentAlg},
		"no IV":              {env(ver, ktri(oaep, key), derTLV(0x30, cat(data, derTLV(0x30, mustMarshal(oidDESEDE3CBC))))), ErrTR34ContentAlg},
		"no content":         {env(ver, ktri(oaep, key), derTLV(0x30, cat(data, derTLV(0x30, cat(mustMarshal(oidDESEDE3CBC), derTLV(0x04, nil)))))), ErrTR34EncContent},
		"constructed bad":    {env(ver, ktri(oaep, key), derTLV(0x30, cat(data, derTLV(0x30, cat(mustMarshal(oidDESEDE3CBC), derTLV(0x04, nil), derTLV(0xA0, ver)))))), ErrTR34EncContent},
	} {
		_, err := parseEnvelope(c.der)
		assert.ErrorIs(t, err, c.want, name)
	}
	e, err := parseEnvelope(env(ver, ktri(oaep, key), derTLV(0x30, cat(data, des))))
	require.NoError(t, err)
	assert.False(t, e.sha1)
	constructed := derTLV(0x30, cat(mustMarshal(oidDESEDE3CBC), derTLV(0x04, make([]byte, 8)), derTLV(0xA0, derTLV(0x04, []byte{9}))))
	e, err = parseEnvelope(env(ver, ktri(derTLV(0x30, mustMarshal(oidRSAESOAEP)), key), derTLV(0x30, cat(data, constructed))))
	require.NoError(t, err)
	assert.True(t, e.sha1, "no parameters means SHA-1")
	assert.Equal(t, []byte{9}, e.content)

	// Key blocks.
	attr := derTLV(0x30, cat(data, derTLV(0x31, derTLV(0x04, []byte("hdr")))))
	for name, b := range map[string][]byte{
		"not a sequence": derTLV(0x04, nil),
		"no version":     derTLV(0x30, cred),
		"no credential":  derTLV(0x30, cat(mustMarshal(1), key)),
		"no key":         derTLV(0x30, cat(mustMarshal(1), cred, cred)),
		"no attribute":   derTLV(0x30, cat(mustMarshal(1), cred, key, key)),
		"no oid":         derTLV(0x30, cat(mustMarshal(1), cred, key, derTLV(0x30, key))),
		"no set":         derTLV(0x30, cat(mustMarshal(1), cred, key, derTLV(0x30, data))),
		"no header":      derTLV(0x30, cat(mustMarshal(1), cred, key, derTLV(0x30, cat(data, derTLV(0x31, ver))))),
	} {
		_, _, err := parseKeyBlock(b)
		assert.ErrorIs(t, err, ErrTR34KeyBlock, name)
	}
	_, _, err = parseKeyBlock(derTLV(0x30, cat(mustMarshal(2), cred, key, attr)))
	assert.ErrorIs(t, err, ErrTR34Version)
	out, hdr, err := parseKeyBlock(derTLV(0x30, cat(mustMarshal(1), cred, key, attr)))
	require.NoError(t, err)
	assert.Equal(t, "hdr", hdr)
	assert.Equal(t, cred, out.KDHCred)

	// Credentials and padding.
	assert.False(t, IsCredential(cat(cred, ver)))
	assert.False(t, IsCredential(derTLV(0x30, ver)))
	assert.False(t, IsCredential(derTLV(0x30, cat(cred[2:4], key))))
	_, err = cmsDecrypt(false, make([]byte, 24), make([]byte, 8), make([]byte, 7))
	assert.Error(t, err)
	_, err = cmsDecrypt(false, make([]byte, 24), make([]byte, 8), make([]byte, 8))
	assert.Error(t, err, "zero bytes are not PKCS#7 padding")
}
