package crypto

import (
	"crypto/rsa"
	"math/big"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testRSAKey is generated once: key generation is slow.
var testRSAKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := GenerateRSAKey(1024, big.NewInt(65537))
	if err != nil {
		panic(err)
	}
	return k
})

func TestGenerateRSAKey(t *testing.T) {
	k, err := GenerateRSAKey(1024, big.NewInt(3))
	require.NoError(t, err)
	assert.Equal(t, 1024, k.N.BitLen())
	assert.Equal(t, 3, k.E)
	k = testRSAKey()
	assert.Equal(t, 1024, k.N.BitLen())

	k, err = GenerateRSAKey(320, big.NewInt(65537))
	require.NoError(t, err, "small keys need rsa1024min=0 in go.mod")
	assert.Equal(t, 320, k.N.BitLen())
	_, err = GenerateRSAKey(256, big.NewInt(65537))
	assert.Error(t, err, "too small")
	_, err = GenerateRSAKey(8192, big.NewInt(65537))
	assert.Error(t, err, "too large")
	for _, e := range []int64{4, 1} {
		_, err = GenerateRSAKey(1024, big.NewInt(e))
		assert.ErrorIs(t, err, ErrRSAExponent, e)
	}
	_, err = GenerateRSAKey(1024, new(big.Int).Lsh(big.NewInt(1), 40).Add(new(big.Int).Lsh(big.NewInt(1), 40), big.NewInt(1)))
	assert.ErrorIs(t, err, ErrRSAExponent, "exponent too large")
}

// A published public key in the unsigned encoding: a 512-bit modulus and
// exponent 65537.
const unsignedPub = "30470240AE213EBDFE272616058114CA5D6E8DDD2F976EF0C6D6F6ADE0204E916CE0B5C704A1A9" +
	"F1F631F578D7B87D1981951BB99A572400AC43BB3AF8C2A4068A0052250203010001"

func TestRSAPublicKeyEncoding(t *testing.T) {
	der := h2b(t, unsignedPub)
	pub, err := ParseRSAPublicKey(der, false)
	require.NoError(t, err)
	assert.Equal(t, 512, pub.N.BitLen())
	assert.Equal(t, 65537, pub.E)
	assert.Equal(t, der, MarshalRSAPublicKey(pub, false))
	n, err := DERLength(append(der, 0x41, 0x42))
	require.NoError(t, err)
	assert.Equal(t, len(der), n)
	_, err = ParseRSAPublicKey(der, true)
	assert.ErrorIs(t, err, ErrPublicKeyEncode, "unsigned modulus is negative in two's complement")

	twos := MarshalRSAPublicKey(pub, true)
	assert.Equal(t, "30480241", upper(twos[:4]))
	assert.Equal(t, byte(0), twos[4], "leading zero")
	back, err := ParseRSAPublicKey(twos, true)
	require.NoError(t, err)
	assert.Equal(t, pub, back)
	_, err = ParseRSAPublicKey(twos, false)
	assert.ErrorIs(t, err, ErrPublicKeyEncode, "leading zero in the unsigned form")

	// A 1024-bit key needs the two-byte length form.
	big := MarshalRSAPublicKey(&testRSAKey().PublicKey, true)
	assert.Equal(t, "30818902818100", upper(big[:7]))
	back, err = ParseRSAPublicKey(big, true)
	require.NoError(t, err)
	assert.Equal(t, testRSAKey().N, back.N)

	bad := []string{
		"", "30", "3003020101", // short, truncated, one integer
		"300602010302010300",                          // trailing data
		"3006020103020102",                            // even exponent
		"31060201030201030",                           // wrong tag
		"3081060201030201 03", "30820006020103020103", // non-minimal lengths
		"3084000000060201030201 03",
		"300702020003020103", // non-minimal integer
	}
	for _, b := range bad {
		raw, _ := hexDecodeLoose(b)
		_, err := ParseRSAPublicKey(raw, true)
		assert.ErrorIs(t, err, ErrPublicKeyEncode, b)
	}
	_, err = DERLength([]byte{0x30, 0x05, 0x01})
	assert.Error(t, err)
}

// hexDecodeLoose decodes hex that may contain spaces or an odd final digit,
// for malformed test input.
func hexDecodeLoose(s string) ([]byte, error) {
	var out []byte
	clean := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != ' ' {
			clean = append(clean, s[i])
		}
	}
	for i := 0; i+1 < len(clean); i += 2 {
		out = append(out, byte(hexDigit(clean[i])<<4|hexDigit(clean[i+1])))
	}
	return out, nil
}

func TestDigest(t *testing.T) {
	cases := map[string]string{
		HashSHA1:   "A9993E364706816ABA3E25717850C26C9CD0D89D",
		HashMD5:    "900150983CD24FB0D6963F7D28E17F72",
		HashSHA224: "23097D223405D8228642A477BDA255B32AADBCE4BDA0B3F7E36C9DA7",
		HashSHA256: "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD",
		HashSHA384: "CB00753F45A35E8BB5A03D699AC65007272C32AB0EDED1631A8B605A43FF5BED8086072BA1E7CC2358BAECA134C825A7",
		HashSHA512: "DDAF35A193617ABACC417349AE20413112E6FA4E89A97EA20A9EEEE64B55D39A2192992A274FC1A836BA3C23A3FEEBBD454D4423643CE80E2A9AC94FA54CA49F",
		HashMDC2:   "3FF42120EE863F5D910CF2EE5064F82F",
		HashNone:   "616263",
	}
	for id, want := range cases {
		d, err := Digest(id, []byte("abc"))
		require.NoError(t, err)
		assert.Equal(t, want, upper(d), id)
	}
	_, err := Digest("09", nil)
	assert.ErrorIs(t, err, ErrHashID)
	for _, id := range []string{"09", HashNone, HashMDC2} {
		_, err = HashFor(id)
		assert.ErrorIs(t, err, ErrHashID, id)
	}
	// Published MDC-2 vectors.
	assert.Equal(t, "000ED54E093D61679AEFBEAE05BFE33A", upper(MDC2([]byte("The quick brown fox jumps over the lazy dog"))))
	assert.Len(t, MDC2(nil), 16)
}

func TestRSASignatures(t *testing.T) {
	k := testRSAKey()
	msg := []byte("message to sign")
	for _, pad := range []string{RSAPadPKCS1, RSAPadPSS} {
		for _, h := range []string{HashSHA1, HashMD5, HashSHA256, HashSHA512} {
			if pad == RSAPadPSS && h == HashSHA512 {
				// A 1024-bit modulus is too short for PSS with SHA-512.
				_, err := SignRSA(k, h, pad, msg)
				assert.Error(t, err)
				continue
			}
			sig, err := SignRSA(k, h, pad, msg)
			require.NoError(t, err, pad+h)
			assert.NoError(t, VerifyRSA(&k.PublicKey, h, pad, msg, sig), pad+h)
			assert.ErrorIs(t, VerifyRSA(&k.PublicKey, h, pad, []byte("other"), sig), ErrSignature)
			assert.ErrorIs(t, VerifyRSA(&k.PublicKey, h, pad, msg, sig[1:]), ErrSignatureLength)
		}
	}
	// No hash: the data is a DigestInfo, and signing it equals hashing
	// the message with SHA-256.
	digest, err := Digest(HashSHA256, msg)
	require.NoError(t, err)
	di := append(h2b(t, "3031300D060960864801650304020105000420"), digest...)
	a, err := SignRSA(k, HashNone, RSAPadPKCS1, di)
	require.NoError(t, err)
	b, err := SignRSA(k, HashSHA256, RSAPadPKCS1, msg)
	require.NoError(t, err)
	assert.Equal(t, b, a)
	assert.NoError(t, VerifyRSA(&k.PublicKey, HashNone, RSAPadPKCS1, di, a))

	_, err = SignRSA(k, HashNone, RSAPadPKCS1, []byte("not DER"))
	assert.ErrorIs(t, err, ErrDigestInfo)
	_, err = SignRSA(k, HashNone, RSAPadPSS, di)
	assert.Error(t, err)
	_, err = SignRSA(k, HashSHA1, "02", msg)
	assert.Error(t, err)
	_, err = SignRSA(k, "09", RSAPadPKCS1, msg)
	assert.ErrorIs(t, err, ErrHashID)
	_, err = SignRSA(k, HashMDC2, RSAPadPSS, msg)
	assert.ErrorIs(t, err, ErrHashID, "PSS needs a standard hash")
	assert.ErrorIs(t, VerifyRSA(&k.PublicKey, HashNone, RSAPadPSS, di, a), ErrHashID)
	assert.Error(t, VerifyRSA(&k.PublicKey, HashSHA1, "02", msg, a))
	assert.ErrorIs(t, VerifyRSA(&k.PublicKey, "09", RSAPadPKCS1, msg, a), ErrHashID)
	assert.ErrorIs(t, VerifyRSA(&k.PublicKey, HashNone, RSAPadPKCS1, []byte("x"), a), ErrDigestInfo)

	// A SHA-256 signature checked as SHA-1 names the wrong hash.
	assert.ErrorIs(t, VerifyRSA(&k.PublicKey, HashSHA1, RSAPadPKCS1, msg, b), ErrHashOID)
	// A PSS signature is not a PKCS#1 v1.5 block.
	pss, err := SignRSA(k, HashSHA256, RSAPadPSS, msg)
	require.NoError(t, err)
	assert.ErrorIs(t, VerifyRSA(&k.PublicKey, HashSHA256, RSAPadPKCS1, msg, pss), ErrClearBlock)
	// A value not below the modulus is no signature.
	assert.ErrorIs(t, VerifyRSA(&k.PublicKey, HashSHA256, RSAPadPKCS1, msg, k.N.Bytes()), ErrSignature)
	// A well-formed block holding something other than a DigestInfo.
	raw, err := rsa.SignPKCS1v15(nil, k, 0, []byte("not a DigestInfo"))
	require.NoError(t, err)
	assert.ErrorIs(t, VerifyRSA(&k.PublicKey, HashSHA256, RSAPadPKCS1, msg, raw), ErrClearBlock)
}

// The published signature example: hash MDC-2, PKCS#1 v1.5, a 320-bit key.
func TestVerifyRSAExampleVector(t *testing.T) {
	pub, err := ParseRSAPublicKey(h2b(t, "302F0228B4FA9DC06844F408116C0B8EF7D1046593F73FB44F432E3732891C4E75F5C0EA07D968D2FFB5E6250203010001"), false)
	require.NoError(t, err)
	sig := h2b(t, "6F3291898D0488CB52478A84628596617CE7F92BB22724771072F0885F823C5210AEDA2CAE0A6848")
	assert.NoError(t, VerifyRSA(pub, HashMDC2, RSAPadPKCS1, []byte("abc"), sig))
	assert.ErrorIs(t, VerifyRSA(pub, HashMDC2, RSAPadPKCS1, []byte("abd"), sig), ErrSignature)
	assert.ErrorIs(t, VerifyRSA(pub, HashSHA1, RSAPadPKCS1, []byte("abc"), sig), ErrHashOID)
}

func TestRSAEncryption(t *testing.T) {
	k := testRSAKey()
	key := h2b(t, "0123456789ABCDEFFEDCBA9876543210")
	for _, pad := range []string{RSAEncPKCS1, RSAEncOAEP} {
		p := OAEPParams{Hash: 0, Label: []byte("label")}
		p.Hash, _ = HashFor(HashSHA256)
		ct, err := RSAEncrypt(&k.PublicKey, pad, p, key)
		require.NoError(t, err)
		assert.Len(t, ct, 128)
		pt, err := RSADecrypt(k, pad, p, ct)
		require.NoError(t, err)
		assert.Equal(t, key, pt)
	}
}

func TestECC(t *testing.T) {
	for _, ref := range []string{"00", "01", "02"} {
		c, err := ECCCurve(ref)
		require.NoError(t, err)
		k, err := GenerateECCKey(c)
		require.NoError(t, err)
		der, err := MarshalECCPublicKey(&k.PublicKey)
		require.NoError(t, err)
		pub, err := ParseECCPublicKey(der)
		require.NoError(t, err)
		assert.True(t, pub.Equal(&k.PublicKey))
		for _, plain := range []bool{true, false} {
			sig, err := SignECDSA(k, HashSHA256, plain, []byte("abc"))
			require.NoError(t, err)
			if plain {
				assert.Len(t, sig, 2*((c.Params().N.BitLen()+7)/8))
			}
			assert.NoError(t, VerifyECDSA(pub, HashSHA256, plain, []byte("abc"), sig))
			assert.ErrorIs(t, VerifyECDSA(pub, HashSHA256, plain, []byte("abd"), sig), ErrSignature)
		}
	}
	_, err := ECCCurve("03")
	assert.ErrorIs(t, err, ErrUnsupportedCurve)
	_, err = ParseECCPublicKey([]byte{1, 2})
	assert.ErrorIs(t, err, ErrPublicKeyEncode)
	rsaDER := MarshalRSAPublicKey(&testRSAKey().PublicKey, true)
	_, err = ParseECCPublicKey(rsaDER)
	assert.ErrorIs(t, err, ErrPublicKeyEncode, "not a SubjectPublicKeyInfo")

	c, _ := ECCCurve("00")
	k, err := GenerateECCKey(c)
	require.NoError(t, err)
	assert.ErrorIs(t, VerifyECDSA(&k.PublicKey, HashSHA256, true, []byte("abc"), []byte{1}), ErrSignature)
	_, err = SignECDSA(k, "09", true, nil)
	assert.ErrorIs(t, err, ErrHashID)
	assert.ErrorIs(t, VerifyECDSA(&k.PublicKey, "09", true, nil, nil), ErrHashID)
}

func TestClearKeyBlock(t *testing.T) {
	data := h2b(t, unsignedPub)
	for _, c := range []struct {
		version byte
		kbpk    string
	}{
		{KeyBlockVersionDES, "0123456789ABCDEF8080808080808080FEDCBA9876543210"},
		{KeyBlockVersionAES, "9B71333A13F9FAE72F9D0E2DAB4AD6784718012F9244033F3F26A2DE0C8AA11A"},
	} {
		hdr := KeyBlockHeader{Version: c.version, Usage: "02", Algorithm: 'R', ModeOfUse: 'V', KeyVersion: "00", Exportability: 'N', Reserved: "00"}
		b, err := WrapClearKeyBlock(KeyBlockThales, h2b(t, c.kbpk), hdr, data)
		require.NoError(t, err)
		assert.Contains(t, b, unsignedPub, "the data is in the clear")
		got, back, err := UnwrapClearKeyBlock(KeyBlockThales, h2b(t, c.kbpk), b)
		require.NoError(t, err)
		assert.Equal(t, data, back)
		assert.Equal(t, "02", got.Usage)

		tampered := []byte(b)
		tampered[20] ^= 1
		_, _, err = UnwrapClearKeyBlock(KeyBlockThales, h2b(t, c.kbpk), string(tampered))
		assert.Error(t, err)
		_, err = WrapClearKeyBlock(KeyBlockThales, h2b(t, c.kbpk), hdr, nil)
		assert.ErrorIs(t, err, ErrKeyBlockFormat)
		_, err = WrapClearKeyBlock(KeyBlockThales, h2b(t, c.kbpk), hdr, make([]byte, 5000))
		assert.ErrorIs(t, err, ErrKeyBlockFormat)
	}
	_, err := WrapClearKeyBlock(KeyBlockThales, []byte{1}, KeyBlockHeader{Version: '0'}, data)
	assert.Error(t, err)
	_, _, err = UnwrapClearKeyBlock(KeyBlockThales, []byte{1}, "x")
	assert.Error(t, err)
}
