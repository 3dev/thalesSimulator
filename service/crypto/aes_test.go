package crypto

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// FIPS-197 appendix C: the same plaintext under 128, 192 and 256-bit keys.
func TestAESFIPS197(t *testing.T) {
	pt := "00112233445566778899AABBCCDDEEFF"
	tests := []struct{ name, key, ct string }{
		{"AES-128", "000102030405060708090A0B0C0D0E0F", "69C4E0D86A7B0430D8CDB78070B4C55A"},
		{"AES-192", "000102030405060708090A0B0C0D0E0F1011121314151617", "DDA97CA4864CDFE06EAF70A0EC0D7191"},
		{"AES-256", "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F", "8EA2B7CA516745BFEAFC49904B496089"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ct, err := AESEncryptECB(h(t, tc.key), h(t, pt))
			require.NoError(t, err)
			assert.Equal(t, tc.ct, X(ct))
			back, err := AESDecryptECB(h(t, tc.key), ct)
			require.NoError(t, err)
			assert.Equal(t, pt, X(back))
		})
	}
}

// NIST SP 800-38A F.1.1 (ECB-AES128) and F.2.1 (CBC-AES128), first two blocks.
func TestAESModesSP80038A(t *testing.T) {
	key := h(t, "2B7E151628AED2A6ABF7158809CF4F3C")
	pt := h(t, "6BC1BEE22E409F96E93D7E117393172AAE2D8A571E03AC9C9EB76FAC45AF8E51")

	ecb, err := AESEncryptECB(key, pt[:16])
	require.NoError(t, err)
	assert.Equal(t, "3AD77BB40D7A3660A89ECAF32466EF97", X(ecb))

	iv := h(t, "000102030405060708090A0B0C0D0E0F")
	ct, err := AESEncryptCBC(key, iv, pt)
	require.NoError(t, err)
	assert.Equal(t, "7649ABAC8119B246CEE98E9B12E9197D5086CB9B507219EE95DB113A917678B2", X(ct))
	back, err := AESDecryptCBC(key, iv, ct)
	require.NoError(t, err)
	assert.Equal(t, pt, back)

	// A nil IV is all zeros.
	a, err := AESEncryptCBC(key, nil, pt)
	require.NoError(t, err)
	b, err := AESEncryptCBC(key, make([]byte, 16), pt)
	require.NoError(t, err)
	assert.Equal(t, a, b)
}

func TestAESErrors(t *testing.T) {
	key := make([]byte, 16)
	_, err := NewAESCipher(make([]byte, 8))
	assert.Error(t, err)
	_, err = AESEncryptECB(key, make([]byte, 15))
	assert.ErrorIs(t, err, ErrAESBlockAlignment)
	_, err = AESEncryptECB(make([]byte, 7), make([]byte, 16))
	assert.Error(t, err)
	_, err = AESEncryptCBC(key, nil, make([]byte, 17))
	assert.ErrorIs(t, err, ErrAESBlockAlignment)
	_, err = AESEncryptCBC(key, make([]byte, 8), make([]byte, 16))
	assert.Error(t, err)
	_, err = AESDecryptCBC(make([]byte, 5), nil, make([]byte, 16))
	assert.Error(t, err)
	_, err = AESCheckValue(make([]byte, 10), 6)
	assert.Error(t, err)
	_, err = RandomAESKey(20)
	assert.Error(t, err)
}

func TestRandomAESKey(t *testing.T) {
	for _, n := range []int{16, 24, 32} {
		a, err := RandomAESKey(n)
		require.NoError(t, err)
		b, err := RandomAESKey(n)
		require.NoError(t, err)
		assert.Len(t, a, n)
		assert.NotEqual(t, a, b)
	}
}

// The published AES key-block test LMK. Its check value (9D04A0) is the
// AES-CMAC of an empty message, while key check values (AESCheckValue) are
// the CMAC of a zero block; both were confirmed with OpenSSL.
func TestAESTestLMKCheckValues(t *testing.T) {
	aesLMK := h(t, "9B71333A13F9FAE72F9D0E2DAB4AD6784718012F9244033F3F26A2DE0C8AA11A")
	lmkCheck, err := AESCMAC(aesLMK, nil)
	require.NoError(t, err)
	assert.Equal(t, "9D04A0", X(lmkCheck)[:6])

	kcv, err := AESCheckValue(aesLMK, 6)
	require.NoError(t, err)
	assert.Equal(t, "DB3FB6", kcv)
	full, err := AESCheckValue(aesLMK, 0)
	require.NoError(t, err)
	assert.Equal(t, "DB3FB663EE8D2B660CB7E0FD53D7906E", full)
}
