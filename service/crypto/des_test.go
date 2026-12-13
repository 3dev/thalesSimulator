package crypto

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func h(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	require.NoError(t, err)
	return b
}

func X(b []byte) string { return strings.ToUpper(hex.EncodeToString(b)) }

func TestECBVectors(t *testing.T) {
	tests := []struct {
		name, key, plain, cipher string
	}{
		{"single DES", "0123456789ABCDEF", "4E6F772069732074", "3FA40E8A984D4815"},
		{"double TDES equals single when halves equal", "0123456789ABCDEF0123456789ABCDEF", "4E6F772069732074", "3FA40E8A984D4815"},
		{"triple TDES equals single when parts equal", "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF", "4E6F772069732074", "3FA40E8A984D4815"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, err := EncryptECB(h(t, tc.key), h(t, tc.plain))
			require.NoError(t, err)
			assert.Equal(t, tc.cipher, X(c))
			p, err := DecryptECB(h(t, tc.key), c)
			require.NoError(t, err)
			assert.Equal(t, tc.plain, X(p))
		})
	}
}

func TestECBErrors(t *testing.T) {
	_, err := EncryptECB(make([]byte, 8), make([]byte, 7))
	assert.ErrorIs(t, err, ErrBlockAlignment)
	_, err = EncryptECB(make([]byte, 9), make([]byte, 8))
	assert.Error(t, err)
}

func TestCBCRoundTrip(t *testing.T) {
	key := h(t, "0123456789ABCDEFFEDCBA9876543210")
	data := []byte("0123456789ABCDEF")
	c, err := EncryptCBC(key, nil, data)
	require.NoError(t, err)
	p, err := DecryptCBC(key, nil, c)
	require.NoError(t, err)
	assert.Equal(t, data, p)

	_, err = EncryptCBC(key, []byte{1}, data)
	assert.Error(t, err)
	_, err = EncryptCBC(key, nil, data[:3])
	assert.ErrorIs(t, err, ErrBlockAlignment)
	_, err = EncryptCBC([]byte{1}, nil, data)
	assert.Error(t, err)
}

func TestParity(t *testing.T) {
	assert.True(t, IsOddParity(h(t, "0123456789ABCDEF")))
	assert.False(t, IsOddParity(h(t, "0023456789ABCDEF")))
	assert.True(t, IsOddParity(FixParity(h(t, "0023456789ABCDEF"))))
}

func TestXOR(t *testing.T) {
	assert.Equal(t, []byte{0x0F}, XOR([]byte{0xFF, 1}, []byte{0xF0}))
}

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func TestRandomKey(t *testing.T) {
	for _, n := range []int{8, 16, 24} {
		k, err := RandomKey(n)
		require.NoError(t, err)
		assert.Len(t, k, n)
		assert.True(t, IsOddParity(k))
	}
	_, err := RandomKey(5)
	assert.Error(t, err)

	old := randReader
	randReader = failReader{}
	defer func() { randReader = old }()
	_, err = RandomKey(8)
	assert.Error(t, err)
	_, err = RandomBytes(4)
	assert.Error(t, err)
}
