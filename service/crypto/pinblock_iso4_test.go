package crypto

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestISO4Fields(t *testing.T) {
	pinField, err := iso4PINField("1234", bytes.Repeat([]byte{0x55}, 8))
	require.NoError(t, err)
	assert.Equal(t, "441234AAAAAAAAAA5555555555555555", upper(pinField))
	panField, err := iso4PANField("112233445566778899")
	require.NoError(t, err)
	assert.Equal(t, "61122334455667788990000000000000", upper(panField))
	short, err := iso4PANField("1")
	require.NoError(t, err)
	assert.Equal(t, "00000000000010000000000000000000", upper(short))
}

// Published format 4 vectors.
func TestISO4KnownAnswers(t *testing.T) {
	// Fixed all-FF fill.
	enc, err := encryptPinBlockISO4(h2b(t, "00112233445566778899AABBCCDDEEFF"), "1234",
		"1234567890123456789", bytes.Repeat([]byte{0xFF}, 8))
	require.NoError(t, err)
	assert.Equal(t, "28B41FDDD29B743E93124BD8E32D921E", upper(enc))

	cases := []struct{ key, block, pan, pin string }{
		{"C1D0F8FB4958670DBA40AB1F3752EF0D", "CC17F65586BFD0953010226C4FC5B3CA", "432198765432109870", "1234"},
		{"00112233445566778899AABBCCDDEEFF", "39B69B1B91FE05D48F7EF0D68EB2CBD6", "1", "123456"},
		{"00112233445566778899AABBCCDDEEFF", "28B41FDDD29B743E93124BD8E32D921E", "1234567890123456789", "1234"},
	}
	for _, c := range cases {
		pin, err := DecryptPinBlockISO4(h2b(t, c.key), h2b(t, c.block), c.pan)
		require.NoError(t, err, c.block)
		assert.Equal(t, c.pin, pin)
	}
}

func TestISO4RoundTrip(t *testing.T) {
	key := h2b(t, "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
	for _, pin := range []string{"1234", "123456789012"} {
		a, err := EncryptPinBlockISO4(key, pin, "4111111111111111")
		require.NoError(t, err)
		b, err := EncryptPinBlockISO4(key, pin, "4111111111111111")
		require.NoError(t, err)
		assert.NotEqual(t, a, b, "random fill")
		got, err := DecryptPinBlockISO4(key, a, "4111111111111111")
		require.NoError(t, err)
		assert.Equal(t, pin, got)
		// Another account decodes to garbage.
		_, err = DecryptPinBlockISO4(key, a, "4111111111111112")
		assert.Error(t, err)
	}
}

func TestISO4Errors(t *testing.T) {
	key := h2b(t, "00112233445566778899AABBCCDDEEFF")
	for _, pan := range []string{"", "12345678901234567890", "41111111111A"} {
		_, err := EncryptPinBlockISO4(key, "1234", pan)
		assert.ErrorIs(t, err, ErrAccount, pan)
		_, err = DecryptPinBlockISO4(key, make([]byte, 16), pan)
		assert.ErrorIs(t, err, ErrAccount, pan)
	}
	for _, pin := range []string{"123", "1234567890123", "12a4"} {
		_, err := EncryptPinBlockISO4(key, pin, "4111111111111111")
		assert.ErrorIs(t, err, ErrPinLength, pin)
	}
	_, err := EncryptPinBlockISO4(key[:5], "1234", "4111111111111111")
	assert.Error(t, err, "bad key")
	_, err = DecryptPinBlockISO4(key[:5], make([]byte, 16), "4111111111111111")
	assert.Error(t, err, "bad key")
	_, err = DecryptPinBlockISO4(key, make([]byte, 8), "4111111111111111")
	assert.ErrorIs(t, err, ErrPinBlockContent, "short block")

	// Craft clear PIN fields with bad content and encipher them.
	bad := []struct {
		field string
		want  error
	}{
		{"341234AAAAAAAAAA", ErrPinBlockContent}, // control nibble
		{"431234AAAAAAAAAA", ErrPinLength},
		{"4412B4AAAAAAAAAA", ErrPinBlockContent}, // non-digit
		{"441234AAAAAAAAAF", ErrPinBlockContent}, // fill
	}
	pan := "4111111111111111"
	panField, err := iso4PANField(pan)
	require.NoError(t, err)
	c, err := NewAESCipher(key)
	require.NoError(t, err)
	for _, b := range bad {
		blk := append(h2b(t, b.field), make([]byte, 8)...)
		c.Encrypt(blk, blk)
		c.Encrypt(blk, XOR(blk, panField))
		_, err := DecryptPinBlockISO4(key, blk, pan)
		assert.ErrorIs(t, err, b.want, b.field)
	}
}
