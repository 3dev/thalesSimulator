package crypto

import (
	"bytes"
	"crypto/cipher"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// NIST SP 800-38A AES-128 test data.
const (
	sp38aKey = "2B7E151628AED2A6ABF7158809CF4F3C"
	sp38aIV  = "000102030405060708090A0B0C0D0E0F"
	sp38aP1  = "6BC1BEE22E409F96E93D7E117393172A"
	sp38aP2  = "AE2D8A571E03AC9C9EB76FAC45AF8E51"
)

func aesBlock(t *testing.T) cipher.Block {
	t.Helper()
	c, err := NewAESCipher(h2b(t, sp38aKey))
	require.NoError(t, err)
	return c
}

func TestCryptKnownAnswers(t *testing.T) {
	c := aesBlock(t)
	cases := []struct {
		name string
		p    ModeParams
		in   string
		want string
	}{
		{"ECB", ModeParams{Mode: ModeECB}, sp38aP1, "3AD77BB40D7A3660A89ECAF32466EF97"},
		{"CBC", ModeParams{Mode: ModeCBC, IV: h2b(t, sp38aIV)}, sp38aP1 + sp38aP2,
			"7649ABAC8119B246CEE98E9B12E9197D5086CB9B507219EE95DB113A917678B2"},
		{"CFB8", ModeParams{Mode: ModeCFB8, IV: h2b(t, sp38aIV)}, "6BC1BEE22E409F96E93D7E117393172AAE2D",
			"3B79424C9C0DD436BACE9E0ED4586A4F32B9"},
		{"OFB64 block", ModeParams{Mode: ModeOFB64, IV: h2b(t, sp38aIV)}, sp38aP1[:16], "3B3FD92EB72DAD20"},
		{"CTR", ModeParams{Mode: ModeCTR, IV: h2b(t, "F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF"), CtrBits: 128},
			sp38aP1 + sp38aP2, "874D6191B620E3261BEF6864990DB6CE9806F66B7970FDFF8617187BB9FFFDFF"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, _, err := Crypt(c, tc.p, h2b(t, tc.in), true)
			require.NoError(t, err)
			assert.Equal(t, tc.want, upper(out))
			back, _, err := Crypt(c, tc.p, out, false)
			require.NoError(t, err)
			assert.Equal(t, tc.in, upper(back))
		})
	}
}

// The 64-bit feedback modes on double-length TDES, checked against OpenSSL's
// des-ede-cfb and des-ede-ofb.
func TestCryptTDESFeedback(t *testing.T) {
	c, err := NewCipher(h2b(t, "0123456789ABCDEFFEDCBA9876543210"))
	require.NoError(t, err)
	iv := h2b(t, "1122334455667788")
	data := bytes.Repeat([]byte("ABCDEFGH"), 5)
	cases := []struct {
		mode CipherMode
		want string
	}{
		{ModeCFB64, "7FF1F46133FDF9CBAF4F68927240367631D35EAAEFEDBB778C0D7351A5BDAC4231F59C1CF92E89C9"},
		{ModeOFB64, "7FF1F46133FDF9CBC6F3D184426498F3D8662A180BBBD47E84B500CF4C9E0DAEEB29910E516080FC"},
	}
	for _, tc := range cases {
		got, next, err := Crypt(c, ModeParams{Mode: tc.mode, IV: iv}, data, true)
		require.NoError(t, err)
		assert.Equal(t, tc.want, upper(got))
		if tc.mode == ModeCFB64 {
			assert.Equal(t, got[len(got)-8:], next, "CFB chains on the last cipher segment")
		}
		back, _, err := Crypt(c, ModeParams{Mode: tc.mode, IV: iv}, got, false)
		require.NoError(t, err)
		assert.Equal(t, data, back)
	}
}

// Chaining: two calls with the returned IV equal one call over all the data.
func TestCryptChaining(t *testing.T) {
	c := aesBlock(t)
	data := bytes.Repeat([]byte{0x5A, 0x01, 0x77, 0x13}, 16)
	for _, m := range []CipherMode{ModeCBC, ModeCFB8, ModeCFB64, ModeOFB8, ModeOFB64, ModeCTR} {
		for _, enc := range []bool{true, false} {
			p := ModeParams{Mode: m, IV: h2b(t, sp38aIV), CtrBits: 32}
			whole, _, err := Crypt(c, p, data, enc)
			require.NoError(t, err)
			first, next, err := Crypt(c, p, data[:32], enc)
			require.NoError(t, err)
			p.IV = next
			second, _, err := Crypt(c, p, data[32:], enc)
			require.NoError(t, err)
			assert.Equal(t, whole, append(first, second...), "mode %d encrypt %v", m, enc)
		}
	}
}

// The counter wraps inside its field and leaves the rest of the IV alone.
func TestCryptCounterField(t *testing.T) {
	c := aesBlock(t)
	iv := h2b(t, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAFFBB")
	p := ModeParams{Mode: ModeCTR, IV: iv, CtrOffset: 8, CtrBits: 8}
	out, next, err := Crypt(c, p, make([]byte, 32), true)
	require.NoError(t, err)
	second := h2b(t, "AAAAAAAAAAAAAAAAAAAAAAAAAAAA00BB")
	want, err := AESEncryptECB(h2b(t, sp38aKey), append(append([]byte(nil), iv...), second...))
	require.NoError(t, err)
	assert.Equal(t, want, out)
	assert.Equal(t, "AAAAAAAAAAAAAAAAAAAAAAAAAAAA01BB", upper(next))
	// A partial final block uses part of the keystream.
	short, _, err := Crypt(c, p, make([]byte, 20), true)
	require.NoError(t, err)
	assert.Equal(t, out[:20], short)
}

func TestCryptErrors(t *testing.T) {
	c := aesBlock(t)
	cases := []struct {
		name string
		p    ModeParams
		n    int
	}{
		{"ECB partial", ModeParams{Mode: ModeECB}, 15},
		{"CBC partial", ModeParams{Mode: ModeCBC}, 17},
		{"CFB64 partial", ModeParams{Mode: ModeCFB64}, 12},
		{"bad IV", ModeParams{Mode: ModeCBC, IV: make([]byte, 8)}, 16},
		{"counter too short", ModeParams{Mode: ModeCTR, CtrBits: 4}, 16},
		{"counter outside block", ModeParams{Mode: ModeCTR, CtrOffset: 100, CtrBits: 64}, 16},
		{"unknown mode", ModeParams{Mode: CipherMode(42)}, 16},
	}
	for _, tc := range cases {
		_, _, err := Crypt(c, tc.p, make([]byte, tc.n), true)
		assert.Error(t, err, tc.name)
	}
	out, next, err := Crypt(c, ModeParams{Mode: ModeCBC}, nil, true)
	require.NoError(t, err)
	assert.Empty(t, out)
	assert.Equal(t, make([]byte, 16), next, "empty CBC input keeps the IV")
}
