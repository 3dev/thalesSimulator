package crypto

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const sp80038bMsg = "6BC1BEE22E409F96E93D7E117393172AAE2D8A571E03AC9C9EB76FAC45AF8E51" +
	"30C81C46A35CE411E5FBC1191A0A52EFF69F2445DF4F9B17AD2B417BE66C3710"

// NIST SP 800-38B examples: AES-128, AES-256 and TDES (three and two key),
// for empty, partial-block and whole-block messages.
func TestCMACSP80038B(t *testing.T) {
	tests := []struct {
		name, key string
		msgLen    int // bytes of sp80038bMsg
		want      string
	}{
		{"AES-128 empty", "2B7E151628AED2A6ABF7158809CF4F3C", 0, "BB1D6929E95937287FA37D129B756746"},
		{"AES-128 16", "2B7E151628AED2A6ABF7158809CF4F3C", 16, "070A16B46B4D4144F79BDD9DD04A287C"},
		{"AES-128 40", "2B7E151628AED2A6ABF7158809CF4F3C", 40, "DFA66747DE9AE63030CA32611497C827"},
		{"AES-128 64", "2B7E151628AED2A6ABF7158809CF4F3C", 64, "51F0BEBF7E3B9D92FC49741779363CFE"},
		{"AES-256 empty", "603DEB1015CA71BE2B73AEF0857D77811F352C073B6108D72D9810A30914DFF4", 0, "028962F61B7BF89EFC6B551F4667D983"},
		{"AES-256 16", "603DEB1015CA71BE2B73AEF0857D77811F352C073B6108D72D9810A30914DFF4", 16, "28A7023F452E8F82BD4BF28D8C37C35C"},
		{"TDES-3 empty", "8AA83BF8CBDA10620BC1BF19FBB6CD58BC313D4A371CA8B5", 0, "B7A688E122FFAF95"},
		{"TDES-3 8", "8AA83BF8CBDA10620BC1BF19FBB6CD58BC313D4A371CA8B5", 8, "8E8F293136283797"},
		{"TDES-3 20", "8AA83BF8CBDA10620BC1BF19FBB6CD58BC313D4A371CA8B5", 20, "743DDBE0CE2DC2ED"},
		{"TDES-3 32", "8AA83BF8CBDA10620BC1BF19FBB6CD58BC313D4A371CA8B5", 32, "33E6B1092400EAE5"},
		{"TDES-2 empty", "4CF15134A2850DD58A3D10BA80570D38", 0, "BD2EBF9A3BA00361"},
		{"TDES-2 20", "4CF15134A2850DD58A3D10BA80570D38", 20, "62DD1B471902BD4E"},
	}
	msg := h(t, sp80038bMsg)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			key := h(t, tc.key)
			var got []byte
			var err error
			if len(key) == 16 && tc.name[:3] == "AES" || len(key) == 32 {
				got, err = AESCMAC(key, msg[:tc.msgLen])
			} else {
				got, err = TDESCMAC(key, msg[:tc.msgLen])
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, X(got))
		})
	}
}

// The AES-128 subkeys given in SP 800-38B.
func TestCMACSubkeys(t *testing.T) {
	c, err := NewAESCipher(h(t, "2B7E151628AED2A6ABF7158809CF4F3C"))
	require.NoError(t, err)
	k1, k2 := cmacSubkeys(c, 0x87)
	assert.Equal(t, "FBEED618357133667C85E08F7236A8DE", X(k1))
	assert.Equal(t, "F7DDAC306AE266CCF90BC11EE46D513B", X(k2))
}

func TestCMACErrors(t *testing.T) {
	_, err := AESCMAC(make([]byte, 5), nil)
	assert.Error(t, err)
	_, err = TDESCMAC(make([]byte, 8), nil)
	assert.Error(t, err)
	_, err = CMAC(oddBlock{}, nil)
	assert.Error(t, err)
}

// oddBlock is a cipher with a block size CMAC does not support.
type oddBlock struct{}

func (oddBlock) BlockSize() int          { return 4 }
func (oddBlock) Encrypt(dst, src []byte) { copy(dst, src) }
func (oddBlock) Decrypt(dst, src []byte) { copy(dst, src) }

// A message MACed in two parts, the first CBC-chained, equals the CMAC of
// the whole message.
func TestCMACFrom(t *testing.T) {
	c, err := NewAESCipher(h2b(t, sp38aKey))
	require.NoError(t, err)
	msg := h2b(t, sp38aP1+sp38aP2+sp38aP1+"0011")
	whole, err := CMAC(c, msg)
	require.NoError(t, err)
	_, chain, err := Crypt(c, ModeParams{Mode: ModeCBC}, msg[:32], true)
	require.NoError(t, err)
	part, err := CMACFrom(c, chain, msg[32:])
	require.NoError(t, err)
	assert.Equal(t, whole, part)
	_, err = CMACFrom(c, make([]byte, 8), msg)
	assert.Error(t, err)
}
