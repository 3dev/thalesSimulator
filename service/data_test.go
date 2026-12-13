package service

import (
	"crypto/cipher"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// lmkKB wraps a known clear key in a key block under the AES key block LMK,
// or under the 3DES one for a triple-length DES key.
func lmkKB(t *testing.T, h *HSM, usage string, alg byte, clear string) string {
	t.Helper()
	version := crypto.KeyBlockVersionAES
	if alg != 'A' && len(clear) == 48 {
		version = crypto.KeyBlockVersionDES
	}
	var l *KeyBlockLMK
	for _, k := range h.kbLMKs {
		if k.version == version {
			l = k
		}
	}
	require.NotNil(t, l)
	b, err := l.wrap(crypto.KeyBlockHeader{Usage: usage, Algorithm: alg, ModeOfUse: 'N', KeyVersion: "00", Exportability: 'N'}, hx(t, clear))
	require.NoError(t, err)
	return b
}

// Published example: an AES DEK key block encrypting 64 bytes in ECB mode.
const (
	m0ExampleKey   = "S1009621AB00N00021E96DD97D8B0F388B525E93F522952F7A394F29D6E8C20D8F2775DF5654BDCAFCA96DD6F427AA863"
	m0ExampleClear = "8D56A1282943E097423A6FA8A951BD127D94F16088FEE8DD1BFC506B22CCE4F0" +
		"22BDB3F63A2E6C531F29EFB59130274827CDCE094BD84295B68EE4227B610738"
	m0ExampleCipher = "82DA2F20A0121F58EA006E47AB6321BD09A592AC3C11032069E34C1011261F41" +
		"28BD73CF3BDBE5C91515FF65928FB812380F58B722DA1149A464E77679CD60F0"
)

func TestVectorM0KeyBlock(t *testing.T) {
	h := newTestHSM(t)
	resp := run(h, "M0", "00"+"0"+"0"+"FFF"+m0ExampleKey+"0040"+string(hx(t, m0ExampleClear)))
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Equal(t, "0040"+string(hx(t, m0ExampleCipher)), string(resp.Data))

	// M2 reverses it, here with hex input and output.
	resp = run(h, "M2", "00"+"1"+"1"+"FFF"+m0ExampleKey+"0080"+m0ExampleCipher)
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Equal(t, "0080"+m0ExampleClear, string(resp.Data))
}

func TestCryptDataModes(t *testing.T) {
	h := newTestHSM(t)
	aesKey := "000102030405060708090A0B0C0D0E0F"
	aes := lmkKB(t, h, "D0", 'A', aesKey)
	dek := lmkEnc(t, h, model.KeyDEK, clearKey, 'U')
	ivDES, ivAES := "1122334455667788", "00112233445566778899AABBCCDDEEFF"
	msg := strings.Repeat("Sixteen bytes!!.", 4)

	cases := []struct {
		name, key, mode, iv, extras string
		isAES                       bool
		p                           crypto.ModeParams
	}{
		{"DES ECB", "00B" + dek, "00", "", "", false, crypto.ModeParams{Mode: crypto.ModeECB}},
		{"DES CBC", "00B" + dek, "01", ivDES, "", false, crypto.ModeParams{Mode: crypto.ModeCBC}},
		{"DES CFB8", "00B" + dek, "02", ivDES, "", false, crypto.ModeParams{Mode: crypto.ModeCFB8}},
		{"DES CFB64", "00B" + dek, "03", ivDES, "", false, crypto.ModeParams{Mode: crypto.ModeCFB64}},
		{"DES OFB8", "00B" + dek, "05", ivDES, "1", false, crypto.ModeParams{Mode: crypto.ModeOFB8}},
		{"AES CBC", "FFF" + aes, "01", ivAES, "", true, crypto.ModeParams{Mode: crypto.ModeCBC}},
		{"AES OFB64", "FFF" + aes, "05", ivAES, "8", true, crypto.ModeParams{Mode: crypto.ModeOFB64}},
		{"AES CTR", "FFF" + aes, "06", ivAES, "008" + "016", true, crypto.ModeParams{Mode: crypto.ModeCTR, CtrOffset: 8, CtrBits: 16}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := mustCipher(t, clearKey, false)
			if tc.isAES {
				c = mustCipher(t, aesKey, true)
			}
			p := tc.p
			if tc.iv != "" {
				p.IV = hx(t, tc.iv)
			}
			want, next, err := crypto.Crypt(c, p, []byte(msg), true)
			require.NoError(t, err)
			wantIV := ""
			if tc.mode != "00" && tc.mode != "06" {
				wantIV = upperHex(next)
			}

			resp := run(h, "M0", tc.mode+"2"+"1"+tc.key+tc.iv+tc.extras+lenHex(len(msg), 4)+msg)
			require.Equal(t, model.ErrNone, resp.ErrorCode)
			assert.Equal(t, wantIV+lenHex(2*len(want), 4)+upperHex(want), string(resp.Data))

			resp = run(h, "M2", tc.mode+"1"+"2"+tc.key+tc.iv+tc.extras+lenHex(2*len(want), 4)+upperHex(want))
			require.Equal(t, model.ErrNone, resp.ErrorCode)
			assert.Equal(t, wantIV+lenHex(len(msg), 4)+msg, string(resp.Data))
		})
	}
}

// A BDK encrypts under the transaction's data key.
func TestCryptDataDUKPT(t *testing.T) {
	h := newTestHSM(t)
	msg := strings.Repeat("AB", 16)

	// AES DUKPT: published data encryption key for counter 1.
	bdk := lmkKB(t, h, "B0", 'A', "FEDCBA9876543210F1F1F1F1F1F1F1F1")
	resp := run(h, "M0", "00"+"1"+"1"+"FFF"+bdk+"000"+"123456789012345600000001"+"0020"+msg)
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	want, err := crypto.AESEncryptECB(hx(t, "A35C412EFD41FDB98B69797C02DCD08F"), hx(t, msg))
	require.NoError(t, err)
	assert.Equal(t, "0020"+upperHex(want), string(resp.Data))

	// TDES DUKPT under a variant BDK.
	ksn := "FFFF9876543210E00008"
	vbdk := lmkEnc(t, h, model.KeyBDK, clearZMK, 'U')
	resp = run(h, "M0", "00"+"1"+"1"+"009"+vbdk+"A05"+ksn+"0020"+msg)
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	dk, err := crypto.DukptDataKey(hx(t, clearZMK), hx(t, ksn))
	require.NoError(t, err)
	want, err = crypto.EncryptECB(dk, hx(t, msg))
	require.NoError(t, err)
	assert.Equal(t, "0020"+upperHex(want), string(resp.Data))

	// A BDK-4 derives the same way.
	bdk4 := lmkEnc(t, h, model.MustKeyType("909"), clearZMK, 'U')
	resp = run(h, "M0", "00"+"1"+"1"+"909"+bdk4+"A05"+ksn+"0020"+msg)
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Equal(t, "0020"+upperHex(want), string(resp.Data))

	// Errors: bad counter, single-length TDES BDK.
	assert.Equal(t, model.ErrInvalidInput, run(h, "M0", "00"+"1"+"1"+"FFF"+bdk+"000"+"123456789012345600000000"+"0020"+msg).ErrorCode)
	short := lmkEnc(t, h, model.KeyBDK, clearKey8, '0')
	assert.Equal(t, model.ErrIncompatibleLength, run(h, "M0", "00"+"1"+"1"+"009"+short+"A05"+ksn+"0020"+msg).ErrorCode)
}

// ZEKs and TEKs are data keys too.
func TestCryptDataKeyTypes(t *testing.T) {
	h := newTestHSM(t)
	msg := strings.Repeat("CD", 8)
	want, err := crypto.EncryptECB(hx(t, clearKey), hx(t, msg))
	require.NoError(t, err)
	for _, kt := range []string{"00A", "30B"} {
		key := lmkEnc(t, h, model.MustKeyType(kt), clearKey, 'U')
		resp := run(h, "M0", "00"+"1"+"1"+kt+key+"0010"+msg)
		require.Equal(t, model.ErrNone, resp.ErrorCode, kt)
		assert.Equal(t, "0010"+upperHex(want), string(resp.Data), kt)
	}
}

func TestCryptDataErrors(t *testing.T) {
	h := newTestHSM(t)
	dek := lmkEnc(t, h, model.KeyDEK, clearKey, 'U')
	aes := lmkKB(t, h, "D0", 'A', "000102030405060708090A0B0C0D0E0F")
	pin := lmkKB(t, h, "P0", 'A', "000102030405060708090A0B0C0D0E0F")
	bad, err := h.encodeLMK(model.KeyDEK, make([]byte, 16), 'U')
	require.NoError(t, err)
	tests := []struct {
		name, code, body, want string
	}{
		{"bad mode", "M0", "09", "02"},
		{"mode not digits", "M0", "0X", "02"},
		{"GCM unsupported", "M0", "07", "02"},
		{"bad input format", "M0", "003", "03"},
		{"M2 text input", "M2", "002", "03"},
		{"bad output format", "M0", "0002", "04"},
		{"bad key type", "M0", "0000" + "001" + dek, "05"},
		{"CTR needs AES", "M0", "06" + "00" + "00B" + dek, "D2"},
		{"bad counter", "M0", "06" + "00" + "FFF" + aes + strings.Repeat("0", 32) + "000004", model.ErrInvalidInput},
		{"bad OFB flag", "M0", "05" + "00" + "FFF" + aes + strings.Repeat("0", 32) + "4", "02"},
		{"misaligned", "M0", "00" + "00" + "00B" + dek + "0003ABC", "06"},
		{"too long", "M0", "00" + "00" + "00B" + dek + "7D01", "06"},
		{"bad hex", "M0", "00" + "10" + "00B" + dek + "0002ZZ", "06"},
		{"short message", "M0", "00" + "00" + "00B" + dek + "0010AB", "06"},
		{"wrong usage", "M0", "00" + "00" + "FFF" + pin + "0010" + strings.Repeat("A", 16), model.ErrKeyUsage},
		{"parity", "M0", "00" + "00" + "00B" + bad + "0008" + strings.Repeat("A", 8), model.ErrSourceParity},
		{"short IV", "M0", "01" + "00" + "00B" + dek + "11", model.ErrInvalidInput},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, run(h, tc.code, tc.body).ErrorCode)
		})
	}
}

func TestTranslateData(t *testing.T) {
	h := newTestHSM(t)
	aesKey := "000102030405060708090A0B0C0D0E0F"
	aes := lmkKB(t, h, "D0", 'A', aesKey)
	dek := lmkEnc(t, h, model.KeyDEK, clearKey, 'U')
	ivDES := "1122334455667788"
	msg := []byte(strings.Repeat("0123456789ABCDEF", 3))
	src, srcNext, err := crypto.Crypt(mustCipher(t, clearKey, false), crypto.ModeParams{Mode: crypto.ModeCBC, IV: hx(t, ivDES)}, msg, true)
	require.NoError(t, err)

	// DES CBC to AES ECB, hex in and out.
	resp := run(h, "M4", "01"+"00"+"1"+"1"+"00B"+dek+"FFF"+aes+ivDES+lenHex(2*len(src), 4)+upperHex(src))
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	want, err := crypto.AESEncryptECB(hx(t, aesKey), msg)
	require.NoError(t, err)
	assert.Equal(t, upperHex(srcNext)+lenHex(2*len(want), 4)+upperHex(want), string(resp.Data))

	// AES ECB back to DES CFB8, binary output.
	resp = run(h, "M4", "00"+"02"+"0"+"0"+"FFF"+aes+"00B"+dek+ivDES+lenHex(len(want), 4)+string(want))
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	cfb, next, err := crypto.Crypt(mustCipher(t, clearKey, false), crypto.ModeParams{Mode: crypto.ModeCFB8, IV: hx(t, ivDES)}, msg, true)
	require.NoError(t, err)
	assert.Equal(t, upperHex(next)+lenHex(len(cfb), 4)+string(cfb), string(resp.Data))

	bad, err := h.encodeLMK(model.KeyDEK, make([]byte, 16), 'U')
	require.NoError(t, err)
	block := lenHex(16, 4) + strings.Repeat("A", 16)
	tests := []struct{ name, body, want string }{
		{"bad source mode", "05", "02"},
		{"bad destination mode", "00" + "05", "07"},
		{"bad input format", "00" + "00" + "2", "03"},
		{"bad output format", "00" + "00" + "0" + "2", "04"},
		{"bad source key type", "00" + "00" + "00" + "001" + dek, "05"},
		{"bad destination key type", "00" + "00" + "00" + "00B" + dek + "001" + dek, "08"},
		{"too long", "00" + "00" + "00" + "00B" + dek + "00B" + dek + "7D01", "15"},
		{"source parity", "00" + "00" + "00" + "00B" + bad + "00B" + dek + block, model.ErrSourceParity},
		{"destination parity", "00" + "00" + "00" + "00B" + dek + "00B" + bad + block, model.ErrDestParity},
		{"not whole AES blocks", "00" + "00" + "00" + "00B" + dek + "FFF" + aes + lenHex(8, 4) + "ABCDEFGH", "06"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, run(h, "M4", tc.body).ErrorCode)
		})
	}
}

func mustCipher(t *testing.T, key string, isAES bool) cipher.Block {
	t.Helper()
	if isAES {
		c, err := crypto.NewAESCipher(hx(t, key))
		require.NoError(t, err)
		return c
	}
	c, err := crypto.NewCipher(hx(t, key))
	require.NoError(t, err)
	return c
}
