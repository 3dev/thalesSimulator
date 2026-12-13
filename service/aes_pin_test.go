package service

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

const (
	aesPINKey1 = "000102030405060708090A0B0C0D0E0F"
	aesPINKey2 = "F0E0D0C0B0A090807060504030201000F0E0D0C0B0A09080706050403020100F"
	fullPAN    = "4000012345678901"
)

func iso4Block(t *testing.T, key, pin, pan string) string {
	t.Helper()
	b, err := crypto.EncryptPinBlockISO4(hx(t, key), pin, pan)
	require.NoError(t, err)
	return upperHex(b)
}

func TestAccountForFormat(t *testing.T) {
	full := account{field: fullPAN, full: true}
	assert.Equal(t, fullPAN, full.forFormat(crypto.PinFormatISO4))
	assert.Equal(t, "001234567890", full.forFormat(crypto.PinFormatISO0))
	assert.Equal(t, "FFF400001234567890", full.forFormat(crypto.PinFormatPLUS))
	assert.Equal(t, "001234567890", full.iso12())
	short := account{field: "123456789012", full: true}
	assert.Equal(t, "012345678901", short.forFormat(crypto.PinFormatISO0))
	plain := account{field: "400001234562"}
	assert.Equal(t, "400001234562", plain.forFormat(crypto.PinFormatISO3))
}

func TestTranslatePINFormat48(t *testing.T) {
	h := newTestHSM(t)
	srcAES := lmkKB(t, h, "P0", 'A', aesPINKey1)
	dstAES := lmkKB(t, h, "P0", 'A', aesPINKey2)
	tpkAES := lmkKB(t, h, "71", 'A', aesPINKey1)
	dstDES := lmkEnc(t, h, model.KeyZPK, clearKey, 'U')
	srcDES := lmkEnc(t, h, model.KeyZPK, clearKey8, '0')
	pb48 := iso4Block(t, aesPINKey1, "123456", fullPAN)
	pbDES := encPB(t, clearKey8, "123456", "01")

	t.Run("CC 48 to 48", func(t *testing.T) {
		resp := run(h, "CC", srcAES+dstAES+"12"+pb48+"48"+"48"+fullPAN+";")
		require.Equal(t, model.ErrNone, resp.ErrorCode)
		d := string(resp.Data)
		require.Len(t, d, 2+32+2)
		assert.Equal(t, "06", d[:2])
		assert.Equal(t, "48", d[34:])
		pin, err := crypto.DecryptPinBlockISO4(hx(t, aesPINKey2), hx(t, d[2:34]), fullPAN)
		require.NoError(t, err)
		assert.Equal(t, "123456", pin)
	})
	t.Run("CA 48 to ISO 0", func(t *testing.T) {
		resp := run(h, "CA", tpkAES+dstDES+"12"+pb48+"48"+"01"+fullPAN+";")
		require.Equal(t, model.ErrNone, resp.ErrorCode)
		d := string(resp.Data)
		clear, err := crypto.DecryptECB(hx(t, clearKey), hx(t, d[2:18]))
		require.NoError(t, err)
		pin, err := crypto.DecodePinBlock("01", clear, "001234567890")
		require.NoError(t, err)
		assert.Equal(t, "123456", pin)
	})
	t.Run("CC ISO 0 to 48", func(t *testing.T) {
		resp := run(h, "CC", srcDES+dstAES+"12"+encPBFor(t, clearKey8, "4321", "01", "001234567890")+"01"+"48"+fullPAN+";")
		require.Equal(t, model.ErrNone, resp.ErrorCode)
		d := string(resp.Data)
		pin, err := crypto.DecryptPinBlockISO4(hx(t, aesPINKey2), hx(t, d[2:34]), fullPAN)
		require.NoError(t, err)
		assert.Equal(t, "4321", pin)
	})
	t.Run("CC 48 to PLUS", func(t *testing.T) {
		resp := run(h, "CC", srcAES+dstDES+"12"+pb48+"48"+"04"+fullPAN+";")
		require.Equal(t, model.ErrNone, resp.ErrorCode)
		d := string(resp.Data)
		clear, err := crypto.DecryptECB(hx(t, clearKey), hx(t, d[2:18]))
		require.NoError(t, err)
		pin, err := crypto.DecodePinBlock("04", clear, "FFF400001234567890")
		require.NoError(t, err)
		assert.Equal(t, "123456", pin)
	})

	tests := []struct{ name, body, want string }{
		{"AES key with DES format", srcAES + dstAES + "12" + pb48 + "01" + "48" + fullPAN + ";", model.ErrPinBlockFormat},
		{"DES key with format 48", srcDES + dstAES + "12" + pbDES + "48" + "48" + fullPAN + ";", model.ErrPinBlockFormat},
		{"AES destination with DES format", srcAES + dstAES + "12" + pb48 + "48" + "01" + fullPAN + ";", model.ErrPinBlockFormat},
		{"missing delimiter", srcAES + dstAES + "12" + pb48 + "48" + "48" + fullPAN, model.ErrInvalidInput},
		{"short account", srcAES + dstAES + "12" + pb48 + "48" + "48" + "12345678901;", model.ErrInvalidInput},
		{"wrong account", srcAES + dstAES + "12" + pb48 + "48" + "48" + "4000012345678902;", model.ErrPinBlock},
		{"short AES PIN block", srcAES + dstAES + "12" + pb48[:16], model.ErrInvalidInput},
		{"PIN too long", srcAES + dstAES + "04" + pb48 + "48" + "48" + fullPAN + ";", model.ErrPinLength},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assertPINError(t, tc.want, run(h, "CC", tc.body).ErrorCode)
		})
	}
}

// assertPINError checks a PIN command's error code. A format 48 block read
// with the wrong key or account decrypts to noise because of its random
// fill: usually a bad format nibble (20), but one time in 16 the nibble
// passes and the PIN length check fails instead (24), so 20 accepts both.
func assertPINError(t *testing.T, want, got string) {
	t.Helper()
	if want == model.ErrPinBlock {
		assert.Contains(t, []string{model.ErrPinBlock, model.ErrPinLength}, got)
		return
	}
	assert.Equal(t, want, got)
}

// encPBFor encrypts a DES PIN block for a given account field.
func encPBFor(t *testing.T, key, pin, format, acct string) string {
	t.Helper()
	s, err := encryptPIN(pinKey{key: hx(t, key)}, pin, format, account{field: acct})
	require.NoError(t, err)
	return s
}

func TestVerifyPINFormat48(t *testing.T) {
	h := newTestHSM(t)
	tpk := lmkKB(t, h, "P0", 'A', aesPINKey1)
	pb := iso4Block(t, aesPINKey1, "4321", fullPAN)

	pvkPair := lmkEnc(t, h, model.KeyTPK, clearZMK, 'U')
	pvv, err := crypto.VisaPVV(hx(t, clearZMK), "001234567890", '1', "4321")
	require.NoError(t, err)
	assert.Equal(t, model.ErrNone, run(h, "DC", tpk+pvkPair+pb+"48"+fullPAN+";"+"1"+pvv).ErrorCode)
	assert.Equal(t, model.ErrVerification, run(h, "DC", tpk+pvkPair+pb+"48"+fullPAN+";"+"1"+"0000").ErrorCode)

	pvk := lmkEnc(t, h, model.KeyTPK, clearKey8, '0')
	val := "12345678901N"
	off, err := crypto.IBMOffset(hx(t, clearKey8), "12345678901"+"67890", decTable, "4321")
	require.NoError(t, err)
	body := tpk + pvk + "12" + pb + "48" + "04" + fullPAN + ";" + decTable + val + off + "FFFFFFFF"
	assert.Equal(t, model.ErrNone, run(h, "DA", body).ErrorCode)
}

func TestTranslateDUKPTAES(t *testing.T) {
	h := newTestHSM(t)
	bdkClear := "FEDCBA9876543210F1F1F1F1F1F1F1F1"
	ksn := "123456789012345600000001"
	// Published AES DUKPT PIN key for this BDK and KSN.
	pinKeyTC1 := "AF8CB133A78F8DC2D1359F18527593FB"
	zpk := lmkKB(t, h, "P0", 'A', aesPINKey2)
	pb := iso4Block(t, pinKeyTC1, "1234", fullPAN)

	for _, usage := range []string{"B0", "41"} {
		bdk := lmkKB(t, h, usage, 'A', bdkClear)
		resp := run(h, "G0", bdk+zpk+"000"+ksn+pb+"48"+"48"+fullPAN+";")
		require.Equal(t, model.ErrNone, resp.ErrorCode, usage)
		d := string(resp.Data)
		pin, err := crypto.DecryptPinBlockISO4(hx(t, aesPINKey2), hx(t, d[2:34]), fullPAN)
		require.NoError(t, err)
		assert.Equal(t, "1234", pin)
		assert.Equal(t, "04", d[:2])
	}

	bdk := lmkKB(t, h, "B0", 'A', bdkClear)
	dstDES := lmkEnc(t, h, model.KeyZPK, clearKey, 'U')
	resp := run(h, "G0", bdk+dstDES+"000"+ksn+pb+"48"+"01"+fullPAN+";")
	require.Equal(t, model.ErrNone, resp.ErrorCode, "AES DUKPT to a DES ZPK")

	tests := []struct{ name, body, want string }{
		{"DES source format", bdk + zpk + "000" + ksn + pb + "01" + "48" + fullPAN + ";", model.ErrPinBlockFormat},
		{"zero counter", bdk + zpk + "000" + ksn[:16] + "00000000" + pb + "48" + "48" + fullPAN + ";", model.ErrInvalidInput},
		{"other KSN", bdk + zpk + "000" + ksn[:16] + "00000002" + pb + "48" + "48" + fullPAN + ";", model.ErrPinBlock},
		{"wrong usage", lmkKB(t, h, "D0", 'A', bdkClear) + zpk + "000" + ksn + pb + "48" + "48" + fullPAN + ";", model.ErrKeyUsage},
		{"short KSN", bdk + zpk + "000" + ksn[:20], model.ErrInvalidInput},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assertPINError(t, tc.want, run(h, "G0", tc.body).ErrorCode)
		})
	}
	// CI is single-DES DUKPT only.
	assert.Equal(t, model.ErrAlgorithm, run(h, "CI", bdk+dstDES+"A05"+"FFFF9876543210E00008"+encPB(t, clearKey8, "1234", "01")+"01"+testAccount).ErrorCode)
}

func TestM6M8AES(t *testing.T) {
	h := newTestHSM(t)
	k := "2B7E151628AED2A6ABF7158809CF4F3C"
	cmacKey := lmkKB(t, h, "M6", 'A', k)
	cbcKey := lmkKB(t, h, "M5", 'A', k)
	desKey := lmkKB(t, h, "M1", 'T', clearKey)
	msg := "The quick brown fox jumps over the lazy dog, with AES"
	full, err := crypto.AESCMAC(hx(t, k), []byte(msg))
	require.NoError(t, err)
	padded, err := crypto.PadBlock([]byte(msg), crypto.PadMethod2, 16)
	require.NoError(t, err)

	t.Run("CMAC 32H", func(t *testing.T) {
		resp := run(h, "M6", "0"+"2"+"2"+"6"+"4"+"FFF"+cmacKey+lenHex(len(msg), 4)+msg)
		require.Equal(t, model.ErrNone, resp.ErrorCode)
		assert.Equal(t, upperHex(full), string(resp.Data))
	})
	t.Run("CMAC 8H, hex input", func(t *testing.T) {
		resp := run(h, "M6", "0"+"1"+"0"+"6"+"4"+"FFF"+cmacKey+lenHex(2*len(msg), 4)+upperHex([]byte(msg)))
		require.Equal(t, model.ErrNone, resp.ErrorCode)
		assert.Equal(t, upperHex(full)[:8], string(resp.Data))
	})
	t.Run("CMAC in two parts", func(t *testing.T) {
		long := msg + msg
		whole, err := crypto.AESCMAC(hx(t, k), []byte(long))
		require.NoError(t, err)
		first := run(h, "M6", "1"+"2"+"1"+"6"+"4"+"FFF"+cmacKey+lenHex(48, 4)+long[:48])
		require.Equal(t, model.ErrNone, first.ErrorCode)
		require.Len(t, first.Data, 32)
		last := run(h, "M6", "3"+"2"+"1"+"6"+"4"+"FFF"+cmacKey+string(first.Data)+lenHex(len(long)-48, 4)+long[48:])
		require.Equal(t, model.ErrNone, last.ErrorCode)
		assert.Equal(t, upperHex(whole)[:16], string(last.Data))
	})
	t.Run("CBC-MAC", func(t *testing.T) {
		resp := run(h, "M6", "0"+"2"+"1"+"5"+"2"+"FFF"+cbcKey+lenHex(len(msg), 4)+msg)
		require.Equal(t, model.ErrNone, resp.ErrorCode)
		mac, _, err := crypto.Crypt(mustCipher(t, k, true), crypto.ModeParams{Mode: crypto.ModeCBC}, padded, true)
		require.NoError(t, err)
		assert.Equal(t, upperHex(mac[len(mac)-16:])[:16], string(resp.Data))
	})
	t.Run("DES key block, key type ignored", func(t *testing.T) {
		pad, err := crypto.Pad([]byte(msg), crypto.PadMethod1)
		require.NoError(t, err)
		mac, err := crypto.MACAlg1(hx(t, clearKey), nil, pad)
		require.NoError(t, err)
		resp := run(h, "M6", "0"+"2"+"0"+"1"+"1"+"FFF"+desKey+lenHex(len(msg), 4)+msg)
		require.Equal(t, model.ErrNone, resp.ErrorCode)
		assert.Equal(t, upperHex(mac)[:8], string(resp.Data))
	})
	t.Run("M8", func(t *testing.T) {
		body := "0" + "2" + "2" + "6" + "4" + "FFF" + cmacKey + lenHex(len(msg), 4) + msg
		assert.Equal(t, model.ErrNone, run(h, "M8", body+upperHex(full)).ErrorCode)
		assert.Equal(t, model.ErrVerification, run(h, "M8", body+upperHex(make([]byte, 16))).ErrorCode)
	})

	tak := lmkEnc(t, h, model.KeyTAK, clearKey, 'U')
	tests := []struct{ name, body, want string }{
		{"CMAC needs padding 4", "0" + "2" + "0" + "6" + "2", "09"},
		{"padding 4 only for CMAC", "0" + "2" + "0" + "5" + "4", "09"},
		{"32H only for AES", "0" + "2" + "2" + "3" + "2", model.ErrInvalidInput},
		{"AES algorithm with DES key", "0" + "2" + "0" + "6" + "4" + "003" + tak, "04"},
		{"DES algorithm with AES key", "0" + "2" + "0" + "3" + "2" + "FFF" + cmacKey, "04"},
		{"usage does not match", "0" + "2" + "0" + "6" + "4" + "FFF" + cbcKey + lenHex(len(msg), 4) + msg, model.ErrKeyUsage},
		{"AES multi-block too small", "1" + "2" + "0" + "6" + "4" + "FFF" + cmacKey + lenHex(32, 4) + msg[:32], "06"},
		{"AES part not whole blocks", "1" + "2" + "0" + "6" + "4" + "FFF" + cmacKey + lenHex(50, 4) + msg[:50], "06"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, run(h, "M6", tc.body).ErrorCode)
		})
	}
}
