package service

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

const (
	bdkClear = "0123456789ABCDEFFEDCBA9876543210"
	ksn1     = "FFFF9876543210E00001"
)

func TestG0X924Vector(t *testing.T) {
	h := newTestHSM(t)
	bdk := lmkEnc(t, h, model.KeyBDK, bdkClear, 'U')
	zpk := lmkEnc(t, h, model.KeyZPK, clearKey8, '0')
	// ANSI X9.24-1 sample: PIN 1234, PAN 4012345678909, encrypted block 1B9C1845EB993A7A.
	resp := run(h, "G0", bdk+zpk+"A05"+ksn1+"1B9C1845EB993A7A"+"01"+"01"+"401234567890")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d := string(resp.Data)
	assert.Equal(t, "04", d[:2])
	assert.Equal(t, "01", d[18:])
	clear, err := crypto.DecryptECB(hx(t, clearKey8), hx(t, d[2:18]))
	require.NoError(t, err)
	pin, err := crypto.DecodePinBlock("01", clear, "401234567890")
	require.NoError(t, err)
	assert.Equal(t, "1234", pin)
}

func TestCISingleDES(t *testing.T) {
	h := newTestHSM(t)
	bdk := lmkEnc(t, h, model.KeyBDK, bdkClear, '0')
	zpk := lmkEnc(t, h, model.KeyZPK, clearKey8, '0')
	key, err := crypto.DukptPinKeySingle(hx(t, bdkClear), hx(t, "FFFF9876543210E00003"))
	require.NoError(t, err)
	pb := encPB(t, upperHex(key), "1234", "01")

	tests := []struct {
		name, body, want string
	}{
		{"ok 16 char KSN", bdk + zpk + "605" + "9876543210E00003" + pb + "01" + testAccount, model.ErrNone},
		{"plus format", bdk + zpk + "605" + "9876543210E00003" + pb + "04" + "FFFFFF" + testAccount, model.ErrNone},
		{"format not allowed", bdk + zpk + "605" + "9876543210E00003" + pb + "03" + testAccount, "69"},
		{"bad descriptor", bdk + zpk + "FFF", model.ErrInvalidInput},
		{"wrong ksn", bdk + zpk + "605" + "9876543210E00004" + pb + "01" + testAccount, model.ErrPinBlock},
		{"single bdk", "Z" + lmkEnc(t, h, model.KeyBDK, clearKey8, 'Z') + zpk + "605" + "9876543210E00003" + pb + "01" + testAccount, model.ErrIncompatibleLength},
		{"short", bdk + zpk + "605", model.ErrInvalidInput},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, run(h, "CI", tc.body).ErrorCode)
		})
	}
	// With 16 KSN characters the testAccount must match the PIN block's testAccount.
	resp := run(h, "CI", bdk+zpk+"605"+"9876543210E00003"+pb+"01"+testAccount)
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Equal(t, "04", string(resp.Data[:2]))
}

func TestBDKCommands(t *testing.T) {
	h := newTestHSM(t)
	resp := run(h, "BI", "")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Len(t, resp.Data, 32)
	resp = run(h, "BI", ";0U0")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Len(t, decodeLMKField(t, h, model.KeyBDK, string(resp.Data)), 16)
	assert.Equal(t, model.ErrKeyScheme, run(h, "BI", ";0Q0").ErrorCode)
	// TDES DUKPT needs a double-length BDK: triple (T) and single (Z) are refused.
	assert.Equal(t, model.ErrKeyScheme, run(h, "BI", ";0T0").ErrorCode)
	assert.Equal(t, model.ErrKeyScheme, run(h, "BI", ";0Z0").ErrorCode)

	zmk := lmkEnc(t, h, model.KeyZMK, clearZMK, '0')
	bdkLMK := lmkEnc(t, h, model.KeyBDK, bdkClear, '0')
	ex := run(h, "DY", zmk+bdkLMK)
	require.Equal(t, model.ErrNone, ex.ErrorCode)
	d := string(ex.Data)
	assert.Equal(t, kcvOf(t, bdkClear, 8), d[32:])
	assert.Equal(t, hx(t, bdkClear), decodeKEKField(t, clearZMK, d[:32]))

	im := run(h, "DW", zmk+d[:32]+";0U1")
	require.Equal(t, model.ErrNone, im.ErrorCode)
	d = string(im.Data)
	assert.Equal(t, hx(t, bdkClear), decodeLMKField(t, h, model.KeyBDK, d[:33]))
	assert.Equal(t, kcvOf(t, bdkClear, 6), d[33:])

	tests := []struct {
		name, code, body, want string
	}{
		{"DW bad kcv", "DW", zmk + kekEnc(t, clearZMK, bdkClear, '0') + ";009", model.ErrInvalidInput},
		{"DW parity", "DW", zmk + kekEnc(t, clearZMK, "0023456789ABCDEF0123456789ABCDEF", '0'), model.ErrDestParity},
		{"DW single", "DW", zmk + "Z" + kekEnc(t, clearZMK, clearKey8, 'Z'), model.ErrIncompatibleLength},
		{"DY single", "DY", zmk + "Z" + lmkEnc(t, h, model.KeyBDK, clearKey8, 'Z'), model.ErrIncompatibleLength},
		{"DW triple", "DW", zmk + kekEnc(t, clearZMK, clearKey24, 'T'), model.ErrIncompatibleLength},
		{"DY triple", "DY", zmk + lmkEnc(t, h, model.KeyBDK, clearKey24, 'T'), model.ErrNone},
		{"DY single", "DY", zmk + "Z" + lmkEnc(t, h, model.KeyBDK, clearKey8, 'Z'), model.ErrIncompatibleLength},
		{"DY bad kcv", "DY", zmk + bdkLMK + ";009", model.ErrInvalidInput},
		{"DY short", "DY", zmk, model.ErrInvalidInput},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, run(h, tc.code, tc.body).ErrorCode)
		})
	}
}

func TestG0Layout(t *testing.T) {
	h := newTestHSM(t)
	bdk := lmkEnc(t, h, model.KeyBDK, bdkClear, 'U')
	bdk2 := lmkEnc(t, h, model.KeyBDK2, bdkClear, 'U')
	zpk := lmkEnc(t, h, model.KeyZPK, clearKey8, '0')
	key, err := crypto.DukptPinKey(hx(t, bdkClear), hx(t, ksn1))
	require.NoError(t, err)
	// A Diebold (03) source block, translated to ISO 0.
	pb03 := encPB(t, upperHex(key), "1234", "03")

	tests := []struct {
		name, body, want string
	}{
		{"source format 03", bdk + zpk + "A05" + ksn1 + pb03 + "03" + "01" + testAccount, model.ErrNone},
		{"BDK-2 flag", "~" + bdk2 + zpk + "A05" + ksn1 + pb03 + "03" + "01" + testAccount, model.ErrNone},
		{"BDK-1 under BDK-2 flag", "~" + bdk + zpk + "A05" + ksn1 + pb03 + "03" + "01" + testAccount, model.ErrSourceParity},
		{"PLUS output", bdk + zpk + "A05" + ksn1 + pb03 + "03" + "04" + "FFFFFF" + testAccount, model.ErrNone},
		{"PLUS needs 18 characters", bdk + zpk + "A05" + ksn1 + pb03 + "03" + "04" + testAccount, model.ErrInvalidInput},
		{"bad 18-character testAccount", bdk + zpk + "A05" + ksn1 + pb03 + "03" + "04" + "FFFFFFFFFFFFFF1234", model.ErrInvalidInput},
		{"BDK destination disabled", bdk + "*" + bdk, model.ErrNotAuthorized},
		{"reserved KSN digit", bdk + zpk + "A15" + ksn1, model.ErrInvalidInput},
		{"bad source format", bdk + zpk + "A05" + ksn1 + pb03 + "99" + "01" + testAccount, model.ErrPinBlockFormat},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, run(h, "G0", tc.body).ErrorCode)
		})
	}
}
