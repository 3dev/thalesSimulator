package service

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/3dev/thalesSimulator/model"
)

func newClearPINHSM(t *testing.T, clear bool) *HSM {
	t.Helper()
	lmk, err := NewLMKStore(testLMKPairs, "2686047444912422")
	require.NoError(t, err)
	return NewHSM(lmk, nil, Settings{KeyBlockLMKs: testKBLMKs(t), ClearPINs: clear})
}

// Published example: a PIN block under a ZPK translated to LMK encryption.
// The LMK-encrypted form is the simulator's own, but the PIN (1234) and the
// round trip back to the same ISO format 0 block are fixed.
const (
	jeExampleZPK   = "U16FAD09093F342EC35AE6049B4F80834"
	jeExampleBlock = "BE09A161870F9E8F"
)

func TestVectorJEJGRoundTrip(t *testing.T) {
	h := newClearPINHSM(t, true)
	res := run(h, "JE", jeExampleZPK+jeExampleBlock+"01"+mailerAcct)
	require.Equal(t, model.ErrNone, res.ErrorCode)
	enc := string(res.Data)
	require.Len(t, enc, 5)

	ref, _ := h.referenceNumber(mailerAcct)
	res = run(h, "NG", mailerAcct+enc)
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, "1234F"+ref, string(res.Data))

	res = run(h, "JG", jeExampleZPK+"01"+mailerAcct+enc)
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, jeExampleBlock, string(res.Data))

	// BA gives the same LMK-encrypted PIN as JE.
	res = run(h, "BA", "1234F"+mailerAcct+"%00")
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, enc, string(res.Data))
}

func TestJEJGFormats(t *testing.T) {
	h := newClearPINHSM(t, false)
	zpk := odd(t, emvTKClear)
	enc := lmkEnc(t, h, model.KeyZPK, upperHex(zpk), 'U')
	acct := "123456789012"
	plus := "FFFFFF123456789012"
	for _, tc := range []struct{ format, field string }{
		{"01", acct}, {"03", acct}, {"04", plus}, {"05", acct}, {"47", acct},
	} {
		t.Run(tc.format, func(t *testing.T) {
			a := account{field: tc.field}
			block := must(encryptPIN(pinKey{key: zpk}, "4321", tc.format, a))
			res := run(h, "JE", enc+block+tc.format+tc.field)
			require.Equal(t, model.ErrNone, res.ErrorCode)
			lmkPIN := string(res.Data)
			got, err := h.decryptLMKPIN(lmkPIN, a.iso12())
			require.NoError(t, err)
			assert.Equal(t, "4321", got)

			res = run(h, "JG", enc+tc.format+tc.field+lmkPIN)
			require.Equal(t, model.ErrNone, res.ErrorCode)
			out := must(hexBytes(string(res.Data)))
			pin, err := decryptPIN(pinKey{key: zpk}, out, tc.format, a)
			require.NoError(t, err)
			assert.Equal(t, "4321", pin)
		})
	}
}

func TestLMKPINCommandErrors(t *testing.T) {
	on := newClearPINHSM(t, true)
	off := newClearPINHSM(t, false)
	zpk := odd(t, emvTKClear)
	enc := lmkEnc(t, on, model.KeyZPK, upperHex(zpk), 'U')
	tpk := lmkEnc(t, on, model.KeyTPK, upperHex(zpk), 'U')
	aesZPK := lmkKB(t, on, "P0", 'A', emvAESClear)
	lmkPIN, _ := on.encryptLMKPIN("1234", mailerAcct)
	long := must(encryptPIN(pinKey{key: zpk}, "123456", "01", account{field: mailerAcct}))
	for name, tc := range map[string]struct {
		h         *HSM
		cmd, body string
		code      string
	}{
		"BA disabled":      {off, "BA", "1234F" + mailerAcct, model.ErrCommandDisabled},
		"NG disabled":      {off, "NG", mailerAcct + lmkPIN, model.ErrCommandDisabled},
		"BA short":         {on, "BA", "12", model.ErrInvalidInput},
		"BA not digits":    {on, "BA", "12F4F" + mailerAcct, model.ErrInvalidInput},
		"BA PIN short":     {on, "BA", "123FF" + mailerAcct, model.ErrPinLength},
		"BA PIN long":      {on, "BA", "12345" + mailerAcct, model.ErrPinLength},
		"BA account":       {on, "BA", "1234F1234", model.ErrInvalidInput},
		"BA trailing":      {on, "BA", "1234F" + mailerAcct + "x", model.ErrInvalidInput},
		"BA full PAN":      {on, "BA", "1234F4123456789012345;", model.ErrCommandDisabled},
		"BA AES LMK":       {on, "BA", "1234F" + mailerAcct + "%02", model.ErrCommandDisabled},
		"NG short PIN":     {on, "NG", mailerAcct + "12", model.ErrInvalidInput},
		"NG bad PIN":       {on, "NG", mailerAcct + "99999", model.ErrPinBlock},
		"NG AES form":      {on, "NG", "4123456789012345;M" + strings.Repeat("0", 32), model.ErrCommandDisabled},
		"NG AES LMK":       {on, "NG", mailerAcct + lmkPIN + "%02", model.ErrCommandDisabled},
		"NG trailing":      {on, "NG", mailerAcct + lmkPIN + "x", model.ErrInvalidInput},
		"JE no key":        {on, "JE", "", model.ErrInvalidInput},
		"JE wrong key":     {on, "JE", tpk + jeExampleBlock + "01" + mailerAcct, model.ErrSourceParity},
		"JE short block":   {on, "JE", enc + "BE09", model.ErrInvalidInput},
		"JE bad format":    {on, "JE", enc + jeExampleBlock + "99" + mailerAcct, model.ErrPinBlockFormat},
		"JE format 48":     {on, "JE", aesZPK + strings.Repeat("0", 32) + "48" + "4123456789012345;", model.ErrCommandDisabled},
		"JE AES key 01":    {on, "JE", aesZPK + strings.Repeat("0", 32) + "01" + mailerAcct, model.ErrPinBlockFormat},
		"JE short account": {on, "JE", enc + jeExampleBlock + "01" + "1234", model.ErrInvalidInput},
		"JE trailing":      {on, "JE", enc + jeExampleBlock + "01" + mailerAcct + "x", model.ErrInvalidInput},
		"JE AES LMK":       {on, "JE", enc + jeExampleBlock + "01" + mailerAcct + "%02", model.ErrCommandDisabled},
		"JE PIN too long":  {on, "JE", enc + long + "01" + mailerAcct, model.ErrPinLength},
		"JG no key":        {on, "JG", "", model.ErrInvalidInput},
		"JG bad format":    {on, "JG", enc + "99", model.ErrPinBlockFormat},
		"JG format 48":     {on, "JG", enc + "48", model.ErrCommandDisabled},
		"JG short account": {on, "JG", enc + "01" + "123", model.ErrInvalidInput},
		"JG short PIN":     {on, "JG", enc + "01" + mailerAcct + "12", model.ErrInvalidInput},
		"JG trailing":      {on, "JG", enc + "01" + mailerAcct + lmkPIN + "x", model.ErrInvalidInput},
		"JG AES LMK":       {on, "JG", enc + "01" + mailerAcct + lmkPIN + "%02", model.ErrCommandDisabled},
		"JG wrong key":     {on, "JG", tpk + "01" + mailerAcct + lmkPIN, model.ErrDestParity},
		"JG bad PIN":       {on, "JG", enc + "01" + mailerAcct + "99999", model.ErrPinBlock},
		"JG AES key":       {on, "JG", aesZPK + "01" + mailerAcct + lmkPIN, model.ErrPinBlockFormat},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(tc.h, tc.cmd, tc.body).ErrorCode)
		})
	}
}
