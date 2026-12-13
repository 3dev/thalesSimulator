package service

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

const (
	testAccount = "400001234562"
	decTable    = "0123456789012345"
)

func encPB(t *testing.T, key, pin, format string) string {
	t.Helper()
	s, err := encryptPIN(pinKey{key: hx(t, key)}, pin, format, account{field: testAccount})
	require.NoError(t, err)
	return s
}

func TestTranslatePIN(t *testing.T) {
	h := newTestHSM(t)
	src := lmkEnc(t, h, model.KeyZPK, clearKey8, '0')
	tpk := lmkEnc(t, h, model.KeyTPK, clearKey8, '0')
	dst := lmkEnc(t, h, model.KeyZPK, clearKey, 'U')
	tests := []struct {
		name, code, body, want string
	}{
		{"CC ISO0 to ISO3", "CC", src + dst + "12" + encPB(t, clearKey8, "123456", "01") + "01" + "47" + testAccount, model.ErrNone},
		{"CA ISO0 to ISO0", "CA", tpk + dst + "12" + encPB(t, clearKey8, "1234", "01") + "01" + "01" + testAccount, model.ErrNone},
		{"CC Diebold to PLUS", "CC", src + dst + "12" + encPB(t, clearKey8, "9876", "03") + "03" + "04" + "FFFFFF" + testAccount, model.ErrNone},
		{"pin too long", "CC", src + dst + "04" + encPB(t, clearKey8, "123456", "01") + "01" + "01" + testAccount, model.ErrPinLength},
		{"bad format", "CC", src + dst + "12" + encPB(t, clearKey8, "1234", "01") + "99", model.ErrPinBlockFormat},
		{"bad dst format", "CC", src + dst + "12" + encPB(t, clearKey8, "1234", "01") + "01" + "88", model.ErrPinBlockFormat},
		{"wrong key gives bad block", "CC", dst + src + "12" + encPB(t, clearKey8, "1234", "01") + "01" + "01" + testAccount, model.ErrPinBlock},
		{"bad testAccount", "CC", src + dst + "12" + encPB(t, clearKey8, "1234", "01") + "01" + "01" + "12345", model.ErrInvalidInput},
		{"bad max len", "CC", src + dst + "XX", model.ErrInvalidInput},
		{"bad block", "CC", src + dst + "12ZZ", model.ErrInvalidInput},
		{"dst missing", "CC", src + "K001", model.ErrUserStorage},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp := run(h, tc.code, tc.body)
			require.Equal(t, tc.want, resp.ErrorCode)
			if tc.want != model.ErrNone {
				return
			}
			d := string(resp.Data)
			fmtCode := d[18:20]
			clear, err := crypto.DecryptECB(hx(t, clearKey), hx(t, d[2:18]))
			require.NoError(t, err)
			pin, err := crypto.DecodePinBlock(fmtCode, clear, testAccount)
			require.NoError(t, err)
			assert.Equal(t, d[:2], twoDigits(len(pin)))
		})
	}
	bad, err := h.encodeLMK(model.KeyZPK, make([]byte, 8), '0')
	require.NoError(t, err)
	assert.Equal(t, model.ErrSourceParity, run(h, "CC", bad+dst+"12"+encPB(t, clearKey8, "1234", "01")+"0101"+testAccount).ErrorCode)
	assert.Equal(t, model.ErrDestParity, run(h, "CC", src+bad+"12"+encPB(t, clearKey8, "1234", "01")+"0101"+testAccount).ErrorCode)
}

func twoDigits(n int) string { return string([]byte{byte('0' + n/10), byte('0' + n%10)}) }

func TestVerifyIBM(t *testing.T) {
	h := newTestHSM(t)
	tpk := lmkEnc(t, h, model.KeyTPK, clearKey8, '0')
	zpk := lmkEnc(t, h, model.KeyZPK, clearKey8, '0')
	pvk := lmkEnc(t, h, model.KeyTPK, clearZMK[:16], '0')
	pvk2 := lmkEnc(t, h, model.KeyTPK, clearZMK, 'U')
	val := "12345678901N"
	val16 := "12345678901" + testAccount[7:]
	off, err := crypto.IBMOffset(hx(t, clearZMK[:16]), val16, decTable, "4321")
	require.NoError(t, err)
	off2, err := crypto.IBMOffset(hx(t, clearZMK), val16, decTable, "4321")
	require.NoError(t, err)
	offP, err := crypto.IBMOffset(hx(t, clearZMK[:16]), "0123456789ABCDEF", decTable, "4321")
	require.NoError(t, err)
	encTable, err := h.lmk.Encrypt(model.KeyDecTable, hx(t, decTable), crypto.SchemeZ)
	require.NoError(t, err)
	pb := encPB(t, clearKey8, "4321", "01")
	pad := "FFFFFFFF"

	tests := []struct {
		name, code, body, want string
	}{
		{"DA ok", "DA", tpk + pvk + "12" + pb + "01" + "04" + testAccount + decTable + val + off + pad, model.ErrNone},
		{"EA ok", "EA", zpk + pvk + "12" + pb + "01" + "04" + testAccount + decTable + val + off + pad, model.ErrNone},
		{"encrypted table needs setting", "DA", tpk + pvk + "12" + pb + "01" + "04" + testAccount + upperHex(encTable) + val + off + pad, model.ErrDecTable},
		{"P validation", "DA", tpk + pvk + "12" + pb + "01" + "04" + testAccount + decTable + "P0123456789ABCDEF" + offP + pad, model.ErrNone},
		{"double PVK warning", "DA", tpk + pvk2 + "12" + pb + "01" + "04" + testAccount + decTable + val + off2 + pad, model.ErrKeyLength},
		{"wrong offset", "DA", tpk + pvk + "12" + pb + "01" + "04" + testAccount + decTable + val + "0000" + pad, model.ErrVerification},
		{"bad table", "DA", tpk + pvk + "12" + pb + "01" + "04" + testAccount + "0000000000000000" + val + off + pad, model.ErrDecTable},
		{"bad table hex", "DA", tpk + pvk + "12" + pb + "01" + "04" + testAccount + "GGGGGGGGGGGGGGGG" + val + off + pad, model.ErrDecTable},
		{"few digits table", "DA", tpk + pvk + "12" + pb + "01" + "04" + testAccount + "0123012301230123" + val + off + pad, model.ErrDecTable},
		{"pin too long", "DA", tpk + pvk + "03" + pb + "01" + "04" + testAccount + decTable + val + off + pad, model.ErrPinLength},
		{"check len too short", "DA", tpk + pvk + "12" + pb + "01" + "03" + testAccount + decTable + val + off + pad, model.ErrPinLength},
		{"bad validation", "DA", tpk + pvk + "12" + pb + "01" + "04" + testAccount + decTable + "ZZZZZZZZZZZZ" + off + pad, model.ErrInvalidInput},
		{"bad offset", "DA", tpk + pvk + "12" + pb + "01" + "04" + testAccount + decTable + val + "ZZZZZZZZZZZZ", model.ErrOffsetLength},
		{"short", "DA", tpk + pvk + "12" + pb + "01" + "04" + testAccount, model.ErrInvalidInput},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, run(h, tc.code, tc.body).ErrorCode)
		})
	}
}

func TestVerifyPVV(t *testing.T) {
	h := newTestHSM(t)
	tpk := lmkEnc(t, h, model.KeyTPK, clearKey8, '0')
	zpk := lmkEnc(t, h, model.KeyZPK, clearKey8, '0')
	pvkPair := lmkEnc(t, h, model.KeyTPK, clearZMK, '0')
	pvkU := lmkEnc(t, h, model.KeyTPK, clearZMK, 'U')
	pvkSingle := "Z" + lmkEnc(t, h, model.KeyTPK, clearKey8, 'Z')
	pvv, err := crypto.VisaPVV(hx(t, clearZMK), testAccount, '1', "4321")
	require.NoError(t, err)
	pb := encPB(t, clearKey8, "4321", "01")

	tests := []struct {
		name, code, body, want string
	}{
		{"DC ok", "DC", tpk + pvkPair + pb + "01" + testAccount + "1" + pvv, model.ErrNone},
		{"EC ok U", "EC", zpk + pvkU + pb + "01" + testAccount + "1" + pvv, model.ErrNone},
		{"wrong pvv", "DC", tpk + pvkPair + pb + "01" + testAccount + "1" + "0000", model.ErrVerification},
		{"wrong pvki", "DC", tpk + pvkPair + pb + "01" + testAccount + "2" + pvv, model.ErrVerification},
		{"single pvk", "DC", tpk + pvkSingle + pb + "01" + testAccount + "1" + pvv, model.ErrIncompatibleLength},
		{"bad format", "DC", tpk + pvkPair + pb + "77", model.ErrPinBlockFormat},
		{"short", "DC", tpk + pvkPair + pb + "01" + testAccount, model.ErrInvalidInput},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, run(h, tc.code, tc.body).ErrorCode)
		})
	}
}

func TestPinErrMapping(t *testing.T) {
	assert.Equal(t, model.ErrDecTable, model.CodeOf(pinErr(crypto.ErrDecimalisationTable)))
	assert.Equal(t, model.ErrAccount, model.CodeOf(pinErr(crypto.ErrAccount)))
	assert.Equal(t, model.ErrKeyScheme, model.CodeOf(pinErr(model.Errorf(model.ErrKeyScheme, "x"))))
	assert.Equal(t, model.ErrInvalidInput, model.CodeOf(pinErr(assert.AnError)))
	assert.False(t, isDigitString(""))
}

// TestVerifyIBMEncryptedDecTables covers the EncryptedDecTables setting. In
// that mode every table is decrypted, including one whose ciphertext happens
// to be all decimal digits, which the old content-based guess misread as a
// plaintext table.
func TestVerifyIBMEncryptedDecTables(t *testing.T) {
	lmk, err := NewLMKStore(testLMKPairs, "")
	require.NoError(t, err)
	h := NewHSM(lmk, nil, Settings{DoubleLengthZMK: true, EncryptedDecTables: true})
	tpk := lmkEnc(t, h, model.KeyTPK, clearKey8, '0')
	pvk := lmkEnc(t, h, model.KeyTPK, clearZMK[:16], '0')
	val := "12345678901N"
	val16 := "12345678901" + testAccount[7:]
	pb := encPB(t, clearKey8, "4321", "01")
	head := tpk + pvk + "12" + pb + "01" + "04" + testAccount

	// Search for a valid clear table whose encryption is all digits (about 1
	// in 2000 tables): "0123456789" followed by six varying digits.
	var clearTable, digitCipher string
	for i := 0; i < 1_000_000 && digitCipher == ""; i++ {
		cand := fmt.Sprintf("0123456789%06d", i)
		enc := upperHex(mustEnc(t, h, cand))
		if _, err := h.decimalisationTable(enc); err == nil && isDigitString(enc) {
			clearTable, digitCipher = cand, enc
		}
	}
	require.NotEmpty(t, digitCipher, "no all-digit ciphertext found")

	off, err := crypto.IBMOffset(hx(t, clearZMK[:16]), val16, clearTable, "4321")
	require.NoError(t, err)
	pad := strings.Repeat("F", 12-len(off))
	tests := []struct {
		name, table, want string
	}{
		{"all-digit ciphertext is decrypted", digitCipher, model.ErrNone},
		{"plaintext rejected", "0123456789012345", model.ErrDecTable},
		{"not hex", "GGGGGGGGGGGGGGGG", model.ErrDecTable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, run(h, "DA", head+tc.table+val+off+pad).ErrorCode)
		})
	}
}

// mustEnc encrypts a 16-digit clear decimalisation table under the LMK.
func mustEnc(t *testing.T, h *HSM, table string) []byte {
	t.Helper()
	enc, err := h.lmk.Encrypt(model.KeyDecTable, hx(t, table), crypto.SchemeZ)
	require.NoError(t, err)
	return enc
}
