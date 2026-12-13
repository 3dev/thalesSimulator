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

// lmkPIN returns a PIN encrypted under the LMK for an account.
func lmkPIN(t *testing.T, h *HSM, pin, acct string) string {
	t.Helper()
	enc, err := h.encryptLMKPIN(pin, acct)
	require.NoError(t, err)
	return enc
}

// badLMKPIN returns an LMK-encrypted PIN field that does not decrypt: its
// length digit decrypts to 9 (a 13-digit PIN).
func badLMKPIN(t *testing.T, h *HSM, acct string) string {
	t.Helper()
	ks, err := accountStream(h.lmk, acct)
	require.NoError(t, err)
	return string('0'+(9+ks[0]-'0')%10) + "0000"
}

// clearLMKPIN decrypts an LMK-encrypted PIN.
func clearLMKPIN(t *testing.T, h *HSM, enc, acct string) string {
	t.Helper()
	pin, err := h.decryptLMKPIN(enc, acct)
	require.NoError(t, err)
	return pin
}

// Published example fields of the IBM offset commands (EE, DE): a PVK,
// account, encrypted decimalisation table and validation data under the
// variant test LMK.
const (
	ibmPVK   = "9A7EC8F365E1C0B0"
	ibmAcct  = "423046815398"
	ibmTable = "DD0BDFA69B41010C"
	ibmVal   = "112233N44556"
)

// ibmNatural computes the example's natural PIN independently.
func ibmNatural(t *testing.T, h *HSM, n int) string {
	t.Helper()
	pvk, err := h.lmk.Decrypt(model.KeyTPK, hx(t, ibmPVK), crypto.SchemeZ)
	require.NoError(t, err)
	table, err := h.decimalisationTable(ibmTable)
	require.NoError(t, err)
	nat, err := crypto.IBMNaturalPIN(pvk, "112233"+"15398"+"44556", table, n)
	require.NoError(t, err)
	return nat
}

func newEncTableHSM(t *testing.T) *HSM {
	t.Helper()
	lmk, err := NewLMKStore(testLMKPairs, "2686047444912422")
	require.NoError(t, err)
	old, err := NewLMKStore(oldLMKPairs(), "")
	require.NoError(t, err)
	return NewHSM(lmk, old, Settings{EncryptedDecTables: true, KeyBlockLMKs: testKBLMKs(t), UserStorageBlock: 'S'})
}

// Published examples: EE derives the natural PIN plus offset 2468, and DE
// gives offset 0835 for the natural PIN plus 0835, with the example's PVK,
// encrypted decimalisation table (also from user storage) and validation
// data. The LMK-encrypted PINs are the simulator's own.
func TestVectorEEDE(t *testing.T) {
	h := newEncTableHSM(t)
	nat := ibmNatural(t, h, 4)

	res := run(h, "EE", ibmPVK+"2468FFFFFFFF"+"04"+ibmAcct+ibmTable+ibmVal)
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, crypto.AddDigits(nat, "2468"), clearLMKPIN(t, h, string(res.Data), ibmAcct))

	pin := lmkPIN(t, h, crypto.AddDigits(nat, "0835"), ibmAcct)
	res = run(h, "DE", ibmPVK+pin+"04"+ibmAcct+ibmTable+ibmVal)
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, "0835FFFFFFFF", string(res.Data))

	require.Equal(t, model.ErrNone, run(h, "LA", "K123"+"01"+ibmTable).ErrorCode)
	res = run(h, "DE", ibmPVK+pin+"04"+ibmAcct+"K123"+ibmVal)
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, "0835FFFFFFFF", string(res.Data))
}

// Published example: the JC PIN block decrypts under the example TPK; the
// LMK-encrypted form is the simulator's own.
func TestVectorJC(t *testing.T) {
	h := newTestHSM(t)
	tpk := "C8784A7C99125103"
	acct := "787296260268"
	key, err := h.lmk.Decrypt(model.KeyTPK, hx(t, tpk), crypto.SchemeZ)
	require.NoError(t, err)
	want, err := decryptPIN(pinKey{key: key}, hx(t, "1166E5FDD7BCFCEA"), "01", account{field: acct})
	require.NoError(t, err)
	res := run(h, "JC", tpk+"1166E5FDD7BCFCEA"+"01"+acct)
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, want, clearLMKPIN(t, h, string(res.Data), acct))
	assert.Equal(t, model.ErrSourceParity, run(h, "JC", lmkEnc(t, h, model.KeyZPK, clearKey8, '0')+"1166E5FDD7BCFCEA"+"01"+acct).ErrorCode)
}

func TestBCBEComparison(t *testing.T) {
	h := newTestHSM(t)
	tpk := lmkEnc(t, h, model.KeyTPK, clearKey8, '0')
	zpk := lmkEnc(t, h, model.KeyZPK, clearKey8, '0')
	pb := encPB(t, clearKey8, "4321", "01")
	good, bad := lmkPIN(t, h, "4321", testAccount), lmkPIN(t, h, "4322", testAccount)
	for name, tc := range map[string]struct{ cmd, body, code string }{
		"BC match":       {"BC", tpk + pb + "01" + testAccount + good, model.ErrNone},
		"BE match":       {"BE", zpk + pb + "01" + testAccount + good, model.ErrNone},
		"BC mismatch":    {"BC", tpk + pb + "01" + testAccount + bad, model.ErrVerification},
		"BC wrong key":   {"BC", zpk + pb + "01" + testAccount + good, model.ErrSourceParity},
		"BC bad LMK PIN": {"BC", tpk + pb + "01" + testAccount + badLMKPIN(t, h, testAccount), model.ErrPinBlock},
		"BC AES PIN":     {"BC", tpk + pb + "01" + testAccount + "M" + strings.Repeat("0", 32), model.ErrCommandDisabled},
		"BC format 48":   {"BC", tpk + pb + "48", model.ErrCommandDisabled},
		"BC bad format":  {"BC", tpk + pb + "99", model.ErrPinBlockFormat},
		"BC trailing":    {"BC", tpk + pb + "01" + testAccount + good + "x", model.ErrInvalidInput},
		"BC AES LMK":     {"BC", tpk + pb + "01" + testAccount + good + "%02", model.ErrCommandDisabled},
		"BC no key":      {"BC", "", model.ErrInvalidInput},
		"BC short PB":    {"BC", tpk + "12", model.ErrInvalidInput},
		"BC account":     {"BC", tpk + pb + "01" + "123", model.ErrInvalidInput},
		"BC short PIN":   {"BC", tpk + pb + "01" + testAccount + "12", model.ErrInvalidInput},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(h, tc.cmd, tc.body).ErrorCode)
		})
	}
}

func TestDieboldCommands(t *testing.T) {
	h := newStorageHSM(t, 'S')
	loadDiebold(t, h, "200")
	val := "FFFFFFFFFFF" + "N"
	full := "FFFFFFFFFFF" + testAccount[7:] + "FFFF"
	nat, err := crypto.DieboldPIN(dieboldClear(), 0x05, full[len(full)-16:])
	require.NoError(t, err)
	pin := "4321"
	offset := crypto.SubDigits(pin, nat)

	// GA derives natural + offset; CE gives the offset back.
	res := run(h, "GA", "K200"+"05"+offset+testAccount+val+"FFFF")
	require.Equal(t, model.ErrNone, res.ErrorCode)
	enc := string(res.Data)
	assert.Equal(t, pin, clearLMKPIN(t, h, enc, testAccount))
	res = run(h, "CE", "K200"+"05"+enc+testAccount+val+"FFFF")
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, offset, string(res.Data))

	tpk := lmkEnc(t, h, model.KeyTPK, clearKey8, '0')
	zpk := lmkEnc(t, h, model.KeyZPK, clearKey8, '0')
	pb := encPB(t, clearKey8, pin, "01")
	for name, tc := range map[string]struct{ cmd, body, code string }{
		"CG match":      {"CG", tpk + "K200" + "05" + pb + "01" + testAccount + val + "FFFF" + offset, model.ErrNone},
		"EG match":      {"EG", zpk + "K200" + "05" + pb + "01" + testAccount + val + "FFFF" + offset, model.ErrNone},
		"CG mismatch":   {"CG", tpk + "K200" + "05" + pb + "01" + testAccount + val + "FFFF" + crypto.AddDigits(offset, "0001"), model.ErrVerification},
		"CG other alg":  {"CG", tpk + "K200" + "06" + pb + "01" + testAccount + val + "FFFF" + offset, model.ErrVerification},
		"CG no table":   {"CG", tpk + "K300" + "05" + pb + "01" + testAccount + val + "FFFF" + offset, model.ErrUserStorage},
		"CG wrong key":  {"CG", zpk + "K200" + "05" + pb + "01" + testAccount + val + "FFFF" + offset, model.ErrSourceParity},
		"CG flag":       {"CG", tpk + "X200", model.ErrInvalidInput},
		"CG index":      {"CG", tpk + "KZZZ", model.ErrInvalidIndex},
		"CG alg":        {"CG", tpk + "K200" + "ZZ", model.ErrInvalidInput},
		"CG no key":     {"CG", "", model.ErrInvalidInput},
		"CG short PB":   {"CG", tpk + "K200" + "05" + "12", model.ErrInvalidInput},
		"CG format":     {"CG", tpk + "K200" + "05" + pb + "99", model.ErrPinBlockFormat},
		"CG format 48":  {"CG", tpk + "K200" + "05" + pb + "48", model.ErrCommandDisabled},
		"CG account":    {"CG", tpk + "K200" + "05" + pb + "01" + "12", model.ErrInvalidInput},
		"CG validation": {"CG", tpk + "K200" + "05" + pb + "01" + testAccount + "ZZZ", model.ErrInvalidInput},
		"CG not hex":    {"CG", tpk + "K200" + "05" + pb + "01" + testAccount + "ZZZZZZZZZZZZZZZZ", model.ErrInvalidInput},
		"CG offset":     {"CG", tpk + "K200" + "05" + pb + "01" + testAccount + val + "FFFF" + "12", model.ErrInvalidInput},
		"CG trailing":   {"CG", tpk + "K200" + "05" + pb + "01" + testAccount + val + "FFFF" + offset + "x", model.ErrInvalidInput},
		"CE bad PIN":    {"CE", "K200" + "05" + badLMKPIN(t, h, testAccount) + testAccount + val + "FFFF", errEncryptedPIN},
		"CE no table":   {"CE", "K300" + "05" + enc + testAccount + val + "FFFF", model.ErrUserStorage},
		"CE ref":        {"CE", "X", model.ErrInvalidInput},
		"CE short PIN":  {"CE", "K200" + "05" + "12", model.ErrInvalidInput},
		"CE account":    {"CE", "K200" + "05" + enc + "12", model.ErrInvalidInput},
		"CE validation": {"CE", "K200" + "05" + enc + testAccount + "Z", model.ErrInvalidInput},
		"CE trailing":   {"CE", "K200" + "05" + enc + testAccount + val + "FFFF" + "x", model.ErrInvalidInput},
		"CE AES LMK":    {"CE", "K200" + "05" + enc + testAccount + val + "FFFF" + "%02", model.ErrCommandDisabled},
		"GA ref":        {"GA", "X", model.ErrInvalidInput},
		"GA offset":     {"GA", "K200" + "05" + "12", model.ErrInvalidInput},
		"GA account":    {"GA", "K200" + "05" + offset + "12", model.ErrInvalidInput},
		"GA validation": {"GA", "K200" + "05" + offset + testAccount + "Z", model.ErrInvalidInput},
		"GA excluded":   {"GA", "K200" + "05" + offset + testAccount + val + "FFFF" + "*0104" + pin, errWeakPIN},
		"GA ex length":  {"GA", "K200" + "05" + offset + testAccount + val + "FFFF" + "*0105" + "12345", errExcludedLength},
		"GA ex bad":     {"GA", "K200" + "05" + offset + testAccount + val + "FFFF" + "*01", model.ErrInvalidInput},
		"GA trailing":   {"GA", "K200" + "05" + offset + testAccount + val + "FFFF" + "x", model.ErrInvalidInput},
		"GA AES LMK":    {"GA", "K200" + "05" + offset + testAccount + val + "FFFF" + "%02", model.ErrCommandDisabled},
		"GA no table":   {"GA", "K300" + "05" + offset + testAccount + val + "FFFF", model.ErrUserStorage},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(h, tc.cmd, tc.body).ErrorCode)
		})
	}

	// A 5-digit PIN has no Diebold offset.
	h.settings.PINLength = 5
	assert.Equal(t, errExcludedLength, run(h, "CE", "K200"+"05"+lmkPIN(t, h, "12345", testAccount)+testAccount+val+"FFFF").ErrorCode)
}

// pvk16/pvkPair are clear PVKs for the IBM and Visa methods.
const pvkPair = "0123456789ABCDEFFEDCBA9876543210"

func TestIBMSelectedPINs(t *testing.T) {
	h := newTestHSM(t)
	tpk := lmkEnc(t, h, model.KeyTPK, clearKey8, '0')
	zpk := lmkEnc(t, h, model.KeyZPK, clearKey8, '0')
	pvk := lmkEnc(t, h, model.KeyTPK, clearKey8, '0')
	pvk2 := lmkEnc(t, h, model.KeyTPK, clearKey, 'U')
	val := "1234567N9012"
	full := "1234567" + testAccount[7:] + "9012"
	offsetOf := func(key, pin string) string {
		off, err := crypto.IBMOffset(hx(t, key), full, decTable, pin)
		require.NoError(t, err)
		return padOffset(off)
	}
	pb := encPB(t, clearKey8, "4321", "01")
	newPB := encPB(t, clearKey8, "98765", "01")
	cur := offsetOf(clearKey8, "4321")

	res := run(h, "BK", "002"+tpk+pvk+pb+"01"+"04"+testAccount+decTable+val)
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, cur, string(res.Data))
	res = run(h, "BK", "001"+zpk+pvk2+pb+"01"+"04"+testAccount+decTable+val)
	require.Equal(t, errPVKWarning, res.ErrorCode, "double-length PVK: advisory 02 with data")
	assert.Equal(t, offsetOf(clearKey, "4321"), string(res.Data))

	res = run(h, "DU", "002"+tpk+pvk+pb+"01"+"04"+testAccount+decTable+val+cur+newPB)
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, offsetOf(clearKey8, "98765"), string(res.Data))

	// A key block PIN key with type FFF.
	kb := lmkKB(t, h, "72", 'D', clearKey8)
	res = run(h, "BK", "FFF"+kb+pvk+pb+"01"+"04"+testAccount+decTable+val)
	require.Equal(t, model.ErrNone, res.ErrorCode)

	require.Equal(t, model.ErrNone, run(h, "BM", "02"+"04"+"1111"+"4321").ErrorCode)
	for name, tc := range map[string]struct{ cmd, body, code string }{
		"BK weak":          {"BK", "002" + tpk + pvk + pb + "01" + "04" + testAccount + decTable + val, errWeakPIN},
		"BK local weak":    {"BK", "002" + tpk + pvk + encPB(t, clearKey8, "5555", "01") + "01" + "04" + testAccount + decTable + val + "*0104" + "5555", errWeakPIN},
		"BK ex length":     {"BK", "002" + tpk + pvk + encPB(t, clearKey8, "5555", "01") + "01" + "04" + testAccount + decTable + val + "*0105" + "55555", errExcludedLength},
		"BK key type":      {"BK", "003" + tpk, model.ErrKeyTypeCode},
		"BK FFF variant":   {"BK", "FFF" + tpk + pvk + pb + "01" + "04" + testAccount + decTable + val, model.ErrKeyTypeCode},
		"BK short type":    {"BK", "00", model.ErrInvalidInput},
		"BK no key":        {"BK", "002", model.ErrInvalidInput},
		"BK no PVK":        {"BK", "002" + tpk, model.ErrInvalidInput},
		"BK short PB":      {"BK", "002" + tpk + pvk + "12", model.ErrInvalidInput},
		"BK format":        {"BK", "002" + tpk + pvk + pb + "99", model.ErrPinBlockFormat},
		"BK format 48":     {"BK", "002" + tpk + pvk + pb + "48", model.ErrCommandDisabled},
		"BK check len":     {"BK", "002" + tpk + pvk + pb + "01" + "x", model.ErrInvalidInput},
		"BK account":       {"BK", "002" + tpk + pvk + pb + "01" + "04" + "12", model.ErrInvalidInput},
		"BK table":         {"BK", "002" + tpk + pvk + pb + "01" + "04" + testAccount + "L" + decTable, model.ErrCommandDisabled},
		"BK table short":   {"BK", "002" + tpk + pvk + pb + "01" + "04" + testAccount + "0123", model.ErrInvalidInput},
		"BK validation":    {"BK", "002" + tpk + pvk + pb + "01" + "04" + testAccount + decTable + "12", model.ErrInvalidInput},
		"BK ex bad":        {"BK", "002" + tpk + pvk + pb + "01" + "04" + testAccount + decTable + val + "*0", model.ErrInvalidInput},
		"BK trailing":      {"BK", "002" + tpk + pvk + pb + "01" + "04" + testAccount + decTable + val + "x", model.ErrInvalidInput},
		"BK wrong key":     {"BK", "001" + tpk + pvk + pb + "01" + "04" + testAccount + decTable + val, model.ErrSourceParity},
		"BK bad PVK":       {"BK", "002" + tpk + zpk + pb + "01" + "04" + testAccount + decTable + val, model.ErrDestParity},
		"BK bad table":     {"BK", "002" + tpk + pvk + pb + "01" + "04" + testAccount + "0000000000000000" + val, model.ErrDecTable},
		"BK check long":    {"BK", "002" + tpk + pvk + pb + "01" + "05" + testAccount + decTable + val, model.ErrPinLength},
		"BK bad PB":        {"BK", "002" + tpk + pvk + strings.Repeat("0", 16) + "01" + "04" + testAccount + decTable + val, model.ErrPinBlock},
		"DU mismatch":      {"DU", "002" + tpk + pvk + encPB(t, clearKey8, "1235", "01") + "01" + "04" + testAccount + decTable + val + cur + newPB, model.ErrVerification},
		"DU weak new":      {"DU", "002" + tpk + pvk + encPB(t, clearKey8, "5678", "01") + "01" + "04" + testAccount + decTable + val + offsetOf(clearKey8, "5678") + pb, errWeakPIN},
		"DU bad offset":    {"DU", "002" + tpk + pvk + pb + "01" + "04" + testAccount + decTable + val + "ZZ", model.ErrOffsetLength},
		"DU short offset":  {"DU", "002" + tpk + pvk + pb + "01" + "04" + testAccount + decTable + val + "12FFFFFFFFFF" + newPB, model.ErrOffsetLength},
		"DU new short":     {"DU", "002" + tpk + pvk + pb + "01" + "04" + testAccount + decTable + val + cur + "12", model.ErrInvalidInput},
		"DU new bad":       {"DU", "002" + tpk + pvk + pb + "01" + "04" + testAccount + decTable + val + cur + strings.Repeat("0", 16), model.ErrPinBlock},
		"DU new too short": {"DU", "002" + tpk + pvk + newPB + "01" + "05" + testAccount + decTable + val + offsetOf(clearKey8, "98765") + pb, model.ErrPinLength},
		"DU trailing":      {"DU", "002" + tpk + pvk + pb + "01" + "04" + testAccount + decTable + val + cur + newPB + "x", model.ErrInvalidInput},
		"DU key type":      {"DU", "009", model.ErrKeyTypeCode},
		"DU no PVK":        {"DU", "002" + tpk, model.ErrInvalidInput},
		"DU short PB":      {"DU", "002" + tpk + pvk + "1", model.ErrInvalidInput},
		"DU format":        {"DU", "002" + tpk + pvk + pb + "99", model.ErrPinBlockFormat},
		"DU format 48":     {"DU", "002" + tpk + pvk + pb + "48", model.ErrCommandDisabled},
		"DU check":         {"DU", "002" + tpk + pvk + pb + "01" + "x", model.ErrInvalidInput},
		"DU account":       {"DU", "002" + tpk + pvk + pb + "01" + "04" + "1", model.ErrInvalidInput},
		"DU validation":    {"DU", "002" + tpk + pvk + pb + "01" + "04" + testAccount + decTable + "1", model.ErrInvalidInput},
		"DU ex":            {"DU", "002" + tpk + pvk + pb + "01" + "04" + testAccount + decTable + val + cur + newPB + "*0", model.ErrInvalidInput},
		"DU wrong key":     {"DU", "001" + tpk + pvk + pb + "01" + "04" + testAccount + decTable + val + cur + newPB, model.ErrSourceParity},
		"DU bad PVK":       {"DU", "002" + tpk + "Z" + strings.Repeat("0", 16) + pb + "01" + "04" + testAccount + decTable + val + cur + newPB, model.ErrDestParity},
		"DU bad table":     {"DU", "002" + tpk + pvk + pb + "01" + "04" + testAccount + "0000000000000000" + val + cur + newPB, model.ErrDecTable},
		"DU bad PB":        {"DU", "002" + tpk + pvk + strings.Repeat("0", 16) + "01" + "04" + testAccount + decTable + val + cur + newPB, model.ErrPinBlock},
		"DU check bad":     {"DU", "002" + tpk + pvk + pb + "01" + "03" + testAccount + decTable + val + cur + newPB, model.ErrPinLength},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(h, tc.cmd, tc.body).ErrorCode)
		})
	}
}

func TestVisaSelectedPINs(t *testing.T) {
	h := newTestHSM(t)
	tpk := lmkEnc(t, h, model.KeyTPK, clearKey8, '0')
	pvk := lmkEnc(t, h, model.KeyTPK, pvkPair, 'U')
	short := lmkEnc(t, h, model.KeyTPK, clearKey8, '0')
	pvvOf := func(pin string) string {
		v, err := crypto.VisaPVV(hx(t, pvkPair), testAccount, '1', pin)
		require.NoError(t, err)
		return v
	}
	pb := encPB(t, clearKey8, "4321", "01")
	newPB := encPB(t, clearKey8, "8765", "01")

	res := run(h, "FW", "002"+tpk+pvk+pb+"01"+testAccount+"1")
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, pvvOf("4321"), string(res.Data))
	res = run(h, "CU", "002"+tpk+pvk+pb+"01"+testAccount+"1"+pvvOf("4321")+newPB)
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, pvvOf("8765"), string(res.Data))
	res = run(h, "DG", pvk+lmkPIN(t, h, "4321", testAccount)+testAccount+"1")
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, pvvOf("4321"), string(res.Data))

	for name, tc := range map[string]struct{ cmd, body, code string }{
		"FW weak":       {"FW", "002" + tpk + pvk + pb + "01" + testAccount + "1" + "*0104" + "4321", errWeakPIN},
		"FW short PVK":  {"FW", "002" + tpk + "U" + short[0:0] + strings.Repeat("0", 1), model.ErrInvalidInput},
		"FW single PVK": {"FW", "002" + tpk + "Z" + short + pb + "01" + testAccount + "1", model.ErrIncompatibleLength},
		"FW key type":   {"FW", "999", model.ErrKeyTypeCode},
		"FW short PB":   {"FW", "002" + tpk + pvk + "1", model.ErrInvalidInput},
		"FW format":     {"FW", "002" + tpk + pvk + pb + "99", model.ErrPinBlockFormat},
		"FW format 48":  {"FW", "002" + tpk + pvk + pb + "48", model.ErrCommandDisabled},
		"FW account":    {"FW", "002" + tpk + pvk + pb + "01" + "1", model.ErrInvalidInput},
		"FW PVKI":       {"FW", "002" + tpk + pvk + pb + "01" + testAccount, model.ErrInvalidInput},
		"FW ex":         {"FW", "002" + tpk + pvk + pb + "01" + testAccount + "1*0", model.ErrInvalidInput},
		"FW trailing":   {"FW", "002" + tpk + pvk + pb + "01" + testAccount + "1x", model.ErrInvalidInput},
		"FW wrong key":  {"FW", "001" + tpk + pvk + pb + "01" + testAccount + "1", model.ErrSourceParity},
		"FW bad PB":     {"FW", "002" + tpk + pvk + strings.Repeat("0", 16) + "01" + testAccount + "1", model.ErrPinBlock},
		"CU mismatch":   {"CU", "002" + tpk + pvk + pb + "01" + testAccount + "1" + "0000" + newPB, model.ErrVerification},
		"CU weak":       {"CU", "002" + tpk + pvk + pb + "01" + testAccount + "1" + pvvOf("4321") + newPB + "*0104" + "8765", errWeakPIN},
		"CU key type":   {"CU", "999", model.ErrKeyTypeCode},
		"CU no PVK":     {"CU", "002" + tpk, model.ErrInvalidInput},
		"CU short PB":   {"CU", "002" + tpk + pvk + "1", model.ErrInvalidInput},
		"CU format":     {"CU", "002" + tpk + pvk + pb + "99", model.ErrPinBlockFormat},
		"CU format 48":  {"CU", "002" + tpk + pvk + pb + "48", model.ErrCommandDisabled},
		"CU account":    {"CU", "002" + tpk + pvk + pb + "01" + "1", model.ErrInvalidInput},
		"CU PVKI":       {"CU", "002" + tpk + pvk + pb + "01" + testAccount, model.ErrInvalidInput},
		"CU PVV":        {"CU", "002" + tpk + pvk + pb + "01" + testAccount + "1" + "12", model.ErrInvalidInput},
		"CU new PB":     {"CU", "002" + tpk + pvk + pb + "01" + testAccount + "1" + "1234" + "12", model.ErrInvalidInput},
		"CU ex":         {"CU", "002" + tpk + pvk + pb + "01" + testAccount + "1" + "1234" + newPB + "*0", model.ErrInvalidInput},
		"CU trailing":   {"CU", "002" + tpk + pvk + pb + "01" + testAccount + "1" + "1234" + newPB + "x", model.ErrInvalidInput},
		"CU wrong key":  {"CU", "001" + tpk + pvk + pb + "01" + testAccount + "1" + "1234" + newPB, model.ErrSourceParity},
		"CU single PVK": {"CU", "002" + tpk + "Z" + short + pb + "01" + testAccount + "1" + "1234" + newPB, model.ErrIncompatibleLength},
		"CU bad PB":     {"CU", "002" + tpk + pvk + strings.Repeat("0", 16) + "01" + testAccount + "1" + "1234" + newPB, model.ErrPinBlock},
		"CU bad new":    {"CU", "002" + tpk + pvk + pb + "01" + testAccount + "1" + pvvOf("4321") + strings.Repeat("0", 16), model.ErrPinBlock},
		"DG weak":       {"DG", pvk + lmkPIN(t, h, "4321", testAccount) + testAccount + "1" + "*020412344321", errWeakPIN},
		"DG no PVK":     {"DG", "", model.ErrInvalidInput},
		"DG PIN":        {"DG", pvk + "12", model.ErrInvalidInput},
		"DG account":    {"DG", pvk + lmkPIN(t, h, "4321", testAccount) + "1", model.ErrInvalidInput},
		"DG PVKI":       {"DG", pvk + lmkPIN(t, h, "4321", testAccount) + testAccount, model.ErrInvalidInput},
		"DG ex":         {"DG", pvk + lmkPIN(t, h, "4321", testAccount) + testAccount + "1*0", model.ErrInvalidInput},
		"DG trailing":   {"DG", pvk + lmkPIN(t, h, "4321", testAccount) + testAccount + "1x", model.ErrInvalidInput},
		"DG AES LMK":    {"DG", pvk + lmkPIN(t, h, "4321", testAccount) + testAccount + "1%02", model.ErrCommandDisabled},
		"DG single PVK": {"DG", "Z" + short + lmkPIN(t, h, "4321", testAccount) + testAccount + "1", model.ErrIncompatibleLength},
		"DG bad PIN":    {"DG", pvk + badLMKPIN(t, h, testAccount) + testAccount + "1", model.ErrPinBlock},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(h, tc.cmd, tc.body).ErrorCode)
		})
	}
}

func TestIBMDeriveAndLMKPINs(t *testing.T) {
	h := newTestHSM(t)
	pvk := lmkEnc(t, h, model.KeyTPK, clearKey8, '0')
	pvk2 := lmkEnc(t, h, model.KeyTPK, clearKey, 'U')
	val := "1234567N9012"
	full := "1234567" + testAccount[7:] + "9012"
	nat, err := crypto.IBMNaturalPIN(hx(t, clearKey8), full, decTable, 4)
	require.NoError(t, err)

	// EE with an all-F offset derives the natural PIN; with '#' it also
	// gives the offset under the new PVK.
	res := run(h, "EE", pvk+"FFFFFFFFFFFF"+"04"+testAccount+decTable+val)
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, nat, clearLMKPIN(t, h, string(res.Data), testAccount))
	res = run(h, "EE", pvk+"#"+pvk2+"1111FFFFFFFF"+"04"+testAccount+decTable+val)
	require.Equal(t, model.ErrNone, res.ErrorCode)
	pin := crypto.AddDigits(nat, "1111")
	d := string(res.Data)
	assert.Equal(t, pin, clearLMKPIN(t, h, d[:5], testAccount))
	off, err := crypto.IBMOffset(hx(t, clearKey), full, decTable, pin)
	require.NoError(t, err)
	assert.Equal(t, padOffset(off), d[5:])
	res = run(h, "EE", pvk2+"1111FFFFFFFF"+"04"+testAccount+decTable+val)
	assert.Equal(t, errPVKWarning, res.ErrorCode, "double-length PVK")

	require.Equal(t, model.ErrNone, run(h, "BM", "01"+"04"+nat).ErrorCode)
	for name, tc := range map[string]struct{ cmd, body, code string }{
		"EE weak":        {"EE", pvk + "FFFFFFFFFFFF" + "04" + testAccount + decTable + val, errWeakPIN},
		"EE long":        {"EE", pvk + "11111FFFFFFF" + "04" + testAccount + decTable + val, model.ErrPinLength},
		"EE offset":      {"EE", pvk + "1", model.ErrOffsetLength},
		"EE offset len":  {"EE", pvk + "111FFFFFFFFF" + "04" + testAccount + decTable + val, model.ErrOffsetLength},
		"EE offset hex":  {"EE", pvk + "11A1FFFFFFFF" + "04" + testAccount + decTable + val, model.ErrOffsetLength},
		"EE no PVK":      {"EE", "", model.ErrInvalidInput},
		"EE no new PVK":  {"EE", pvk + "#", model.ErrInvalidInput},
		"EE check":       {"EE", pvk + "FFFFFFFFFFFF" + "x", model.ErrInvalidInput},
		"EE account":     {"EE", pvk + "FFFFFFFFFFFF" + "04" + "1", model.ErrInvalidInput},
		"EE validation":  {"EE", pvk + "FFFFFFFFFFFF" + "04" + testAccount + decTable + "1", model.ErrInvalidInput},
		"EE ex":          {"EE", pvk + "FFFFFFFFFFFF" + "04" + testAccount + decTable + val + "*0", model.ErrInvalidInput},
		"EE trailing":    {"EE", pvk + "FFFFFFFFFFFF" + "04" + testAccount + decTable + val + "x", model.ErrInvalidInput},
		"EE AES LMK":     {"EE", pvk + "FFFFFFFFFFFF" + "04" + testAccount + decTable + val + "%02", model.ErrCommandDisabled},
		"EE bad PVK":     {"EE", "Z" + strings.Repeat("0", 16) + "1111FFFFFFFF" + "04" + testAccount + decTable + val, model.ErrSourceParity},
		"EE bad new PVK": {"EE", pvk + "#Z" + strings.Repeat("0", 16) + "1111FFFFFFFF" + "04" + testAccount + decTable + val, model.ErrSourceParity},
		"EE bad table":   {"EE", pvk + "1111FFFFFFFF" + "04" + testAccount + "0000000000000000" + val, model.ErrDecTable},
		"DE no PVK":      {"DE", "", model.ErrInvalidInput},
		"DE PIN":         {"DE", pvk + "1", model.ErrInvalidInput},
		"DE check":       {"DE", pvk + lmkPIN(t, h, "4321", testAccount) + "x", model.ErrInvalidInput},
		"DE account":     {"DE", pvk + lmkPIN(t, h, "4321", testAccount) + "04" + "1", model.ErrInvalidInput},
		"DE validation":  {"DE", pvk + lmkPIN(t, h, "4321", testAccount) + "04" + testAccount + decTable + "1", model.ErrInvalidInput},
		"DE trailing":    {"DE", pvk + lmkPIN(t, h, "4321", testAccount) + "04" + testAccount + decTable + val + "x", model.ErrInvalidInput},
		"DE AES LMK":     {"DE", pvk + lmkPIN(t, h, "4321", testAccount) + "04" + testAccount + decTable + val + "%02", model.ErrCommandDisabled},
		"DE bad PVK":     {"DE", "Z" + strings.Repeat("0", 16) + lmkPIN(t, h, "4321", testAccount) + "04" + testAccount + decTable + val, model.ErrSourceParity},
		"DE bad table":   {"DE", pvk + lmkPIN(t, h, "4321", testAccount) + "04" + testAccount + "0000000000000000" + val, model.ErrDecTable},
		"DE bad PIN":     {"DE", pvk + badLMKPIN(t, h, testAccount) + "04" + testAccount + decTable + val, model.ErrPinBlock},
		"DE check long":  {"DE", pvk + lmkPIN(t, h, "4321", testAccount) + "05" + testAccount + decTable + val, model.ErrPinLength},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(h, tc.cmd, tc.body).ErrorCode)
		})
	}
}

func TestBGQKBM(t *testing.T) {
	h := newTestHSM(t)
	// Encrypt under the old LMK by hand: digit-wise addition of the stream.
	ks, err := accountStream(h.old, testAccount)
	require.NoError(t, err)
	plain := "0" + "4321"
	enc := make([]byte, 5)
	for i := range enc {
		enc[i] = '0' + (plain[i]-'0'+ks[i]-'0')%10
	}
	res := run(h, "BG", testAccount+string(enc))
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, "4321", clearLMKPIN(t, h, string(res.Data), testAccount))

	cur := lmkPIN(t, h, "4321", testAccount)
	res = run(h, "QK", cur+testAccount+"999988887777")
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, "4321", clearLMKPIN(t, h, string(res.Data), "999988887777"))

	lmk, err := NewLMKStore(testLMKPairs, "2686047444912422")
	require.NoError(t, err)
	noOld := NewHSM(lmk, nil, Settings{})
	for name, tc := range map[string]struct {
		h         *HSM
		cmd, body string
		code      string
	}{
		"BG no old":      {noOld, "BG", testAccount + cur, model.ErrKeyChangeStorage},
		"BG bad PIN":     {h, "BG", testAccount + badLMKPIN(t, h, testAccount), model.ErrPinBlock},
		"BG account":     {h, "BG", "1", model.ErrInvalidInput},
		"BG AES":         {h, "BG", "4000012345678901;M" + strings.Repeat("0", 32), model.ErrCommandDisabled},
		"BG PIN":         {h, "BG", testAccount + "1", model.ErrInvalidInput},
		"BG trailing":    {h, "BG", testAccount + cur + "x", model.ErrInvalidInput},
		"BG AES LMK":     {h, "BG", testAccount + cur + "%02", model.ErrCommandDisabled},
		"QK PIN":         {h, "QK", "1", model.ErrInvalidInput},
		"QK AES PIN":     {h, "QK", "M" + strings.Repeat("0", 32), model.ErrCommandDisabled},
		"QK old":         {h, "QK", cur + "1", model.ErrInvalidInput},
		"QK new":         {h, "QK", cur + testAccount + "1", model.ErrInvalidInput},
		"QK trailing":    {h, "QK", cur + testAccount + testAccount + "x", model.ErrInvalidInput},
		"QK AES LMK":     {h, "QK", cur + testAccount + testAccount + "%02", model.ErrCommandDisabled},
		"QK bad PIN":     {h, "QK", badLMKPIN(t, h, testAccount) + testAccount + testAccount, model.ErrPinBlock},
		"BM count":       {h, "BM", "x", model.ErrInvalidInput},
		"BM length":      {h, "BM", "01x", model.ErrInvalidInput},
		"BM bad length":  {h, "BM", "0103", model.ErrPinLength},
		"BM short":       {h, "BM", "020412", model.ErrInvalidInput},
		"BM trailing":    {h, "BM", "0104" + "1234" + "x", model.ErrInvalidInput},
		"BM empty table": {h, "BM", "0004", model.ErrNone},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(tc.h, tc.cmd, tc.body).ErrorCode)
		})
	}

	// BM replaces a length's table; a count of 00 empties it.
	require.Equal(t, model.ErrNone, run(h, "BM", "01"+"04"+"1234").ErrorCode)
	assert.True(t, h.weak.contains("1234"))
	require.Equal(t, model.ErrNone, run(h, "BM", "00"+"04").ErrorCode)
	assert.False(t, h.weak.contains("1234"))

	// JA honours the global table: with every 4-digit PIN but one excluded
	// it can only return that one.
	all := map[string]bool{}
	for i := range 10000 {
		all[fmt.Sprintf("%04d", i)] = true
	}
	delete(all, "2468")
	h.weak.mu.Lock()
	h.weak.tables[4] = all
	h.weak.mu.Unlock()
	res = run(h, "JA", testAccount)
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, "2468", clearLMKPIN(t, h, string(res.Data), testAccount))
}
