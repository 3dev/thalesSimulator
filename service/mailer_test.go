package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/3dev/thalesSimulator/model"
)

func newPrinterHSM(t *testing.T, dir string, pinLen int) *HSM {
	t.Helper()
	lmk, err := NewLMKStore(testLMKPairs, "2686047444912422")
	require.NoError(t, err)
	return NewHSM(lmk, nil, Settings{KeyBlockLMKs: testKBLMKs(t), PrinterDir: dir, PINLength: pinLen})
}

const mailerAcct = "345678912345"

func TestLMKPINRoundTrip(t *testing.T) {
	for _, maxLen := range []int{4, 8, 12} {
		h := newPrinterHSM(t, "", maxLen)
		for n := 4; n <= maxLen; n++ {
			pin := strings.Repeat("7", n-1) + "3"
			enc, err := h.encryptLMKPIN(pin, mailerAcct)
			require.NoError(t, err)
			require.Len(t, enc, maxLen+1)
			got, err := h.decryptLMKPIN(enc, mailerAcct)
			require.NoError(t, err)
			assert.Equal(t, pin, got)
		}
	}
	h := newPrinterHSM(t, "", 0)
	assert.Equal(t, 4, h.maxPINLength())
	enc, err := h.encryptLMKPIN("1234", mailerAcct)
	require.NoError(t, err)
	again, _ := h.encryptLMKPIN("1234", mailerAcct)
	assert.Equal(t, enc, again, "deterministic")
	other, _ := h.encryptLMKPIN("1234", "123456789012")
	assert.NotEqual(t, enc, other, "bound to the account")

	// A value whose length digit decrypts to more than the field holds.
	ks, err := accountStream(h.lmk, mailerAcct)
	require.NoError(t, err)
	bad := []byte{'0' + (1+ks[0]-'0')%10, ks[1], ks[2], ks[3], ks[4]}
	_, err = h.decryptLMKPIN(string(bad), mailerAcct)
	assert.Equal(t, model.ErrPinBlock, model.CodeOf(err))
}

func TestJAGeneratePIN(t *testing.T) {
	h := newPrinterHSM(t, "", 6)
	for _, tc := range []struct {
		body string
		n    int
	}{
		{mailerAcct, 4},
		{mailerAcct + "06", 6},
		{mailerAcct + "05*00", 5},
		{mailerAcct + "04*0304" + "123456785555%00", 4},
	} {
		res := run(h, "JA", tc.body)
		require.Equal(t, model.ErrNone, res.ErrorCode, tc.body)
		require.Len(t, res.Data, 7)
		pin, err := h.decryptLMKPIN(string(res.Data), mailerAcct)
		require.NoError(t, err)
		assert.Len(t, pin, tc.n)
	}
	for name, tc := range map[string]struct{ body, code string }{
		"short account":     {"12345", model.ErrInvalidInput},
		"length 03":         {mailerAcct + "03", model.ErrPinLength},
		"length 13":         {mailerAcct + "13", model.ErrPinLength},
		"above setting":     {mailerAcct + "07", model.ErrPinLength},
		"excluded length":   {mailerAcct + "04*0105" + "12345", errExcludedLength},
		"excluded bad len":  {mailerAcct + "04*0103" + "123", model.ErrInvalidInput},
		"excluded short":    {mailerAcct + "04*0204" + "1234", model.ErrInvalidInput},
		"excluded no count": {mailerAcct + "04*", model.ErrInvalidInput},
		"excluded no len":   {mailerAcct + "04*01", model.ErrInvalidInput},
		"bad length":        {mailerAcct + "0", model.ErrInvalidInput},
		"trailing":          {mailerAcct + "04x", model.ErrInvalidInput},
		"full PAN (AES)":    {"4123456789012345;", model.ErrCommandDisabled},
		"AES LMK":           {mailerAcct + "%02", model.ErrCommandDisabled},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(h, "JA", tc.body).ErrorCode)
		})
	}
}

func TestParseAndRenderForm(t *testing.T) {
	// The published 2-up example.
	twoUp := ">L>003^0>033^4>L>003^1>023^P>033^5>053^Q>L>003^2>033^6>L>003^3>033^7>L>L>003NEVER" +
		" DISCLOSE YOUR PIN>033 NEVER DISCLOSE YOUR PIN >L>F"
	tokens, err := parseForm(twoUp)
	require.NoError(t, err)
	m1 := &mailerData{pin: "1782", fields: []string{"THOMAS M SMITH", "APT 4B", "39 ELM DR", "MEDIA PA 19063"}}
	m2 := &mailerData{pin: "3690", fields: []string{"", "", "", "", "JOHN R JONES", "427 WEST 9TH ST", "WAYNE PA 19132", ""}}
	out := string(renderForm(tokens, m1, m2, defaultPINWords))
	lines := strings.Split(out, "\r\n")
	assert.Equal(t, "   THOMAS M SMITH"+strings.Repeat(" ", 16)+"JOHN R JONES", lines[1])
	assert.Equal(t, "   APT 4B"+strings.Repeat(" ", 14)+"1782"+strings.Repeat(" ", 6)+"427 WEST 9TH ST"+strings.Repeat(" ", 5)+"3690", lines[2])
	assert.Equal(t, "   MEDIA PA 19063"+strings.Repeat(" ", 16), lines[4]) // >033 then an empty field
	assert.Equal(t, "   NEVER DISCLOSE YOUR PIN        NEVER DISCLOSE YOUR PIN ", lines[6])
	assert.True(t, strings.HasSuffix(out, "\r\n\f"))

	tokens, err = parseForm("^V|21B40^P2^Pa^W^U^R>H>V^M^^10^^1F^F^a")
	require.Error(t, err) // ^a is not a symbol
	tokens, err = parseForm("^V;|21B40;^P2;^V4;^Q;^U;^R;>H>V^M^^10^F^9")
	require.NoError(t, err)
	m1 = &mailerData{pin: "4096", ref: "111122223333", last6: "912345"}
	fields := make([]string, 17)
	fields[16], fields[15], fields[9] = "sixteen", "fifteen", "nine"
	m1.fields = fields
	out = string(renderForm(tokens, m1, nil, defaultPINWords))
	assert.Equal(t, "FOUR ZERO NINE SIX;\x1b\x40;0;SIX;;;111122223333;\t\vsixteenfifteennine", out)
	assert.Equal(t, "", pinText("12", formToken{kind: tokPIN, n: 3}, defaultPINWords))

	for _, bad := range []string{">", ">X", ">12", "^", "^^", "^^2F", "^^1G", "^Z", "|", "|2AB", "|1GG", "|Z"} {
		_, err := parseForm(bad)
		assert.ErrorIs(t, err, errFormSyntax, bad)
	}
}

func TestPrintPINMailer(t *testing.T) {
	dir := t.TempDir()
	h := newPrinterHSM(t, dir, 4)
	enc, err := h.encryptLMKPIN("1234", mailerAcct)
	require.NoError(t, err)

	// No print format yet.
	res := run(h, "PE", "C"+mailerAcct+enc+"NAME")
	require.Equal(t, model.ErrNone, res.ErrorCode)
	require.NotNil(t, res.After)
	assert.Equal(t, model.ErrInvalidInput, res.After.ErrorCode)

	require.Equal(t, model.ErrNone, run(h, "PA", ">L^0>010^P").ErrorCode)
	require.Equal(t, model.ErrNone, run(h, "PC", " ^V ^R ^T>L>F").ErrorCode)
	res = run(h, "PE", "C"+mailerAcct+enc+"NAME~%00")
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, "PZ", res.AfterCode)
	assert.Equal(t, model.ErrNone, res.After.ErrorCode)
	require.Len(t, res.Data, 5+12)
	pc, _ := h.pinCheck("1234", mailerAcct)
	ref, _ := h.referenceNumber(mailerAcct)
	rc, _ := h.referenceCheck(ref)
	assert.Equal(t, pc+rc, string(res.Data))

	files, err := filepath.Glob(filepath.Join(dir, "*.prn"))
	require.NoError(t, err)
	require.Len(t, files, 1)
	got, err := os.ReadFile(files[0])
	require.NoError(t, err)
	assert.Equal(t, "\r\nNAME      1234 ONE TWO THREE FOUR "+ref+" 912345\r\n\f", string(got))
	st, err := os.Stat(files[0])
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())

	// 2-up: A is held, B prints both.
	require.Equal(t, model.ErrNone, run(h, "PA", "^P/^Q ^0 ^1").ErrorCode)
	enc2, _ := h.encryptLMKPIN("9876", "123456789012")
	res = run(h, "PE", "A"+mailerAcct+enc+"LEFT")
	require.Equal(t, model.ErrNone, res.After.ErrorCode)
	res = run(h, "PE", "B123456789012"+enc2+";RIGHT")
	require.Equal(t, model.ErrNone, res.After.ErrorCode)
	files, _ = filepath.Glob(filepath.Join(dir, "*.prn"))
	require.Len(t, files, 2)
	got, _ = os.ReadFile(files[1])
	assert.Equal(t, "1234/9876 LEFT RIGHT", string(got))
	// A B without a held A prints with an empty first mailer.
	res = run(h, "PE", "B123456789012"+enc2+";RIGHT")
	require.Equal(t, model.ErrNone, res.After.ErrorCode)
	files, _ = filepath.Glob(filepath.Join(dir, "*.prn"))
	got, _ = os.ReadFile(files[2])
	assert.Equal(t, "/9876  RIGHT", string(got))

	for name, tc := range map[string]struct{ body, code string }{
		"doc type":       {"X" + mailerAcct + enc, model.ErrInvalidInput},
		"empty":          {"", model.ErrInvalidInput},
		"short account":  {"C1234", model.ErrInvalidInput},
		"short PIN":      {"C" + mailerAcct + "12", model.ErrInvalidInput},
		"bad PIN":        {"C" + mailerAcct + "99999", model.ErrPinBlock},
		"AES form":       {"C4123456789012345;M" + strings.Repeat("0", 32), model.ErrCommandDisabled},
		"AES LMK":        {"C" + mailerAcct + enc + "X~%02", model.ErrCommandDisabled},
		"bad LMK ID":     {"C" + mailerAcct + enc + "X~%9", model.ErrInvalidInput},
		"too many field": {"C" + mailerAcct + enc + strings.Repeat(";", 32), model.ErrInvalidInput},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(h, "PE", tc.body).ErrorCode)
		})
	}
}

func TestPrintErrorsAndSolicitation(t *testing.T) {
	// No printer configured.
	h := newPrinterHSM(t, "", 4)
	res := run(h, "OA", "C"+mailerAcct+"NAME")
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, "OZ", res.AfterCode)
	assert.Equal(t, model.ErrPrinterNotReady, res.After.ErrorCode)
	ref, _ := h.referenceNumber(mailerAcct)
	rc, _ := h.referenceCheck(ref)
	assert.Equal(t, rc, string(res.Data))

	// An unwritable printer directory.
	h = newPrinterHSM(t, filepath.Join(t.TempDir(), "missing"), 4)
	require.Equal(t, model.ErrNone, run(h, "PA", "^R ^0").ErrorCode)
	assert.Equal(t, model.ErrPrinterNotReady, run(h, "OA", "C"+mailerAcct+"NAME").After.ErrorCode)

	dir := t.TempDir()
	h = newPrinterHSM(t, dir, 4)
	require.Equal(t, model.ErrNone, run(h, "PA", "^R ^0").ErrorCode)
	require.Equal(t, model.ErrNone, run(h, "OA", "C"+mailerAcct+"NAME").After.ErrorCode)
	files, _ := filepath.Glob(filepath.Join(dir, "*.prn"))
	require.Len(t, files, 1)
	got, _ := os.ReadFile(files[0])
	assert.Equal(t, ref+" NAME", string(got))

	for name, tc := range map[string]struct{ cmd, body, code string }{
		"OA doc type":   {"OA", "Z", model.ErrInvalidInput},
		"OA account":    {"OA", "C12", model.ErrInvalidInput},
		"OA AES LMK":    {"OA", "C" + mailerAcct + "~%02", model.ErrCommandDisabled},
		"OA many":       {"OA", "C" + mailerAcct + strings.Repeat(";", 40), model.ErrInvalidInput},
		"PA bad symbol": {"PA", "^Z", model.ErrInvalidInput},
		"PA too long":   {"PA", strings.Repeat("x", 300), model.ErrInvalidInput},
		"PC too long":   {"PC", strings.Repeat("x", 299), model.ErrInvalidInput},
		"PC bad symbol": {"PC", ">", model.ErrInvalidInput},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(h, tc.cmd, tc.body).ErrorCode)
		})
	}
	// PC before any PA.
	assert.Equal(t, model.ErrInvalidInput, run(newPrinterHSM(t, dir, 4), "PC", "x").ErrorCode)
	assert.Equal(t, model.ErrNone, run(h, "PA", strings.Repeat("x", 299)).ErrorCode)
}

func TestLIPINWords(t *testing.T) {
	dir := t.TempDir()
	h := newPrinterHSM(t, dir, 4)
	words := []string{"NUL", "UN", "DEUX", "TROIS", "QUATRE", "CINQ", "SIX", "SEPT", "HUIT", "NEUF"}
	var b strings.Builder
	for _, w := range words {
		b.WriteString(strings.ToUpper(string("0123456789ABCDEF"[len(w)])))
		b.WriteString(w)
	}
	require.Equal(t, model.ErrNone, run(h, "LI", b.String()).ErrorCode)
	require.Equal(t, model.ErrNone, run(h, "PA", "^V").ErrorCode)
	enc, _ := h.encryptLMKPIN("2019", mailerAcct)
	require.Equal(t, model.ErrNone, run(h, "PE", "C"+mailerAcct+enc).After.ErrorCode)
	files, _ := filepath.Glob(filepath.Join(dir, "*.prn"))
	got, _ := os.ReadFile(files[0])
	assert.Equal(t, "DEUX NUL UN NEUF", string(got))

	sixteen := strings.Repeat("W", 16)
	assert.Equal(t, model.ErrNone, run(h, "LI", strings.Repeat("0"+sixteen, 10)).ErrorCode)
	for name, body := range map[string]string{
		"short":    "3UN",
		"not hex":  "Z",
		"trailing": strings.Repeat("1A", 10) + "x",
		"missing":  strings.Repeat("1A", 9),
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, model.ErrInvalidInput, run(h, "LI", body).ErrorCode)
		})
	}
}
