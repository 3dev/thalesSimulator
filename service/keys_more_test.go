package service

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// zmkClear is a double-length key with odd parity.
const zmkClear = "0123456789ABCDEFFEDCBA9876543210"

func TestB0TranslateScheme(t *testing.T) {
	h := newTestHSM(t)
	x := lmkEnc(t, h, model.KeyZPK, clearKey, 'X')
	res := run(h, "B0", "001"+x+"U")
	require.Equal(t, model.ErrNone, res.ErrorCode)
	require.Equal(t, byte('U'), res.Data[0])
	assert.Equal(t, hx(t, clearKey), decodeLMKField(t, h, model.KeyZPK, string(res.Data)))

	y := lmkEnc(t, h, model.KeyZPK, clearKey+clearKey8, 'Y')
	res = run(h, "B0", "001"+y+"T")
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, hx(t, clearKey+clearKey8), decodeLMKField(t, h, model.KeyZPK, string(res.Data)))

	for name, tc := range map[string]struct{ body, code string }{
		"scheme Z":     {"001" + x + "Z", model.ErrKeyScheme},
		"scheme T":     {"001" + x + "T", model.ErrKeyScheme},
		"wrong type":   {"002" + x + "U", model.ErrSourceParity},
		"key type":     {"0Z1" + x + "U", model.ErrInvalidInput},
		"unknown type": {"0F1" + x + "U", model.ErrKeyTypeCode},
		"short key":    {"001" + "X12", model.ErrInvalidInput},
		"no scheme":    {"001" + x, model.ErrInvalidInput},
		"trailing":     {"001" + x + "Ux", model.ErrInvalidInput},
		"key block":    {"001" + x + "U%01", model.ErrLMKScheme},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(h, "B0", tc.body).ErrorCode)
		})
	}
}

func TestBYTranslateZMK(t *testing.T) {
	h := newTestHSM(t)
	zmki := lmkEnc(t, h, model.KeyZMK, clearKey, 'U')
	underI := kekEnc(t, clearKey, zmkClear, 'U')

	res := run(h, "BY", zmki+underI)
	require.Equal(t, model.ErrNone, res.ErrorCode)
	d := string(res.Data)
	assert.Equal(t, hx(t, zmkClear), decodeLMKField(t, h, model.KeyZMK, d[:33]))
	assert.Equal(t, kcvOf(t, zmkClear, 6), d[33:])

	res = run(h, "BY", zmki+underI+";0U1")
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, d, string(res.Data))

	// A ZMK with a parity error is corrected, with the advisory 01.
	bad := hx(t, zmkClear)
	bad[0] ^= 1
	res = run(h, "BY", zmki+kekEnc(t, clearKey, upperHex(bad), 'U'))
	require.Equal(t, model.ErrVerification, res.ErrorCode)
	assert.Equal(t, hx(t, zmkClear), decodeLMKField(t, h, model.KeyZMK, string(res.Data)[:33]))

	// Key blocks: a ZMKi block and the ZMK in a key block under it.
	kbI := lmkKB(t, h, "K0", 'T', clearKey)
	zmkBlock := kekBlock(t, 'S', clearKey, crypto.KeyBlockHeader{Version: crypto.KeyBlockVersionDES, Reserved: "00", Usage: "52", Algorithm: 'T', ModeOfUse: 'N', KeyVersion: "00", Exportability: 'E'}, zmkClear)
	res = run(h, "BY", kbI+zmkBlock)
	require.Equal(t, model.ErrNone, res.ErrorCode)
	hdr, key := openKB(t, h, string(res.Data[:len(res.Data)-6]))
	assert.Equal(t, "52", hdr.Usage)
	assert.Equal(t, hx(t, zmkClear), key)

	notZMK := kekBlock(t, 'S', clearKey, crypto.KeyBlockHeader{Version: crypto.KeyBlockVersionDES, Reserved: "00", Usage: "P0", Algorithm: 'T', ModeOfUse: 'N', KeyVersion: "00", Exportability: 'E'}, zmkClear)
	for name, tc := range map[string]struct{ body, code string }{
		"not a ZMK":     {kbI + notZMK, model.ErrKeyUsage},
		"options":       {zmki + underI + ";1U1", model.ErrInvalidInput},
		"KCV type":      {zmki + underI + ";0U9", model.ErrInvalidInput},
		"short options": {zmki + underI + ";0", model.ErrInvalidInput},
		"wrong ZMKi":    {lmkEnc(t, h, model.KeyZPK, clearKey, 'U') + underI, model.ErrSourceParity},
		"no ZMK":        {zmki, model.ErrInvalidInput},
		"no ZMKi":       {"", model.ErrInvalidInput},
		"trailing":      {zmki + underI + "x", model.ErrInvalidInput},
		"LMK ID":        {zmki + underI + "%09", model.ErrLMKIdentifier},
		"import fields": {zmki + underI + "#", model.ErrInvalidInput},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(h, "BY", tc.body).ErrorCode)
		})
	}
}

func TestA4FormKey(t *testing.T) {
	h := newTestHSM(t)
	c1, c2, c3 := "0123456789ABCDEFFEDCBA9876543210", "1C1C1C1C1C1C1C1C2A2A2A2A2A2A2A2A", "4040404040404040E0E0E0E0E0E0E0E0"
	want := crypto.FixParity(xorHex(t, c1, c2, c3))
	e := func(c string) string { return lmkEnc(t, h, model.KeyZPK, c, 'U') }
	res := run(h, "A4", "3"+"001"+"U"+e(c1)+e(c2)+e(c3))
	require.Equal(t, model.ErrNone, res.ErrorCode)
	d := string(res.Data)
	assert.Equal(t, want, decodeLMKField(t, h, model.KeyZPK, d[:33]))
	assert.Equal(t, kcvOf(t, upperHex(want), 6), d[33:])

	s1, s2 := lmkEnc(t, h, model.KeyZPK, "0123456789ABCDEF", '0'), lmkEnc(t, h, model.KeyZPK, "1C1C1C1C1C1C1C1C", '0')
	res = run(h, "A4", "2"+"001"+"0"+s1+s2)
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, crypto.FixParity(xorHex(t, "0123456789ABCDEF", "1C1C1C1C1C1C1C1C")), decodeLMKField(t, h, model.KeyZPK, string(res.Data)[:16]))

	// Key block components.
	k1, k2 := lmkKB(t, h, "P0", 'T', c1), lmkKB(t, h, "P0", 'T', c2)
	res = run(h, "A4", "2"+"FFF"+"S"+k1+k2+"#"+"07"+"00")
	require.Equal(t, model.ErrNone, res.ErrorCode)
	hdr, key := openKB(t, h, string(res.Data[:len(res.Data)-6]))
	assert.Equal(t, "P0", hdr.Usage)
	assert.Equal(t, "07", hdr.KeyVersion)
	assert.Equal(t, crypto.FixParity(xorHex(t, c1, c2)), key)

	aes1 := lmkKB(t, h, "D0", 'A', "00112233445566778899AABBCCDDEEFF")
	aes2 := lmkKB(t, h, "D0", 'A', "0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F")
	res = run(h, "A4", "2"+"FFF"+"S"+aes1+aes2+"#"+"00"+"00")
	require.Equal(t, model.ErrNone, res.ErrorCode)
	_, key = openKB(t, h, string(res.Data[:len(res.Data)-6]))
	assert.Equal(t, xorHex(t, "00112233445566778899AABBCCDDEEFF", "0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F"), key)

	bad := hx(t, c2)
	bad[0] ^= 1
	parity := lmkEnc(t, h, model.KeyZPK, upperHex(bad), 'U')
	des := lmkKB(t, h, "P0", 'T', c1+"0123456789ABCDEF")
	for name, tc := range map[string]struct{ body, code string }{
		"one component":  {"1" + "001" + "U" + e(c1), model.ErrInvalidComponents},
		"count":          {"x", model.ErrInvalidInput},
		"key type":       {"2" + "0F1" + "U" + e(c1) + e(c2), model.ErrKeyTypeCode},
		"parity":         {"2" + "001" + "U" + e(c1) + parity, model.ErrSourceParity},
		"lengths":        {"2" + "001" + "U" + e(c1) + s1, model.ErrIncompatibleLength},
		"scheme":         {"2" + "001" + "Z" + e(c1) + e(c2), model.ErrKeyScheme},
		"short":          {"2" + "001" + "U" + e(c1), model.ErrInvalidInput},
		"no scheme":      {"2" + "001", model.ErrInvalidInput},
		"no type":        {"2" + "00", model.ErrInvalidInput},
		"trailing":       {"2" + "001" + "U" + e(c1) + e(c2) + "x", model.ErrInvalidInput},
		"variant KB LMK": {"2" + "001" + "U" + e(c1) + e(c2) + "%01", model.ErrKeyScheme},
		"no # fields":    {"2" + "FFF" + "S" + k1 + k2, model.ErrInvalidInput},
		"bad KVN":        {"2" + "FFF" + "S" + k1 + k2 + "#" + "x", model.ErrInvalidInput},
		"opt count":      {"2" + "FFF" + "S" + k1 + k2 + "#" + "00" + "x", model.ErrInvalidInput},
		"usages":         {"2" + "FFF" + "S" + k1 + lmkKB(t, h, "K0", 'T', c2) + "#0000", model.ErrKeyUsage},
		"algorithms":     {"2" + "FFF" + "S" + aes1 + lmkKB(t, h, "D0", 'T', c2) + "#0000", model.ErrAlgorithm},
		"LMKs":           {"2" + "FFF" + "S" + k1 + des + "#0000", model.ErrLMKIdentifier},
		"variant comp":   {"2" + "FFF" + "S" + e(c1) + e(c2) + "#0000", model.ErrKeyScheme},
		"KB parity":      {"2" + "FFF" + "S" + k1 + lmkKB(t, h, "P0", 'T', upperHex(bad)) + "#0000", model.ErrSourceParity},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(h, "A4", tc.body).ErrorCode)
		})
	}

	// Mode of use and exportability must also match.
	l := h.kbLMKs[len(h.kbLMKs)-1]
	wrapWith := func(mode, export byte) string {
		b, err := l.wrap(crypto.KeyBlockHeader{Usage: "P0", Algorithm: 'T', ModeOfUse: mode, KeyVersion: "00", Exportability: export}, hx(t, c2))
		require.NoError(t, err)
		return b
	}
	assert.Equal(t, model.ErrModeOfUse, run(h, "A4", "2FFFS"+k1+wrapWith('E', 'N')+"#0000").ErrorCode)
	assert.Equal(t, model.ErrExportability, run(h, "A4", "2FFFS"+k1+wrapWith('N', 'E')+"#0000").ErrorCode)
}

// xorHex XORs hex strings of equal length.
func xorHex(t *testing.T, parts ...string) []byte {
	t.Helper()
	out := hx(t, parts[0])
	for _, p := range parts[1:] {
		for i, b := range hx(t, p) {
			out[i] ^= b
		}
	}
	return out
}

func TestLOTranslateDecTable(t *testing.T) {
	h := newTestHSM(t)
	table := hx(t, "0123456789012345")
	enc, err := h.old.Encrypt(model.KeyDecTable, table, crypto.SchemeZ)
	require.NoError(t, err)
	res := run(h, "LO", upperHex(enc))
	require.Equal(t, model.ErrNone, res.ErrorCode)
	clear, err := h.lmk.Decrypt(model.KeyDecTable, hx(t, string(res.Data)), crypto.SchemeZ)
	require.NoError(t, err)
	assert.Equal(t, table, clear)

	lmk, err := NewLMKStore(testLMKPairs, "2686047444912422")
	require.NoError(t, err)
	noOld := NewHSM(lmk, nil, Settings{})
	assert.Equal(t, model.ErrKeyChangeStorage, run(noOld, "LO", upperHex(enc)).ErrorCode)
	assert.Equal(t, model.ErrCommandDisabled, run(h, "LO", "L"+upperHex(enc)+upperHex(enc)).ErrorCode)
	assert.Equal(t, model.ErrInvalidInput, run(h, "LO", "12").ErrorCode)
	assert.Equal(t, model.ErrInvalidInput, run(h, "LO", upperHex(enc)+"x").ErrorCode)
	assert.Equal(t, model.ErrLMKScheme, run(h, "LO", upperHex(enc)+"%01").ErrorCode)
}
