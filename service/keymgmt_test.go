package service

import (
	"encoding/hex"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

func TestGenerateZPKAndImportRoundTrip(t *testing.T) {
	h := newTestHSM(t)
	zmk := lmkEnc(t, h, model.KeyZMK, clearZMK, '0')
	tests := []struct {
		name, opts string
		zLen, lLen int
		kcvLen     int
	}{
		{"untagged single", "", 16, 16, 16},
		{"double U/U 6-digit KCV", ";UU1", 33, 33, 6},
		{"triple T/T", ";TT1", 49, 49, 6},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp := run(h, "IA", zmk+tc.opts)
			require.Equal(t, model.ErrNone, resp.ErrorCode)
			d := string(resp.Data)
			require.Len(t, d, tc.zLen+tc.lLen+tc.kcvLen)
			underZMK, underLMK, check := d[:tc.zLen], d[tc.zLen:tc.zLen+tc.lLen], d[tc.zLen+tc.lLen:]
			key := decodeLMKField(t, h, model.KeyZPK, underLMK)
			assert.Equal(t, key, decodeKEKField(t, clearZMK, underZMK))
			assert.Equal(t, kcvOf(t, upperHex(key), tc.kcvLen), check)

			// FA imports the ZPK back under the LMK with the same check value.
			imp := run(h, "FA", zmk+underZMK+";0"+string(firstOr(tc.opts, 2, '0'))+string(firstOr(tc.opts, 3, '0')))
			require.Equal(t, model.ErrNone, imp.ErrorCode)
			assert.True(t, strings.HasSuffix(string(imp.Data), check))
		})
	}
}

func firstOr(s string, i int, def byte) byte {
	if i < len(s) {
		return s[i]
	}
	return def
}

func TestGenerateKeyErrors(t *testing.T) {
	h := newTestHSM(t)
	badParity := strings.Repeat("00", 16)
	zmkBad, err := h.encodeLMK(model.KeyZMK, hx(t, badParity), '0')
	require.NoError(t, err)
	zmk := lmkEnc(t, h, model.KeyZMK, clearZMK, '0')
	tests := []struct {
		name, code, body, want string
	}{
		{"ZMK parity", "IA", zmkBad, model.ErrSourceParity},
		{"bad scheme", "IA", zmk + ";UQ0", model.ErrKeyScheme},
		{"bad kcv type", "IA", zmk + ";009", model.ErrInvalidInput},
		{"wrong lmk id", "IA", zmk + "%05", model.ErrLMKIdentifier},
		{"key block lmk id", "IA", zmk + "%01", model.ErrLMKScheme},
		{"short", "IA", "0123", model.ErrInvalidInput},
		{"FI bad flag", "FI", "2" + zmk, model.ErrInvalidInput},
		{"FO bad kcv", "FO", ";009", model.ErrInvalidInput},
		{"FO bad scheme", "FO", ";0Q0", model.ErrKeyScheme},
		{"AS bad scheme", "AS", ";0T0", model.ErrKeyScheme},
		{"AS bad kcv", "AS", ";0U9", model.ErrInvalidInput},
		{"FG bad kcv", "FG", zmk + ";009", model.ErrInvalidInput},
		{"print OC", "OC", "", model.ErrPrinterNotReady},
		{"print OE", "OE", "", model.ErrPrinterNotReady},
		{"print TA", "TA", lmkEnc(t, h, model.KeyTPK, clearKey8, '0') + "NAME;ADDR", model.ErrPrinterNotReady},
		{"print TA parity", "TA", lmkEnc(t, h, model.KeyZPK, clearKey8, '0'), model.ErrSourceParity},
		{"print TA missing TMK", "TA", "", model.ErrInvalidInput},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, run(h, tc.code, tc.body).ErrorCode)
		})
	}
}

func TestGenerateUnderTMK(t *testing.T) {
	h := newTestHSM(t)
	tmk := lmkEnc(t, h, model.KeyTPK, clearZMK, 'U')
	tests := []struct {
		code, opts string
		kt         model.KeyType
		fieldLen   int
	}{
		{"HC", "", model.KeyTPK, 16},
		{"HA", "", model.KeyTAK, 16},
		{"HC", ";UU0", model.KeyTPK, 33},
		{"HA", ";XU0", model.KeyTAK, 33},
	}
	for _, tc := range tests {
		t.Run(tc.code+tc.opts, func(t *testing.T) {
			resp := run(h, tc.code, tmk+tc.opts)
			require.Equal(t, model.ErrNone, resp.ErrorCode)
			d := string(resp.Data)
			require.Len(t, d, 2*tc.fieldLen)
			key := decodeLMKField(t, h, tc.kt, d[tc.fieldLen:])
			assert.Equal(t, key, decodeKEKField(t, clearZMK, d[:tc.fieldLen]))
		})
	}
	assert.Equal(t, model.ErrKeyScheme, run(h, "HC", tmk+";TU0").ErrorCode)
	assert.Equal(t, model.ErrInvalidInput, run(h, "HC", tmk+";").ErrorCode)
	assert.Equal(t, model.ErrKeyScheme, run(h, "HC", tmk+";0Q0").ErrorCode)
	assert.Equal(t, model.ErrInvalidInput, run(h, "HC", tmk+"zz").ErrorCode)
}

func TestFIGeneratesZEKAndZAK(t *testing.T) {
	h := newTestHSM(t)
	zmk := lmkEnc(t, h, model.KeyZMK, clearZMK, '0')
	for flag, kt := range map[string]model.KeyType{"0": model.KeyZEK, "1": model.KeyZAK} {
		resp := run(h, "FI", flag+zmk+";UU1")
		require.Equal(t, model.ErrNone, resp.ErrorCode)
		d := string(resp.Data)
		key := decodeLMKField(t, h, kt, d[33:66])
		assert.Equal(t, key, decodeKEKField(t, clearZMK, d[:33]))
	}
}

func TestFOAndAS(t *testing.T) {
	h := newTestHSM(t)
	resp := run(h, "FO", ";0U1")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d := string(resp.Data)
	wwk := decodeLMKField(t, h, model.KeyWWK, d[:33])
	assert.Equal(t, kcvOf(t, upperHex(wwk), 6), d[33:])

	resp = run(h, "AS", "")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d = string(resp.Data)
	require.Len(t, d, 32+16+16)
	cvk := decodeLMKField(t, h, model.KeyCVK, d[:32])
	assert.Equal(t, kcvOf(t, upperHex(cvk[:8]), 16), d[32:48])

	resp = run(h, "AS", ";0U1")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d = string(resp.Data)
	cvk = decodeLMKField(t, h, model.KeyCVK, d[:33])
	assert.Equal(t, kcvOf(t, upperHex(cvk), 6), d[33:])
}

func TestFGPairOfPVKs(t *testing.T) {
	h := newTestHSM(t)
	zmk := lmkEnc(t, h, model.KeyZMK, clearZMK, '0')
	resp := run(h, "FG", zmk)
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d := string(resp.Data)
	require.Len(t, d, 16*4+16*2)
	left := decodeLMKField(t, h, model.KeyTPK, d[:16])
	assert.Equal(t, left, decodeKEKField(t, clearZMK, d[32:48]))
	assert.Equal(t, kcvOf(t, upperHex(left), 16), d[64:80])

	resp = run(h, "FG", zmk+";UU2")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d = string(resp.Data)
	key := decodeLMKField(t, h, model.KeyTPK, d[:33])
	assert.Equal(t, key, decodeKEKField(t, clearZMK, d[33:66]))
	assert.Equal(t, kcvOf(t, upperHex(key), 6), d[66:])
}

func TestTranslateToTMK(t *testing.T) {
	h := newTestHSM(t)
	tmk := lmkEnc(t, h, model.KeyTPK, clearZMK, 'U')
	for code, kt := range map[string]model.KeyType{"AE": model.KeyTPK, "AG": model.KeyTAK} {
		resp := run(h, code, tmk+lmkEnc(t, h, kt, clearKey, 'U'))
		require.Equal(t, model.ErrNone, resp.ErrorCode, code)
		assert.Equal(t, hx(t, clearKey), decodeKEKField(t, clearZMK, string(resp.Data)))
	}
	bad, err := h.encodeLMK(model.KeyTAK, hx(t, "0000000000000000"), '0')
	require.NoError(t, err)
	assert.Equal(t, model.ErrDestParity, run(h, "AG", tmk+bad).ErrorCode)
	assert.Equal(t, model.ErrInvalidInput, run(h, "AG", tmk).ErrorCode)
}

func TestExportImportRoundTrip(t *testing.T) {
	h := newTestHSM(t)
	zmk := lmkEnc(t, h, model.KeyZMK, clearZMK, '0')
	tests := []struct {
		exp, imp, flag string
		kt             model.KeyType
	}{
		{"FE", "FC", "", model.KeyTPK},
		{"GC", "FA", "", model.KeyZPK},
		{"MG", "MI", "", model.KeyTAK},
		{"FQ", "FS", "", model.KeyWWK},
		{"FM", "FK", "0", model.KeyZEK},
		{"FM", "FK", "1", model.KeyZAK},
	}
	for _, tc := range tests {
		for _, opt := range []byte{'0', 'U'} {
			t.Run(tc.exp+tc.flag+string(opt), func(t *testing.T) {
				key := clearKey
				if opt == '0' {
					key = clearKey8
				}
				ex := run(h, tc.exp, tc.flag+zmk+lmkEnc(t, h, tc.kt, key, opt)+";"+string(opt)+"01")
				require.Equal(t, model.ErrNone, ex.ErrorCode)
				d := string(ex.Data)
				underZMK := d[:len(d)-6]
				assert.Equal(t, hx(t, key), decodeKEKField(t, clearZMK, underZMK))
				assert.Equal(t, kcvOf(t, key, 6), d[len(d)-6:])

				im := run(h, tc.imp, tc.flag+zmk+underZMK+";0"+string(opt)+"1")
				require.Equal(t, model.ErrNone, im.ErrorCode)
				d = string(im.Data)
				assert.Equal(t, hx(t, key), decodeLMKField(t, h, tc.kt, d[:len(d)-6]))
			})
		}
	}
}

func TestImportParityAndAtalla(t *testing.T) {
	h := newTestHSM(t)
	zmk := lmkEnc(t, h, model.KeyZMK, clearZMK, '0')
	even := "0023456789ABCDEF"
	underZMK := kekEnc(t, clearZMK, even, '0')

	// FA forces parity and reports advisory 01 with data.
	resp := run(h, "FA", zmk+underZMK)
	assert.Equal(t, model.ErrVerification, resp.ErrorCode)
	assert.True(t, resp.IncludeData())
	assert.Equal(t, crypto.FixParity(hx(t, even)), decodeLMKField(t, h, model.KeyZPK, string(resp.Data[:16])))

	// MI, FS and FK also correct parity with advisory 01; FC rejects it.
	for _, c := range []struct{ code, flag string }{{"MI", ""}, {"FS", ""}, {"FK", "0"}} {
		resp := run(h, c.code, c.flag+zmk+underZMK)
		assert.Equal(t, model.ErrVerification, resp.ErrorCode, c.code)
		assert.True(t, resp.IncludeData(), c.code)
		assert.Len(t, resp.Data, 32, c.code)
	}
	assert.Equal(t, model.ErrDestParity, run(h, "FC", zmk+underZMK).ErrorCode)
	assert.Equal(t, model.ErrDestParity, run(h, "MI", zmk+kekEnc(t, clearZMK, "0000000000000000", '0')).ErrorCode)
	// All-zero key.
	assert.Equal(t, model.ErrDestParity, run(h, "FA", zmk+kekEnc(t, clearZMK, "0000000000000000", '0')).ErrorCode)

	// Atalla variant 1 changes the effective ZMK.
	atalla := upperHex(crypto.ApplyAtallaVariant(hx(t, clearZMK), 1))
	resp = run(h, "FC", zmk+kekEnc(t, atalla, clearKey8, '0')+"1")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Equal(t, hx(t, clearKey8), decodeLMKField(t, h, model.KeyTPK, string(resp.Data[:16])))
}

func TestCVKExportImport(t *testing.T) {
	h := newTestHSM(t)
	zmk := lmkEnc(t, h, model.KeyZMK, clearZMK, '0')
	for _, opt := range []string{"0", "U"} {
		cvk := lmkEnc(t, h, model.KeyCVK, clearKey, opt[0])
		ex := run(h, "AU", zmk+cvk+";"+opt+"00")
		require.Equal(t, model.ErrNone, ex.ErrorCode)
		d := string(ex.Data)
		under := d[:len(d)-12]
		assert.Equal(t, hx(t, clearKey), decodeKEKField(t, clearZMK, under))
		assert.Equal(t, kcvOf(t, clearKey[:16], 6)+kcvOf(t, clearKey[16:], 6), d[len(d)-12:])

		im := run(h, "AW", zmk+under+";0"+opt+"1")
		require.Equal(t, model.ErrNone, im.ErrorCode)
		d = string(im.Data)
		assert.Equal(t, hx(t, clearKey), decodeLMKField(t, h, model.KeyCVK, d[:len(d)-6]))
		assert.Equal(t, kcvOf(t, clearKey, 6), d[len(d)-6:])
	}
	assert.Equal(t, model.ErrInvalidInput, run(h, "AU", zmk+lmkEnc(t, h, model.KeyCVK, clearKey, '0')+";009").ErrorCode)
	assert.Equal(t, model.ErrDestParity, run(h, "AW", zmk+kekEnc(t, clearZMK, strings.Repeat("00", 16), '0')).ErrorCode)
}

func TestTranslateOldLMK(t *testing.T) {
	h := newTestHSM(t)
	tests := []struct {
		code string
		kt   model.KeyType
		key  string
		opt  byte
	}{
		{"AA", model.KeyTPK, clearKey8, '0'},
		{"AC", model.KeyTAK, clearKey8, '0'},
		{"KC", model.KeyZPK, clearKey, 'U'},
		{"GE", model.KeyZMK, clearZMK, '0'},
		{"AY", model.KeyCVK, clearKey, '0'},
	}
	for _, tc := range tests {
		t.Run(tc.code, func(t *testing.T) {
			resp := run(h, tc.code, oldEnc(t, h, tc.kt, tc.key, tc.opt))
			require.Equal(t, model.ErrNone, resp.ErrorCode)
			assert.Equal(t, hx(t, tc.key), decodeLMKField(t, h, tc.kt, string(resp.Data)))
		})
	}
	h.old = nil
	assert.Equal(t, model.ErrKeyChangeStorage, run(h, "AY", oldEnc(t, newTestHSM(t), model.KeyCVK, clearKey, '0')).ErrorCode)
}

func TestFormZMK(t *testing.T) {
	h := newTestHSM(t)
	c1 := "0123456789ABCDEF0123456789ABCDEF"
	c2 := "1010101010101010FEDCBA9876543210"
	c3 := "2323232323232323FEFEFEFEFEFEFEFE"
	enc := func(c string) string { return lmkEnc(t, h, model.KeyZMKComponent, c, '0') }
	want := crypto.FixParity(crypto.XOR(crypto.XOR(hx(t, c1), hx(t, c2)), hx(t, c3)))

	resp := run(h, "GG", enc(c1)+enc(c2)+enc(c3)+";0U1")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d := string(resp.Data)
	assert.Equal(t, want, decodeLMKField(t, h, model.KeyZMK, d[:33]))
	assert.Equal(t, kcvOf(t, upperHex(want), 6), d[33:])

	resp = run(h, "GY", "3"+enc(c1)+enc(c2)+enc(c3))
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Equal(t, want, decodeLMKField(t, h, model.KeyZMK, string(resp.Data[:32])))

	resp = run(h, "GY", "2"+enc(c1)+enc(c2))
	require.Equal(t, model.ErrNone, resp.ErrorCode)

	assert.Equal(t, model.ErrInvalidInput, run(h, "GY", "1"+enc(c1)).ErrorCode)
	assert.Equal(t, model.ErrInvalidInput, run(h, "GY", "X").ErrorCode)
	bad, err := h.encodeLMK(model.KeyZMKComponent, make([]byte, 16), '0')
	require.NoError(t, err)
	assert.Equal(t, model.ErrSourceParity, run(h, "GG", bad+enc(c2)+enc(c3)).ErrorCode)
	assert.Equal(t, model.ErrDestParity, run(h, "GG", enc(c1)+bad+enc(c3)).ErrorCode)
	assert.Equal(t, model.ErrIncompatibleLength, run(h, "GG", enc(c1)+"Z"+lmkEnc(t, h, model.KeyZMKComponent, clearKey8, 'Z')+enc(c3)).ErrorCode)
	assert.Equal(t, model.ErrInvalidInput, run(h, "GG", enc(c1)+enc(c2)+enc(c3)+";009").ErrorCode)
}

func TestKeyCheckValue(t *testing.T) {
	h := newTestHSM(t)
	tests := []struct {
		name, body, want, code string
	}{
		{"ZPK 16", lmkEnc(t, h, model.KeyZPK, clearKey8, '0') + "01", kcvOf(t, clearKey8, 16), model.ErrNone},
		{"TAK 6", lmkEnc(t, h, model.KeyTAK, clearKey, 'U') + "03;001", kcvOf(t, clearKey, 6), model.ErrNone},
		{"bad type", lmkEnc(t, h, model.KeyZPK, clearKey8, '0') + "09", "", model.ErrKeyTypeCode},
		{"wrong type gives parity error", lmkEnc(t, h, model.KeyZPK, clearKey8, '0') + "02", "", model.ErrSourceParity},
		{"bad kcv", lmkEnc(t, h, model.KeyZPK, clearKey8, '0') + "01;009", "", model.ErrInvalidInput},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp := run(h, "KA", tc.body)
			assert.Equal(t, tc.code, resp.ErrorCode)
			if tc.code == model.ErrNone {
				assert.Equal(t, tc.want, string(resp.Data))
			}
		})
	}
}

func TestA0GenerateKey(t *testing.T) {
	h := newTestHSM(t)
	zmk := lmkEnc(t, h, model.KeyZMK, clearZMK, 'U')
	tmk := lmkEnc(t, h, model.KeyTPK, clearZMK, 'U')

	resp := run(h, "A0", "0001U")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d := string(resp.Data)
	key := decodeLMKField(t, h, model.KeyZPK, d[:33])
	assert.Equal(t, kcvOf(t, upperHex(key), 6), d[33:])

	resp = run(h, "A0", "1001U"+zmk+"X")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d = string(resp.Data)
	key = decodeLMKField(t, h, model.KeyZPK, d[:33])
	assert.Equal(t, key, decodeKEKField(t, clearZMK, d[33:66]))

	resp = run(h, "A0", "1002U;1"+tmk+"U")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d = string(resp.Data)
	key = decodeLMKField(t, h, model.KeyTPK, d[:33])
	assert.Equal(t, key, decodeKEKField(t, clearZMK, d[33:66]))

	resp = run(h, "A0", "1001U;0"+zmk+"U%00")
	require.Equal(t, model.ErrNone, resp.ErrorCode)

	// An untagged TMK is 16H like the other TMK commands (HC, AE, FC), even though this
	// HSM uses double-length ZMKs.
	tmk16 := lmkEnc(t, h, model.KeyTPK, clearKey8, '0')
	resp = run(h, "A0", "1002Z;1"+tmk16+"Z")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d = string(resp.Data)
	key = decodeLMKField(t, h, model.KeyTPK, d[:16])
	assert.Equal(t, key, decodeKEKField(t, clearKey8, d[16:32]))

	// The Atalla variant still applies to a ZMK.
	resp = run(h, "A0", "1001U"+zmk+"U1")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d = string(resp.Data)
	key = decodeLMKField(t, h, model.KeyZPK, d[:33])
	atallaZMK := upperHex(crypto.ApplyAtallaVariant(hx(t, clearZMK), 1))
	assert.Equal(t, key, decodeKEKField(t, atallaZMK, d[33:66]))

	tests := []struct {
		name, body, code string
	}{
		{"bad mode", "9001U", model.ErrInvalidInput},
		{"bad key type", "0ZZZU", model.ErrInvalidInput},
		{"unknown key type", "0E00U", model.ErrKeyTypeCode},
		{"invalid pair code", "00FFU", model.ErrKeyTypeCode},
		{"export not permitted", "1000U" + zmk + "U", model.ErrKeyFunction},
		{"bad scheme", "0001Q", model.ErrKeyScheme},
		{"scheme mismatch", "1001U" + zmk + "T", model.ErrKeyScheme},
		{"missing scheme", "0001", model.ErrInvalidInput},
		{"missing zmk scheme", "1001U" + zmk, model.ErrInvalidInput},
		{"bad flag", "1001U;X", model.ErrInvalidInput},
		{"undefined flag", "1001U;2" + zmk + "U", model.ErrInvalidInput},
		{"no Atalla variant on a TMK", "1002U;1" + tmk + "U1", model.ErrInvalidInput},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(h, "A0", tc.body).ErrorCode)
		})
	}
}

func TestA6ImportKey(t *testing.T) {
	h := newTestHSM(t)
	zmk := lmkEnc(t, h, model.KeyZMK, clearZMK, 'U')

	resp := run(h, "A6", "001"+zmk+kekEnc(t, clearZMK, clearKey, 'X')+"U")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d := string(resp.Data)
	assert.Equal(t, hx(t, clearKey), decodeLMKField(t, h, model.KeyZPK, d[:33]))
	assert.Equal(t, kcvOf(t, clearKey, 6), d[33:])

	even := "0023456789ABCDEF0123456789ABCDEF"
	resp = run(h, "A6", "001"+zmk+kekEnc(t, clearZMK, even, 'U')+"U")
	assert.Equal(t, model.ErrVerification, resp.ErrorCode)
	assert.True(t, resp.IncludeData())

	tests := []struct {
		name, body, code string
	}{
		{"zero key", "001" + zmk + kekEnc(t, clearZMK, strings.Repeat("00", 16), 'U') + "U", model.ErrDestParity},
		{"import not permitted", "000" + zmk + kekEnc(t, clearZMK, clearKey, 'U') + "U", model.ErrKeyFunction},
		{"unknown type", "0E0" + zmk + kekEnc(t, clearZMK, clearKey, 'U') + "U", model.ErrKeyTypeCode},
		{"bad type", "XYZ", model.ErrInvalidInput},
		{"bad pair", "0FF" + zmk + kekEnc(t, clearZMK, clearKey, 'U') + "U", model.ErrKeyTypeCode},
		{"missing scheme", "001" + zmk + kekEnc(t, clearZMK, clearKey, 'U'), model.ErrInvalidInput},
		{"scheme mismatch", "001" + zmk + kekEnc(t, clearZMK, clearKey, 'U') + "T", model.ErrKeyScheme},
		{"untagged double key", "001" + zmk + kekEnc(t, clearZMK, clearKey, 'U') + "Z", model.ErrKeyScheme},
		{"zero scheme double key", "001" + zmk + kekEnc(t, clearZMK, clearKey, 'U') + "0", model.ErrKeyScheme},
		{"CBC scheme", "001" + zmk + "M" + strings.Repeat("0", 32), model.ErrKeyScheme},
		{"AES scheme", "001" + zmk + "P" + strings.Repeat("0", 32), model.ErrKeyScheme},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(h, "A6", tc.body).ErrorCode)
		})
	}
}

// TestZEKZAKFlagIsPerRequest runs FI, FM and FK concurrently with both ZEK and
// ZAK flags. The handlers are shared by every connection, so the flag must
// live in a per-request variable; a shared one would let one request encrypt
// under the other's key type (and the race detector flags the shared write).
func TestZEKZAKFlagIsPerRequest(t *testing.T) {
	h := newTestHSM(t)
	zmk := lmkEnc(t, h, model.KeyZMK, clearZMK, '0')
	clearKey := "0123456789ABCDEFFEDCBA9876543210"
	types := map[string]model.KeyType{"0": model.KeyZEK, "1": model.KeyZAK}
	zekUnderLMK := lmkEnc(t, h, model.KeyZEK, clearKey, 'U')
	zakUnderLMK := lmkEnc(t, h, model.KeyZAK, clearKey, 'U')
	underZMK := kekEnc(t, clearZMK, clearKey, 'U')

	var wg sync.WaitGroup
	var bad atomic.Int32
	check := func(ok bool) {
		if !ok {
			bad.Add(1)
		}
	}
	for i := 0; i < 200; i++ {
		flag := []string{"0", "1"}[i%2]
		kt := types[flag]
		lmkField := map[string]string{"0": zekUnderLMK, "1": zakUnderLMK}[flag]
		wg.Add(3)
		go func() { // FI: the key under LMK must decrypt with the requested type.
			defer wg.Done()
			resp := run(h, "FI", flag+zmk+";UU1")
			if resp.ErrorCode != model.ErrNone {
				check(false)
				return
			}
			kf, err := newReader(resp.Data[33:66]).readKey(32)
			if err != nil {
				check(false)
				return
			}
			k, err := h.lmkKey(kt, kf, model.ErrSourceParity)
			check(err == nil && strings.EqualFold(upperHex(k), upperHex(mustDecodeKEK(clearZMK, string(resp.Data[:33])))))
		}()
		go func() { // FM: exporting must decrypt the LMK field with the requested type.
			defer wg.Done()
			resp := run(h, "FM", flag+zmk+lmkField+";UU1")
			check(resp.ErrorCode == model.ErrNone &&
				upperHex(mustDecodeKEK(clearZMK, string(resp.Data[:33]))) == clearKey)
		}()
		go func() { // FK: importing must encrypt under the requested type.
			defer wg.Done()
			resp := run(h, "FK", flag+zmk+underZMK+";UU1")
			check(resp.ErrorCode == model.ErrNone && string(resp.Data[:33]) == lmkField)
		}()
	}
	wg.Wait()
	assert.Zero(t, bad.Load(), "requests used another request's ZEK/ZAK type")
}

// mustDecodeKEK decrypts a tagged key field under a clear KEK without a
// *testing.T, so it can run inside goroutines; it returns nil on failure.
func mustDecodeKEK(kek, field string) []byte {
	k, err := hex.DecodeString(kek)
	if err != nil {
		return nil
	}
	kf, err := newReader([]byte(field)).readKey(32)
	if err != nil {
		return nil
	}
	clear, err := crypto.DecryptUnderKEK(k, kf.Cipher, fieldScheme(kf))
	if err != nil {
		return nil
	}
	return clear
}
