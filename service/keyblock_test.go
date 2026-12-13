package service

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// genKB generates a key block with A0 mode 0 and returns the key block field.
func genKB(t *testing.T, h *HSM, fields string) string {
	t.Helper()
	resp := run(h, "A0", "0FFFS"+fields)
	require.Equal(t, model.ErrNone, resp.ErrorCode, "A0 %s", fields)
	d := string(resp.Data)
	return d[:len(d)-6]
}

// openKB decrypts a key block field under the key block LMKs.
func openKB(t *testing.T, h *HSM, field string) (crypto.KeyBlockHeader, []byte) {
	t.Helper()
	kf, err := newReader([]byte(field)).readKey(16)
	require.NoError(t, err)
	hdr, key, _, err := h.unwrapLMK(kf)
	require.NoError(t, err)
	return hdr, key
}

// openKEKBlock decrypts an 'S' or 'R' key block exported under a clear KEK.
func openKEKBlock(t *testing.T, kek string, field string) (crypto.KeyBlockHeader, []byte) {
	t.Helper()
	kf, err := newReader([]byte(field)).readKey(16)
	require.NoError(t, err)
	hdr, key, err := unwrapKEK(hx(t, kek), kf)
	require.NoError(t, err)
	return hdr, key
}

// kekBlock wraps a clear key as an 'S' or 'R' key block under a clear KEK.
func kekBlock(t *testing.T, format byte, kek string, hdr crypto.KeyBlockHeader, key string) string {
	t.Helper()
	b, err := crypto.WrapKeyBlock(format, hx(t, kek), hdr, hx(t, key))
	require.NoError(t, err)
	return string(format) + b
}

func TestNewKeyBlockLMK(t *testing.T) {
	l, err := NewKeyBlockLMK("01", testKBLMKDES)
	require.NoError(t, err)
	assert.Equal(t, "01", l.ID())
	_, err = NewKeyBlockLMK("01", "00")
	assert.Error(t, err)
	_, err = NewKeyBlockLMK("01", "ZZ")
	assert.Error(t, err)
}

func TestA0KeyBlock(t *testing.T) {
	h := newTestHSM(t)
	resp := run(h, "A0", "0FFFS#72T2N00E00")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d := string(resp.Data)
	hdr, key := openKB(t, h, d[:len(d)-6])
	assert.Equal(t, byte('1'), hdr.Version, "AES key block LMK by default")
	assert.Equal(t, "02", hdr.Reserved)
	assert.Equal(t, "72", hdr.Usage)
	assert.Equal(t, byte('T'), hdr.Algorithm)
	assert.Len(t, key, 16)
	assert.True(t, crypto.IsOddParity(key))
	assert.Equal(t, kcv(key, 6), d[len(d)-6:])

	// '%01' selects the 3DES key block LMK.
	hdr, _ = openKB(t, h, genKB(t, h, "%01#71D1N00N00"))
	assert.Equal(t, byte('0'), hdr.Version)
	assert.Equal(t, "01", hdr.Reserved)

	// AES key with optional blocks; the KCV is the AES CMAC check value.
	resp = run(h, "A0", "0FFFS#D0A3B01S020508test0005L")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d = string(resp.Data)
	hdr, key = openKB(t, h, d[:len(d)-6])
	assert.Len(t, key, 32)
	txt, _ := hdr.Block("05")
	assert.Equal(t, "test", txt)
	st, _ := hdr.Block("00")
	assert.Equal(t, "L", st)
	want, err := crypto.AESCheckValue(key, 6)
	require.NoError(t, err)
	assert.Equal(t, want, d[len(d)-6:])

	tests := []struct {
		name, body, code string
	}{
		{"no fields", "0FFFS", model.ErrInvalidInput},
		{"usage", "0FFFS#ZZT2N00E00", model.ErrKeyUsage},
		{"algorithm code", "0FFFS#72X9N00E00", model.ErrAlgorithm},
		{"algorithm for usage", "0FFFS#11A1N00E00", model.ErrAlgorithm},
		{"mode of use", "0FFFS#72T2C00E00", model.ErrModeOfUse},
		{"key version", "0FFFS#72T2NAAE00", model.ErrKeyVersionNumber},
		{"exportability", "0FFFS#72T2N00X00", model.ErrExportability},
		{"optional count", "0FFFS#72T2N00E09", model.ErrOptionalBlockCount},
		{"padding block", "0FFFS#72T2N00E01PB05x", model.ErrOptionalBlock},
		{"short block", "0FFFS#72T2N00E010503", model.ErrOptionalBlock},
		{"repeated block", "0FFFS#72T2N00E020505a0505b", model.ErrRepeatedOptional},
		{"key status", "0FFFS#72T2N00E010005X", model.ErrKeyStatus},
		{"AES under 3DES LMK", "0FFFS%01#D0A1B00E00", model.ErrAESUnderDESLMK},
		{"variant LMK", "0FFFS%00#72T2N00E00", model.ErrLMKScheme},
		{"unknown LMK", "0FFFS%07#72T2N00E00", model.ErrLMKIdentifier},
		{"trailing", "0FFFS#72T2N00E00X", model.ErrInvalidInput},
		{"extended length block", "0FFFS#72T2N00E01050002000Dxyz", model.ErrNone},
		{"bad extended length", "0FFFS#72T2N00E01050003000Dxyz", model.ErrOptionalBlock},
		{"short extended length", "0FFFS#72T2N00E010500020009xyz", model.ErrOptionalBlock},
		{"truncated block data", "0FFFS#72T2N00E010520xyz", model.ErrInvalidInput},
		{"truncated mode", "0FFFS#72T2", model.ErrInvalidInput},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(h, "A0", tc.body).ErrorCode)
		})
	}
}

func TestA0KeyBlockExport(t *testing.T) {
	h := newTestHSM(t)
	zmk := lmkEnc(t, h, model.KeyZMK, clearZMK, 'U')

	// Variant ZMK: a Thales key block export needs exportability S.
	resp := run(h, "A0", "1FFFS"+zmk+"S#72T2N00S00")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d := string(resp.Data)
	kf, err := newReader([]byte(d)).readKey(16)
	require.NoError(t, err)
	under := d[1+len(kf.Block) : len(d)-6]
	_, lmkKeyClear := openKB(t, h, d[:1+len(kf.Block)])
	hdr, key := openKEKBlock(t, clearZMK, under)
	assert.Equal(t, lmkKeyClear, key)
	assert.Equal(t, "FF", hdr.Reserved)
	assert.Equal(t, byte('0'), hdr.Version)
	assert.Equal(t, model.ErrExportability, run(h, "A0", "1FFFS"+zmk+"S#72T2N00E00").ErrorCode,
		"E needs a key block KEK")

	// Key block ZMK, TR-31 export with extra blocks and modified exportability.
	kbZMK := genKB(t, h, "#52T2B00E00")
	_, zmkClear := openKB(t, h, kbZMK)
	resp = run(h, "A0", "1FFFS"+kbZMK+"R#P0T2B00E00$01KV080001&N!B")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d = string(resp.Data)
	kf, err = newReader([]byte(d)).readKey(16)
	require.NoError(t, err)
	under = d[1+len(kf.Block) : len(d)-6]
	require.Equal(t, byte('R'), under[0])
	hdr, _ = openKEKBlock(t, upperHex(zmkClear), under)
	assert.Equal(t, byte('B'), hdr.Version)
	assert.Equal(t, byte('N'), hdr.Exportability)
	kv, _ := hdr.Block("KV")
	assert.Equal(t, "0001", kv)

	// TMK flag, variant output scheme, AES KEK.
	tmk := genKB(t, h, "#51T2B00E00")
	assert.Equal(t, model.ErrNone, run(h, "A0", "1FFFS;1"+tmk+"S#71T2N00E00").ErrorCode)
	assert.Equal(t, model.ErrKeyUsage, run(h, "A0", "1FFFS;1"+tmk+"S#72T2N00E00").ErrorCode)
	aesZMK := genKB(t, h, "#K0A3B00E00")
	resp = run(h, "A0", "1FFFS"+aesZMK+"R#D0A1B00E00")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Contains(t, string(resp.Data), "RD", "AES KEK defaults to TR-31 version D")

	tests := []struct {
		name, body, code string
	}{
		{"variant scheme", "1FFFS" + zmk + "U#72T2N00S00", model.ErrNone},
		{"variant scheme exportability E", "1FFFS" + zmk + "U#72T2N00E00", model.ErrExportability},
		{"variant scheme DEK", "1FFFS" + zmk + "U#21T2B00S00", model.ErrKeyFunction},
		{"variant scheme AES key", "1FFFS" + zmk + "U#22A1B00S00", model.ErrKeyScheme},
		{"not exportable", "1FFFS" + kbZMK + "S#72T2N00N00", model.ErrExportability},
		{"bad modified export", "1FFFS" + kbZMK + "S#72T2N00E00&E", model.ErrExportability},
		{"bad version", "1FFFS" + kbZMK + "R#72T2N00E00!Z", model.ErrKeyBlockHeaderID},
		{"repeated extra block", "1FFFS" + kbZMK + "R#72T2N00E0105060x$0105060y", model.ErrRepeatedOptional},
		{"no TR-31 usage", "1FFFS" + kbZMK + "R#01T2N00E00", model.ErrKeyUsage},
		{"DES version under AES KEK", "1FFFS" + aesZMK + "R#72T2N00E00!B", model.ErrWrappingKey},
		{"KEK is not a KEK", "1FFFS" + genKB(t, h, "#72T2N00E00") + "S#72T2N00E00", model.ErrKeyUsage},
		{"KEK mode", "1FFFS" + genKB(t, h, "#52T2D00E00") + "S#72T2N00E00", model.ErrModeOfUse},
		{"bad ZMK flag", "1FFFS;5" + zmk + "S#72T2N00E00", model.ErrInvalidInput},
		{"single-DES key block KEK", "1FFFS" + genKB(t, h, "#K0D1B00E00") + "S#72T2N00E00", model.ErrWrappingKey},
		{"single-length KEK", "1FFFS;1" + lmkEnc(t, h, model.KeyTPK, clearKey8, '0') + "S#71T2N00S00", model.ErrWrappingKey},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(h, "A0", tc.body).ErrorCode)
		})
	}
}

func TestA0VariantTR31Export(t *testing.T) {
	h := newTestHSM(t)
	zmk := lmkEnc(t, h, model.KeyZMK, clearZMK, 'U')
	resp := run(h, "A0", "1001U"+zmk+"R&P0B00N00!A")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d := string(resp.Data)
	key := decodeLMKField(t, h, model.KeyZPK, d[:33])
	hdr, got := openKEKBlock(t, clearZMK, d[33:len(d)-6])
	assert.Equal(t, key, got)
	assert.Equal(t, byte('A'), hdr.Version)
	assert.Equal(t, "P0", hdr.Usage)

	tests := []struct {
		name, body, code string
	}{
		{"default version B", "1001U" + zmk + "R&P0B00S00", model.ErrNone},
		{"missing fields", "1001U" + zmk + "R", model.ErrInvalidInput},
		{"usage", "1001U" + zmk + "R&V1C00N00", model.ErrKeyUsage},
		{"exportability", "1001U" + zmk + "R&P0B00E00", model.ErrExportability},
		{"version D for DES", "1001U" + zmk + "R&P0B00N00!D", model.ErrKeyBlockHeaderID},
		{"mode of use", "1001U" + zmk + "R&P0C00N00", model.ErrModeOfUse},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(h, "A0", tc.body).ErrorCode)
		})
	}
}

func TestA6KeyBlock(t *testing.T) {
	h := newTestHSM(t)
	zmk := lmkEnc(t, h, model.KeyZMK, clearZMK, 'U')
	tr31 := kekBlock(t, crypto.KeyBlockTR31, clearZMK, crypto.KeyBlockHeader{Version: 'B', Usage: "P0",
		Algorithm: 'T', ModeOfUse: 'B', KeyVersion: "00", Exportability: 'E', Reserved: "00"}, clearKey)

	// TR-31 into a variant key.
	resp := run(h, "A6", "001"+zmk+tr31+"U")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Equal(t, hx(t, clearKey), decodeLMKField(t, h, model.KeyZPK, string(resp.Data[:33])))

	// TR-31 into a key block, with a modified usage and an extra block.
	resp = run(h, "A6", "FFF"+zmk+tr31+"S#72010508abcd")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d := string(resp.Data)
	hdr, key := openKB(t, h, d[:len(d)-6])
	assert.Equal(t, hx(t, clearKey), key)
	assert.Equal(t, "72", hdr.Usage)
	txt, _ := hdr.Block("05")
	assert.Equal(t, "abcd", txt)

	// Variant-encrypted key into a key block; bad parity is corrected (01).
	resp = run(h, "A6", "FFF"+zmk+kekEnc(t, clearZMK, clearKey, 'U')+"S%01#72N00S00")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	even := "0023456789ABCDEF0123456789ABCDEF"
	resp = run(h, "A6", "FFF"+zmk+kekEnc(t, clearZMK, even, 'U')+"S#72N00S00")
	assert.Equal(t, model.ErrVerification, resp.ErrorCode)
	assert.True(t, resp.IncludeData())

	// A Thales key block under a key block ZMK.
	kbZMK := genKB(t, h, "#52T2B00E00")
	_, zmkClear := openKB(t, h, kbZMK)
	sblk := kekBlock(t, crypto.KeyBlockThales, upperHex(zmkClear), crypto.KeyBlockHeader{Version: '0', Usage: "71",
		Algorithm: 'T', ModeOfUse: 'N', KeyVersion: "00", Exportability: 'E', Reserved: "FF"}, clearKey)
	resp = run(h, "A6", "FFF"+kbZMK+sblk+"S")
	require.Equal(t, model.ErrNone, resp.ErrorCode)

	aesTR31 := kekBlock(t, crypto.KeyBlockTR31, clearZMK, crypto.KeyBlockHeader{Version: 'B', Usage: "D0",
		Algorithm: 'A', ModeOfUse: 'B', KeyVersion: "00", Exportability: 'E', Reserved: "00"}, clearKey)
	zka := kekBlock(t, crypto.KeyBlockTR31, clearZMK, crypto.KeyBlockHeader{Version: 'B', Usage: "11",
		Algorithm: 'A', ModeOfUse: 'X', KeyVersion: "00", Exportability: 'E', Reserved: "00"}, clearKey)
	resp = run(h, "A6", "FFF"+zmk+zka+"S")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	hdr, _ = openKB(t, h, string(resp.Data[:len(resp.Data)-6]))
	assert.Equal(t, "53", hdr.Usage, "TR-31 usage 11 is stored as 53")

	tampered := flipHex(tr31, len(tr31)-1)
	tests := []struct {
		name, body, code string
	}{
		{"usage does not suit key type", "402" + zmk + tr31 + "U", model.ErrKeyUsage},
		{"authentication", "001" + zmk + tampered + "U", model.ErrKeyBlockAuth},
		{"AES key to variant", "00A" + zmk + aesTR31 + "U", model.ErrAlgorithm},
		{"fields required", "FFF" + zmk + kekEnc(t, clearZMK, clearKey, 'U') + "S", model.ErrInvalidInput},
		{"DEK from variant", "FFF" + zmk + kekEnc(t, clearZMK, clearKey, 'U') + "S#21B00S00", model.ErrKeyFunction},
		{"exportability", "FFF" + zmk + kekEnc(t, clearZMK, clearKey, 'U') + "S#72N00E00", model.ErrExportability},
		{"KS cannot be added", "FFF" + zmk + tr31 + "S#7201KS05x", model.ErrOptionalBlock},
		{"modified usage", "FFF" + zmk + tr31 + "S#ZZ00", model.ErrKeyUsage},
		{"variant LMK", "FFF" + zmk + tr31 + "S%00", model.ErrLMKScheme},
		{"AES ZMK needs a key block", "001" + genKB(t, h, "#K0A1B00E00") + kekEnc(t, clearZMK, clearKey, 'U') + "U", model.ErrKeyScheme},
		{"bad TR-31 length", "001" + zmk + "R0012" + "U", model.ErrKeyBlockFormat},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(h, "A6", tc.body).ErrorCode)
		})
	}
}

func TestA8Export(t *testing.T) {
	h := newTestHSM(t)
	zmk := lmkEnc(t, h, model.KeyZMK, clearZMK, 'U')
	zpk := lmkEnc(t, h, model.KeyZPK, clearKey, 'U')

	resp := run(h, "A8", "001"+zmk+zpk+"X")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d := string(resp.Data)
	assert.Equal(t, hx(t, clearKey), decodeKEKField(t, clearZMK, d[:33]))
	assert.Equal(t, kcvOf(t, clearKey, 6), d[33:])

	resp = run(h, "A8", "001"+zmk+zpk+"R&P0B00N01KV080001!D")
	assert.Equal(t, model.ErrWrappingKey, resp.ErrorCode, "version D needs an AES KEK")
	resp = run(h, "A8", "001"+zmk+zpk+"R&P0B00N01KV080001")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d = string(resp.Data)
	hdr, key := openKEKBlock(t, clearZMK, d[:len(d)-6])
	assert.Equal(t, hx(t, clearKey), key)
	assert.Equal(t, byte('B'), hdr.Version)

	// Key block keys.
	kbZMK := genKB(t, h, "#52T2B00E00")
	_, zmkClear := openKB(t, h, kbZMK)
	kbKey := genKB(t, h, "#72T2N00E00")
	_, keyClear := openKB(t, h, kbKey)
	resp = run(h, "A8", "FFF"+kbZMK+kbKey+"R&N$01KV080002!C")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d = string(resp.Data)
	hdr, key = openKEKBlock(t, upperHex(zmkClear), d[:len(d)-6])
	assert.Equal(t, keyClear, key)
	assert.Equal(t, "P0", hdr.Usage, "72 exported as P0")
	assert.Equal(t, byte('N'), hdr.Exportability)
	assert.Equal(t, byte('C'), hdr.Version)
	assert.Equal(t, kcv(keyClear, 6), d[len(d)-6:])

	sens := genKB(t, h, "#72T2N00S00")
	tmk := genKB(t, h, "#51T2B00E00")
	tests := []struct {
		name, body, code string
	}{
		{"S under variant ZMK", "FFF" + zmk + sens + "S", model.ErrNone},
		{"variant scheme", "FFF" + zmk + sens + "U", model.ErrNone},
		{"E under variant ZMK", "FFF" + zmk + kbKey + "S", model.ErrExportability},
		{"not exportable", "FFF" + kbZMK + genKB(t, h, "#72T2N00N00") + "S", model.ErrExportability},
		{"TMK usage", "FFF;1" + tmk + kbKey + "S", model.ErrKeyUsage},
		{"TMK ok", "FFF;1" + tmk + genKB(t, h, "#71T2N00E00") + "S", model.ErrNone},
		{"variant key as S", "001" + zmk + zpk + "S", model.ErrKeyScheme},
		{"unknown type", "0E0" + zmk + zpk + "U", model.ErrKeyTypeCode},
		{"bad type", "0FF" + zmk + zpk + "U", model.ErrKeyTypeCode},
		{"not exportable type", "00B" + zmk + zpk + "U", model.ErrKeyFunction},
		{"variant under AES KEK", "001" + genKB(t, h, "#K0A1B00E00") + zpk + "U", model.ErrKeyScheme},
		{"parity", "001" + zmk + lmkEnc(t, h, model.KeyZPK, "0023456789ABCDEF0123456789ABCDEF", 'U') + "U", model.ErrDestParity},
		{"TR-31 fields missing", "001" + zmk + zpk + "R", model.ErrInvalidInput},
		{"too many blocks", "001" + zmk + zpk + "R&P0B00N03", model.ErrOptionalBlockCount},
		{"bad flag", "001;2" + zmk + zpk + "U", model.ErrInvalidInput},
		{"short", "001" + zmk, model.ErrInvalidInput},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(h, "A8", tc.body).ErrorCode)
		})
	}
}

func TestBUCheckValue(t *testing.T) {
	h := newTestHSM(t)
	zpk := lmkEnc(t, h, model.KeyZPK, clearKey, 'U')
	kbDES := genKB(t, h, "#72T2N00E00")
	_, desKey := openKB(t, h, kbDES)
	kbAES := genKB(t, h, "#D0A1B00E00")
	_, aesKey := openKB(t, h, kbAES)
	aesKCV, err := crypto.AESCheckValue(aesKey, 6)
	require.NoError(t, err)
	masq := lmkEnc(t, h, model.KeyZPK, clearKey8+clearKey8, 'U')

	tests := []struct {
		name, body, code, want string
	}{
		{"2-digit type", "011" + zpk, model.ErrNone, kcvOf(t, clearKey, 16)},
		{"3-digit type, 6 digits, length", "FF1" + zpk + ";001;101", model.ErrNone, "0128" + kcvOf(t, clearKey, 6)},
		{"key block", "FFF" + kbDES + ";FFF;001", model.ErrNone, kcv(desKey, 6)},
		{"key block 16 digits", "FFF" + kbDES + ";FFF;000", model.ErrNone, "0000000000" + kcv(desKey, 6)},
		{"AES key block", "FFF" + kbAES + ";FFF;101", model.ErrNone, "0128" + aesKCV},
		{"masquerading", "011" + masq + ";010", model.ErrMasqueradedKey, ""},
		{"single length", "010" + lmkEnc(t, h, model.KeyZPK, clearKey8, '0'), model.ErrNone, kcvOf(t, clearKey8, 16)},
		{"triple length", "012" + lmkEnc(t, h, model.KeyZPK, clearKey24, 'T'), model.ErrNone, kcvOf(t, clearKey24, 16)},
		{"not masquerading", "011" + zpk + ";010", model.ErrNone, kcvOf(t, clearKey, 16)},
		{"key length flag", "015" + zpk, model.ErrKeyLengthFlag, ""},
		{"F needs a key block", "01F" + zpk, model.ErrKeyLengthFlag, ""},
		{"FF without type", "FF1" + zpk, model.ErrKeyTypeCode, ""},
		{"unknown type", "0Z1" + zpk, model.ErrInvalidInput, ""},
		{"bad pair", "1F1" + zpk, model.ErrKeyTypeCode, ""},
		{"wrong key type", "021" + zpk, model.ErrSourceParity, ""},
		{"key block usage any", "FFF" + genKB(t, h, "#C0T2N00E00"), model.ErrNone, ""},
		{"bad kcv type", "011" + zpk + ";002", model.ErrInvalidInput, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp := run(h, "BU", tc.body)
			require.Equal(t, tc.code, resp.ErrorCode)
			if tc.want != "" {
				assert.Equal(t, tc.want, string(resp.Data))
			}
		})
	}
}

func TestBWTranslate(t *testing.T) {
	h := newTestHSM(t)
	oldZPK := oldEnc(t, h, model.KeyZPK, clearKey, 'U')

	resp := run(h, "BW", "011"+oldZPK+";0U0!11")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d := string(resp.Data)
	assert.Equal(t, hx(t, clearKey), decodeLMKField(t, h, model.KeyZPK, d[:33]))
	assert.Equal(t, kcvOf(t, clearKey, 6), d[33:])

	resp = run(h, "BW", "FF1"+oldZPK+";001")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Len(t, resp.Data, 33, "no KCV unless requested")

	// Variant to key block.
	resp = run(h, "BW", "011"+oldZPK+"%02#72N00S00!10")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d = string(resp.Data)
	hdr, key := openKB(t, h, d[:len(d)-16])
	assert.Equal(t, hx(t, clearKey), key)
	assert.Equal(t, "72", hdr.Usage)
	assert.Equal(t, "0000000000"+kcvOf(t, clearKey, 6), d[len(d)-16:])

	// 3DES key block to the AES key block LMK.
	kbDES := genKB(t, h, "%01#72T2N00E010505x")
	_, desKey := openKB(t, h, kbDES)
	resp = run(h, "BW", "FFF"+kbDES+";FFF%02!11")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d = string(resp.Data)
	hdr, key = openKB(t, h, d[:len(d)-6])
	assert.Equal(t, desKey, key)
	assert.Equal(t, byte('1'), hdr.Version)
	txt, _ := hdr.Block("05")
	assert.Equal(t, "x", txt)

	noOld := NewHSM(h.lmk, nil, Settings{KeyBlockLMKs: testKBLMKs(t)})
	tests := []struct {
		name, body, code string
		hsm              *HSM
	}{
		{"no old LMK", "011" + oldZPK, model.ErrKeyChangeStorage, noOld},
		{"usage", "011" + oldZPK + "#71N00S00", model.ErrKeyUsage, h},
		{"fields required", "011" + oldZPK + ";0S0", model.ErrInvalidInput, h},
		{"key block LMK id needs fields", "011" + oldZPK + "%01", model.ErrInvalidInput, h},
		{"exportability", "011" + oldZPK + "#72N00E00", model.ErrExportability, h},
		{"reserved", "011" + oldZPK + ";1U0", model.ErrInvalidInput, h},
		{"kcv flag", "011" + oldZPK + "!01", model.ErrInvalidInput, h},
		{"kcv type", "011" + oldZPK + "!12", model.ErrInvalidInput, h},
		{"kcv type key block", "FFF" + kbDES + "!12", model.ErrInvalidInput, h},
		{"variant LMK for key block", "FFF" + kbDES + "%00", model.ErrLMKScheme, h},
		{"mode of use", "011" + oldZPK + "#72C00S00", model.ErrModeOfUse, h},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(tc.hsm, "BW", tc.body).ErrorCode)
		})
	}
}

func TestCSModifyHeader(t *testing.T) {
	h := newTestHSM(t)
	key := genKB(t, h, "#72T2N00E00")
	resp := run(h, "CS", key+"2E;N")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	hdr, _ := openKB(t, h, string(resp.Data))
	assert.Equal(t, byte('N'), hdr.Exportability)

	resp = run(h, "CS", key+"1N;E")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	hdr, _ = openKB(t, h, string(resp.Data))
	assert.Equal(t, byte('E'), hdr.ModeOfUse)

	cvk := genKB(t, h, "#C0T2N00E00")
	resp = run(h, "CS", cvk+"1N;C")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	mk := genKB(t, h, "#E0T2N00E00")
	assert.Equal(t, model.ErrNone, run(h, "CS", mk+"1N;X").ErrorCode)

	// A pending key cannot be used until its status is changed to live.
	pending := genKB(t, h, "#72T2N00E010005P")
	zmk := lmkEnc(t, h, model.KeyZMK, clearZMK, 'U')
	assert.Equal(t, model.ErrKeyStatus, run(h, "A8", "FFF"+zmk+pending+"U").ErrorCode)
	resp = run(h, "CS", pending+"0P;L")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	hdr, _ = openKB(t, h, string(resp.Data))
	st, _ := hdr.Block("00")
	assert.Equal(t, "L", st)

	tests := []struct {
		name, body, code string
	}{
		{"change field", key + "9E;N", model.ErrChangeField},
		{"old value", key + "2S;N", model.ErrOldValue},
		{"new value", key + "2E;S", model.ErrNewValue},
		{"mode not for usage", cvk + "1N;D", model.ErrNewValue},
		{"X only for EMV keys", key + "1N;X", model.ErrNewValue},
		{"mode old value", key + "1B;D", model.ErrOldValue},
		{"no status block", key + "0L;R", model.ErrNoKeyStatusBlock},
		{"status old value", pending + "0L;R", model.ErrOldValue},
		{"status transition", pending + "0P;T", model.ErrNewValue},
		{"pending other field", pending + "2E;N", model.ErrKeyStatus},
		{"not a key block", lmkEnc(t, h, model.KeyZPK, clearKey, 'U') + "2E;N", model.ErrKeyScheme},
		{"missing separator", key + "2EN", model.ErrInvalidInput},
		{"authentication", flipHex(key, 20) + "2E;N", model.ErrKeyBlockAuth},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(h, "CS", tc.body).ErrorCode)
		})
	}
}

// Existing commands accept key blocks in place of variant keys when the usage
// matches the key type.
func TestKeyBlockInExistingCommands(t *testing.T) {
	h := newTestHSM(t)
	tpk := "S0005671DN00N00026C2A641FEA15E950310D601D7E274B4C74032139"
	zpk := "S0005672DN00N00022BA44D32EE85E5BCEF74AA3C376D8C18EF702A70"
	body := func(src, dst string) string {
		return src + dst + "12" + "3C8FFAD1C74C12AB" + "01" + "02" + "123456789012"
	}
	assert.Equal(t, model.ErrNone, run(h, "CA", body(tpk, zpk)+"%01").ErrorCode)
	tests := []struct {
		name, body, code string
		hsm              *HSM
	}{
		{"usage", body(zpk, zpk), model.ErrKeyUsage, h},
		{"AES key needs format 48", body(tpk, genKB(t, h, "#72A1N00E00")), model.ErrPinBlockFormat, h},
		{"unknown version", body("S2"+tpk[2:], zpk), model.ErrKeyBlockHeaderID, h},
		{"LMK not loaded", body(tpk, zpk), model.ErrLMKIdentifier, newTestHSMWith(t, testKBLMKAES)},
		{"no key block LMKs", body(tpk, zpk), model.ErrLMKIdentifier, newTestHSMWith(t)},
		{"TR-31 under LMK", body("R"+tpk[1:], zpk), model.ErrKeyScheme, h},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(tc.hsm, "CA", tc.body).ErrorCode)
		})
	}
	// Old LMK translation commands only take variant keys.
	assert.Equal(t, model.ErrKeyScheme, run(h, "KC", zpk).ErrorCode)
}

// flipHex changes the hex digit at position i so the result always differs.
func flipHex(s string, i int) string {
	c := byte('0')
	if s[i] == '0' {
		c = '1'
	}
	return s[:i] + string(c) + s[i+1:]
}

// newTestHSMWith builds a test HSM with the given key block LMKs.
func newTestHSMWith(t *testing.T, kbKeys ...string) *HSM {
	t.Helper()
	var kb []*KeyBlockLMK
	for _, k := range kbKeys {
		id := KeyBlockDESID
		if len(k) == 64 {
			id = KeyBlockAESID
		}
		l, err := NewKeyBlockLMK(id, k)
		require.NoError(t, err)
		kb = append(kb, l)
	}
	h := newTestHSM(t)
	return NewHSM(h.lmk, h.old, Settings{DoubleLengthZMK: true, KeyBlockLMKs: kb})
}

func TestOutputKBLMK(t *testing.T) {
	h := newTestHSMWith(t, testKBLMKDES)
	l, err := h.outputKBLMK("")
	require.NoError(t, err)
	assert.Equal(t, KeyBlockDESID, l.ID(), "3DES when it is the only one")
	_, err = newTestHSMWith(t).outputKBLMK("")
	assert.Equal(t, model.ErrKeyScheme, model.CodeOf(err))
	_, err = h.outputKBLMK("02")
	assert.Equal(t, model.ErrKeyScheme, model.CodeOf(err))
}

func TestKBErrMapping(t *testing.T) {
	assert.Equal(t, model.ErrInternal, model.CodeOf(kbErr(assert.AnError)))
	assert.Equal(t, model.ErrOptionalBlock, model.CodeOf(kbErr(crypto.ErrOptionalBlock)))
	assert.Equal(t, model.ErrWrappingKey, model.CodeOf(kbErr(crypto.ErrKeyBlockKBPK)))
}

func TestMasqueraded(t *testing.T) {
	assert.False(t, masqueraded(hx(t, clearKey8)))
	assert.True(t, masqueraded(hx(t, strings.Repeat(clearKey8, 3))))
	assert.False(t, masqueraded(hx(t, clearKey24)))
}
