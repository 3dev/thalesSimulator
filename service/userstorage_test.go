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

// newStorageHSM returns a test HSM with the given user storage block size.
func newStorageHSM(t *testing.T, block byte) *HSM {
	t.Helper()
	lmk, err := NewLMKStore(testLMKPairs, "2686047444912422")
	require.NoError(t, err)
	return NewHSM(lmk, nil, Settings{DoubleLengthZMK: true, KeyBlockLMKs: testKBLMKs(t), UserStorageBlock: block})
}

// Published example keys and PIN block of the CA command: a TPK, a ZPK and a
// PIN block under the TPK, all double length under the variant test LMK.
const (
	caTPK   = "1750CDFB0757D3B3994430636DBB281B"
	caZPK   = "A787EF2F6595A8158EECE42B11702289"
	caBlock = "BFB87728013AD761"
	caAcct  = "234567812345"
	caWant  = "0447125015E32C3FA301"
)

// Published example: the CA command with its TPK, ZPK and PIN block held in
// user storage gives the same response as with them in the command.
func TestVectorCAFromUserStorage(t *testing.T) {
	cmd := "UK000" + "UK002" + "12" + "K004" + "01" + "01" + caAcct
	t.Run("single blocks", func(t *testing.T) {
		h := newStorageHSM(t, 'S')
		blocks := caTPK + caZPK + caBlock
		require.Equal(t, model.ErrNone, run(h, "LA", "K000"+"05"+blocks).ErrorCode)
		res := run(h, "CA", cmd)
		require.Equal(t, model.ErrNone, res.ErrorCode)
		assert.Equal(t, caWant, string(res.Data))
	})
	t.Run("double blocks", func(t *testing.T) {
		h := newStorageHSM(t, 'D')
		blocks := caTPK + caZPK + caBlock + strings.Repeat("F", 16)
		require.Equal(t, model.ErrNone, run(h, "LA", "K000"+"03"+blocks).ErrorCode)
		res := run(h, "CA", "UK000"+"UK001"+"12"+"K002"+"01"+"01"+caAcct)
		require.Equal(t, model.ErrNone, res.ErrorCode)
		assert.Equal(t, caWant, string(res.Data))
	})
	t.Run("variable blocks", func(t *testing.T) {
		h := newStorageHSM(t, 'V')
		for idx, data := range map[string]string{"000": caTPK, "002": caZPK, "004": caBlock} {
			require.Equal(t, model.ErrNone, run(h, "LA", "H"+idx+fmt.Sprintf("%04d", len(data))+data).ErrorCode)
		}
		res := run(h, "CA", cmd)
		require.Equal(t, model.ErrNone, res.ErrorCode)
		assert.Equal(t, caWant, string(res.Data))
	})
}

// Published example: two single blocks loaded at 0FE and read back.
func TestVectorLALE(t *testing.T) {
	h := newStorageHSM(t, 'S')
	require.Equal(t, model.ErrNone, run(h, "LA", "K0FE029238502580169122"+"8682054947200919").ErrorCode)
	res := run(h, "LE", "K0FE02")
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, "92385025801691228682054947200919", string(res.Data))
	assert.Equal(t, "8682054947200919", string(run(h, "LE", "K0FF01").Data))
	assert.Empty(t, run(h, "LE", "K0FE00").Data)
}

func TestUserStorageVariable(t *testing.T) {
	h := newStorageHSM(t, 'V')
	require.Equal(t, model.ErrNone, run(h, "LA", "B07F0003\x00\x19\xff").ErrorCode)
	res := run(h, "LE", "K07F")
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, "B0003\x00\x19\xff", string(res.Data))
	require.Equal(t, model.ErrNone, run(h, "LA", "A0800005hello").ErrorCode)
	require.Equal(t, model.ErrNone, run(h, "LA", "H0810003ABC").ErrorCode)
	assert.Equal(t, "A0005hello", string(run(h, "LE", "K080").Data))

	// A key block stored as text, and as hex, used through 'SK' + index.
	tpk := lmkKB(t, h, "P0", 'T', clearKey)
	zpk := lmkEnc(t, h, model.KeyZPK, clearKey, 'U')
	block := tpk[1:]
	require.Equal(t, model.ErrNone, run(h, "LA", "A010"+fmt.Sprintf("%04d", len(block))+block).ErrorCode)
	hexBlock := upperHex([]byte(block))
	require.Equal(t, model.ErrNone, run(h, "LA", "H011"+fmt.Sprintf("%04d", len(hexBlock))+hexBlock).ErrorCode)
	pb := encPB(t, clearKey, "1234", "01")
	for _, ref := range []string{"SK010", "SK011"} {
		res := run(h, "CA", ref+zpk+"12"+pb+"01"+"01"+testAccount)
		require.Equal(t, model.ErrNone, res.ErrorCode, ref)
	}
	// Binary entries are referenced as their hex encoding.
	require.Equal(t, model.ErrNone, run(h, "LA", "B0200008"+string(hx(t, "0123456789ABCDEF"))).ErrorCode)
	assert.Equal(t, "0123456789ABCDEF", must(h.storage.hexAt(0x20, 16)))
	_, err := h.storage.textAt(0x20)
	require.NoError(t, err)

	for name, tc := range map[string]struct{ cmd, body, code string }{
		"LA type":         {"LA", "X0000001a", model.ErrInvalidInput},
		"LA index":        {"LA", "A0G00001a", model.ErrInvalidIndex},
		"LA length":       {"LA", "A00x0001a", model.ErrInvalidIndex},
		"LA long small":   {"LA", "A0800101" + strings.Repeat("a", 101), model.ErrInvalidInput},
		"LA long big":     {"LA", "A0001001" + strings.Repeat("a", 1001), model.ErrInvalidInput},
		"LA short":        {"LA", "A0000005abc", model.ErrInvalidInput},
		"LA not hex":      {"LA", "H0000002zz", model.ErrInvalidInput},
		"LA length chars": {"LA", "A0000x", model.ErrInvalidInput},
		"LE empty":        {"LE", "K123", model.ErrUserStorage},
		"LE flag":         {"LE", "X123", model.ErrInvalidInput},
		"LE trailing":     {"LE", "K123x", model.ErrInvalidInput},
		"LE index":        {"LE", "KZZZ", model.ErrInvalidIndex},
		"SK empty":        {"CA", "SK0FF" + zpk, model.ErrUserStorage},
		"SK odd hex":      {"CA", "SK081" + zpk, model.ErrUserStorage},
		"SK index":        {"CA", "SKZZZ", model.ErrInvalidIndex},
		"K too short":     {"CA", "UK080" + zpk, model.ErrUserStorage},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(h, tc.cmd, tc.body).ErrorCode)
		})
	}
	_, err = h.storage.textAt(0x080)
	require.NoError(t, err)
}

func TestUserStorageFixedErrors(t *testing.T) {
	h := newStorageHSM(t, 'T')
	require.Equal(t, model.ErrNone, run(h, "LA", "KFFF01"+strings.Repeat("A", 48)).ErrorCode)
	assert.Len(t, run(h, "LE", "KFFF01").Data, 48)
	zpk := lmkEnc(t, h, model.KeyZPK, clearKey, 'U')
	for name, tc := range map[string]struct{ cmd, body, code string }{
		"LA flag":       {"LA", "X00001", model.ErrInvalidInput},
		"LA count":      {"LA", "K00021", model.ErrInvalidInput},
		"LA count hex":  {"LA", "K000ZZ", model.ErrInvalidInput},
		"LA past end":   {"LA", "KFFF02" + strings.Repeat("A", 96), model.ErrInvalidIndex},
		"LA short":      {"LA", "K00001ABC", model.ErrInvalidInput},
		"LA trailing":   {"LA", "K00001" + strings.Repeat("A", 49), model.ErrInvalidInput},
		"LA index":      {"LA", "KZZZ01", model.ErrInvalidIndex},
		"LE count":      {"LE", "K00021", model.ErrInvalidInput},
		"LE count hex":  {"LE", "K000Z", model.ErrInvalidInput},
		"LE past end":   {"LE", "KFFF02", model.ErrInvalidIndex},
		"LE trailing":   {"LE", "K00001x", model.ErrInvalidInput},
		"LE empty":      {"LE", "K00001", model.ErrUserStorage},
		"SK fixed":      {"CA", "SK000" + zpk, model.ErrUserStorage},
		"PIN block ref": {"CA", "UK000" + zpk + "12" + "K001", model.ErrUserStorage},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(h, tc.cmd, tc.body).ErrorCode)
		})
	}
	// A key spanning past the last index.
	_, err := h.storage.hexAt(0xFFF, 96)
	assert.Equal(t, model.ErrInvalidIndex, model.CodeOf(err))

	r := newReader([]byte("K000"))
	_, err = readStoredHex(r, 16)
	assert.Equal(t, model.ErrUserStorage, model.CodeOf(err), "no storage attached")
	r = newReader([]byte("SK000"))
	_, err = r.readKey(16)
	assert.Equal(t, model.ErrUserStorage, model.CodeOf(err), "no storage attached")
}

// dieboldClear is a test Diebold table: a permutation of 0..255.
func dieboldClear() []byte {
	t := make([]byte, crypto.DieboldTableSize)
	for i := range t {
		t[i] = byte(i*7 + 3)
	}
	return t
}

// loadDiebold stores the test Diebold table, encrypted block by block under
// LMK 14-15 variant 0, at index idx (single blocks).
func loadDiebold(t *testing.T, h *HSM, idx string) {
	t.Helper()
	var b strings.Builder
	clear := dieboldClear()
	for i := 0; i < len(clear); i += 8 {
		enc, err := h.lmk.Encrypt(model.KeyTPK, clear[i:i+8], crypto.SchemeZ)
		require.NoError(t, err)
		b.WriteString(upperHex(enc))
	}
	require.Equal(t, model.ErrNone, run(h, "LA", "K"+idx+"20"+b.String()).ErrorCode)
}

func TestLCVerifyDieboldTable(t *testing.T) {
	h := newStorageHSM(t, 'S')
	loadDiebold(t, h, "100")
	assert.Equal(t, model.ErrNone, run(h, "LC", "K100").ErrorCode)
	assert.Equal(t, model.ErrNone, run(h, "LC", "K100%00").ErrorCode)
	assert.Equal(t, model.ErrUserStorage, run(h, "LC", "K101").ErrorCode)
	assert.Equal(t, model.ErrInvalidInput, run(h, "LC", "X100").ErrorCode)
	assert.Equal(t, model.ErrInvalidIndex, run(h, "LC", "KZZZ").ErrorCode)
	assert.Equal(t, model.ErrInvalidInput, run(h, "LC", "K100x").ErrorCode)
	got, err := h.dieboldTable(0x100)
	require.NoError(t, err)
	assert.Equal(t, dieboldClear(), got)

	// Fixed blocks hold hex only, so a Diebold table read that is not hex
	// can only come from variable storage.
	v := newStorageHSM(t, 'V')
	require.Equal(t, model.ErrNone, run(v, "LA", "A0000512"+strings.Repeat("z", 512)).ErrorCode)
	assert.Equal(t, model.ErrUserStorage, run(v, "LC", "K000").ErrorCode)
}
