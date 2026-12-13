package service

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// testLMKPairs is the widely published double-length variant test LMK.
var testLMKPairs = []string{
	"01010101010101017902CD1FD36EF8BA", "20202020202020203131313131313131",
	"40404040404040405151515151515151", "61616161616161617070707070707070",
	"80808080808080809191919191919191", "A1A1A1A1A1A1A1A1B0B0B0B0B0B0B0B0",
	"C1C1010101010101D0D0010101010101", "E0E0010101010101F1F1010101010101",
	"1C587F1C13924FEF0101010101010101", "01010101010101010101010101010101",
	"02020202020202020404040404040404", "07070707070707071010101010101010",
	"13131313131313131515151515151515", "16161616161616161919191919191919",
	"1A1A1A1A1A1A1A1A1C1C1C1C1C1C1C1C", "23232323232323232525252525252525",
	"26262626262626262929292929292929", "2A2A2A2A2A2A2A2A2C2C2C2C2C2C2C2C",
	"2F2F2F2F2F2F2F2F3131313131313131", "01010101010101010101010101010101",
}

const (
	clearZMK  = "0123456789ABCDEFFEDCBA9876543210"
	clearKey8 = "0123456789ABCDEF"
	// clearKey24 is an odd-parity triple-length key.
	clearKey24 = "0123456789ABCDEFFEDCBA987654321089ABCDEF01234567"
	clearKey   = "1C1C1C1C1C1C1C1C2A2A2A2A2A2A2A2A"
	clearKey2  = "4CA2161637D0133E5E151AEA45DA2A16"
)

func oldLMKPairs() []string {
	out := make([]string, len(testLMKPairs))
	for i, p := range testLMKPairs {
		out[i] = strings.Replace(p, p[:2], "FE", 1)
	}
	return out
}

func newTestHSM(t *testing.T) *HSM {
	t.Helper()
	lmk, err := NewLMKStore(testLMKPairs, "2686047444912422")
	require.NoError(t, err)
	old, err := NewLMKStore(oldLMKPairs(), "")
	require.NoError(t, err)
	return NewHSM(lmk, old, Settings{DoubleLengthZMK: true, KeyBlockLMKs: testKBLMKs(t)})
}

// Published test key block LMKs.
const (
	testKBLMKDES = "0123456789ABCDEF8080808080808080FEDCBA9876543210"
	testKBLMKAES = "9B71333A13F9FAE72F9D0E2DAB4AD6784718012F9244033F3F26A2DE0C8AA11A"
)

func testKBLMKs(t *testing.T) []*KeyBlockLMK {
	t.Helper()
	des, err := NewKeyBlockLMK(KeyBlockDESID, testKBLMKDES)
	require.NoError(t, err)
	aes, err := NewKeyBlockLMK(KeyBlockAESID, testKBLMKAES)
	require.NoError(t, err)
	return []*KeyBlockLMK{des, aes}
}

func hx(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

// lmkEnc returns a clear key encrypted under the test LMK as a command field.
func lmkEnc(t *testing.T, h *HSM, kt model.KeyType, clear string, opt byte) string {
	t.Helper()
	s, err := h.encodeLMK(kt, hx(t, clear), opt)
	require.NoError(t, err)
	return s
}

// oldEnc returns a clear key encrypted under the old LMK.
func oldEnc(t *testing.T, h *HSM, kt model.KeyType, clear string, opt byte) string {
	t.Helper()
	s, err := encodeWithLMK(h.old, kt, hx(t, clear), opt)
	require.NoError(t, err)
	return s
}

// kekEnc returns a clear key encrypted under a clear KEK as a command field.
func kekEnc(t *testing.T, kek, clear string, opt byte) string {
	t.Helper()
	s, err := encodeKEK(hx(t, kek), hx(t, clear), opt)
	require.NoError(t, err)
	return s
}

func run(h *HSM, code, body string) model.Response {
	return h.Handle(context.Background(), code, []byte(body))
}

// decodeLMKField decrypts a key field returned by a command.
func decodeLMKField(t *testing.T, h *HSM, kt model.KeyType, field string) []byte {
	t.Helper()
	plain := len(field)
	if plain%2 == 1 {
		plain--
	}
	kf, err := newReader([]byte(field)).readKey(plain)
	require.NoError(t, err)
	k, err := h.lmkKey(kt, kf, model.ErrSourceParity)
	require.NoError(t, err)
	return k
}

func decodeKEKField(t *testing.T, kek string, field string) []byte {
	t.Helper()
	plain := len(field)
	if plain%2 == 1 {
		plain--
	}
	kf, err := newReader([]byte(field)).readKey(plain)
	require.NoError(t, err)
	k, err := decryptKEK(hx(t, kek), kf)
	require.NoError(t, err)
	return k
}

func kcvOf(t *testing.T, key string, digits int) string {
	t.Helper()
	v, err := crypto.CheckValue(hx(t, key), digits)
	require.NoError(t, err)
	return v
}
