package service

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

func TestLMKStoreWorkedExample(t *testing.T) {
	// Known vector: MK-SMI (key type 209, LMK 28-29 variant 2).
	lmk, err := NewLMKStore(testLMKPairs, "")
	require.NoError(t, err)
	enc, err := lmk.Encrypt(model.MustKeyType("209"), hx(t, "F1F1F1F1F1F1F1F1C1C1C1C1C1C1C1C1"), crypto.SchemeU)
	require.NoError(t, err)
	assert.Equal(t, "5178C9D3D1052B15BF6AEC458B4A4564", upperHex(enc))
	dec, err := lmk.Decrypt(model.MustKeyType("209"), enc, crypto.SchemeU)
	require.NoError(t, err)
	assert.Equal(t, "F1F1F1F1F1F1F1F1C1C1C1C1C1C1C1C1", upperHex(dec))
}

func TestNewLMKStore(t *testing.T) {
	tests := []struct {
		name  string
		pairs []string
		cv    string
		err   bool
	}{
		{"configured check value", testLMKPairs, "2686047444912422", false},
		{"lower-case check value", testLMKPairs, "abcdef0123456789", false},
		{"derived check value", testLMKPairs, "", false},
		{"too few pairs", testLMKPairs[:3], "", true},
		{"bad hex", append(append([]string{}, testLMKPairs[:19]...), "XYZ"), "", true},
		{"short check value", testLMKPairs, "2686", true},
		{"non-hex check value", testLMKPairs, "268604744491242Z", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, err := NewLMKStore(tc.pairs, tc.cv)
			if tc.err {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Len(t, s.CheckValue(), 16)
			if tc.cv != "" {
				assert.Equal(t, strings.ToUpper(tc.cv), s.CheckValue())
			}
		})
	}
}

func TestLMKStoreBadKeyType(t *testing.T) {
	lmk, err := NewLMKStore(testLMKPairs, "")
	require.NoError(t, err)
	bad := model.KeyType{Code: "XXX", PairIndex: 99}
	_, err = lmk.Encrypt(bad, make([]byte, 8), crypto.SchemeZ)
	assert.Error(t, err)
	_, err = lmk.Decrypt(bad, make([]byte, 8), crypto.SchemeZ)
	assert.Error(t, err)
}
