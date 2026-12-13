package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestKeyUsageTable(t *testing.T) {
	u, ok := LookupKeyUsage("72")
	assert.True(t, ok)
	assert.Equal(t, "P0", u.ANSI)
	assert.True(t, u.AllowsAlgorithm('T'))
	assert.False(t, u.AllowsAlgorithm('H'))
	assert.True(t, u.AllowsMode('B'))
	assert.False(t, u.AllowsMode('C'))
	u, _ = LookupKeyUsage("01")
	assert.Empty(t, u.ANSI, "no X9.143 equivalent")
	_, ok = LookupKeyUsage("ZZ")
	assert.False(t, ok)
}

func TestUsageForImport(t *testing.T) {
	assert.Equal(t, "53", UsageForImport("11"))
	assert.Equal(t, "P0", UsageForImport("P0"))
}

func TestUsageMatchesKeyType(t *testing.T) {
	tests := []struct {
		usage, kt string
		want      bool
	}{
		{"72", "001", true},
		{"P0", "001", true},
		{"71", "001", false},
		{"51", "002", true},
		{"V2", "002", true},
		{"13", "402", true},
		{"M6", "008", true},
		{"41", "609", true},
		{"B0", "609", false},
		{"21", "00B", true},
		{"72", "00B", false},
	}
	for _, tc := range tests {
		assert.Equal(t, tc.want, UsageMatchesKeyType(tc.usage, MustKeyType(tc.kt)), "%s as %s", tc.usage, tc.kt)
	}
}

func TestParseKeyBlockAlgorithm(t *testing.T) {
	a, ok := ParseKeyBlockAlgorithm("T3")
	assert.True(t, ok)
	assert.Equal(t, KeyBlockAlgorithm{'T', 24}, a)
	a, _ = ParseKeyBlockAlgorithm("A3")
	assert.Equal(t, 32, a.KeyLen)
	_, ok = ParseKeyBlockAlgorithm("11")
	assert.False(t, ok, "FF1-only AES keys are not supported")
}

func TestKeyTypeForPair(t *testing.T) {
	kt, err := KeyTypeForPair(34, 0)
	assert.NoError(t, err)
	assert.Equal(t, "00C", kt.Code)
	assert.Equal(t, 17, kt.PairIndex)
	kt, err = KeyTypeForPair(6, 3)
	assert.NoError(t, err)
	assert.Equal(t, "301", kt.Code)
	for _, c := range [][2]int{{0, 0}, {7, 0}, {6, 10}, {40, 0}} {
		_, err := KeyTypeForPair(c[0], c[1])
		assert.Error(t, err, c)
	}
	for _, u := range []string{"02", "03", "04", "05", "06"} {
		_, ok := LookupKeyUsage(u)
		assert.True(t, ok, u)
	}
}
