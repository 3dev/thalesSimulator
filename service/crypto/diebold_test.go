package crypto

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDieboldPIN(t *testing.T) {
	table := make([]byte, DieboldTableSize)
	for i := range table {
		table[i] = byte(i*7 + 3)
	}
	a, err := DieboldPIN(table, 1, "0123456789ABCDEF")
	require.NoError(t, err)
	require.Len(t, a, DieboldPINLength)
	again, err := DieboldPIN(table, 1, "0123456789ABCDEF")
	require.NoError(t, err)
	assert.Equal(t, a, again, "deterministic")
	b, err := DieboldPIN(table, 2, "0123456789ABCDEF")
	require.NoError(t, err)
	assert.NotEqual(t, a, b, "the algorithm number changes the PIN")
	c, err := DieboldPIN(table, 1, "0123456789ABCDEE")
	require.NoError(t, err)
	assert.NotEqual(t, a, c, "the validation data changes the PIN")

	_, err = DieboldPIN(table[:10], 1, "0123456789ABCDEF")
	assert.ErrorIs(t, err, ErrDieboldTable)
	_, err = DieboldPIN(table, 1, "0123")
	assert.ErrorIs(t, err, ErrPinBlockContent)
	_, err = DieboldPIN(table, 1, "0123456789ABCDEZ")
	assert.ErrorIs(t, err, ErrPinBlockContent)
}

func TestDigitArithmetic(t *testing.T) {
	assert.Equal(t, "0000", AddDigits("1234", "9876"))
	assert.Equal(t, "2468", SubDigits("1234", "9876"))
	assert.Equal(t, "1234", AddDigits(SubDigits("1234", "9876"), "9876"))
}
