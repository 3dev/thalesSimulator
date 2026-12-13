package crypto

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const decTable = "0123456789012345"

func TestVisaCVVVector(t *testing.T) {
	cvv, err := VisaCVV(h(t, "0123456789ABCDEFFEDCBA9876543210"), "4123456789012345", "8701", "101")
	require.NoError(t, err)
	assert.Equal(t, "561", cvv)
}

func TestVisaCVVErrors(t *testing.T) {
	_, err := VisaCVV(make([]byte, 8), "4123456789012345", "8701", "101")
	assert.Error(t, err)
	_, err = VisaCVV(make([]byte, 16), "41234X", "8701", "101")
	assert.ErrorIs(t, err, ErrAccount)
}

func TestVisaPVV(t *testing.T) {
	pvk := h(t, "0123456789ABCDEFFEDCBA9876543210")
	pvv, err := VisaPVV(pvk, "345678901234", '1', "1234")
	require.NoError(t, err)
	assert.Len(t, pvv, 4)
	again, _ := VisaPVV(pvk, "345678901234", '1', "1234")
	assert.Equal(t, pvv, again)
	other, _ := VisaPVV(pvk, "345678901234", '1', "1235")
	assert.NotEqual(t, pvv, other)

	_, err = VisaPVV(pvk, "1", '1', "1234")
	assert.ErrorIs(t, err, ErrAccount)
	_, err = VisaPVV(pvk, "345678901234", '1', "12")
	assert.ErrorIs(t, err, ErrPinLength)
	_, err = VisaPVV(pvk, "345678901234", 'x', "1234")
	assert.Error(t, err)
	_, err = VisaPVV([]byte{1}, "345678901234", '1', "1234")
	assert.Error(t, err)
}

func TestVisaDecimalise(t *testing.T) {
	assert.Equal(t, "1234", visaDecimalise("A1B2C3D4", 4))
	assert.Equal(t, "1001", visaDecimalise("1ABCDEF0", 4))
}

func TestIBMOffsetRoundTrip(t *testing.T) {
	pvk := h(t, "0123456789ABCDEF")
	val := "4000001234562000"
	off, err := IBMOffset(pvk, val, decTable, "1234")
	require.NoError(t, err)
	tests := []struct {
		name     string
		pin      string
		offset   string
		checkLen int
		ok       bool
	}{
		{"match", "1234", off + "FFFFFFFF", 4, true},
		{"mismatch", "1235", off + "FFFFFFFF", 4, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ok, err := IBMVerify(pvk, val, decTable, tc.pin, tc.offset, tc.checkLen)
			require.NoError(t, err)
			assert.Equal(t, tc.ok, ok)
		})
	}
}

func TestIBMErrors(t *testing.T) {
	pvk := h(t, "0123456789ABCDEF")
	_, err := IBMNaturalPIN(pvk, "XYZ", decTable, 4)
	assert.Error(t, err)
	_, err = IBMNaturalPIN(pvk, "4000001234562000", "123", 4)
	assert.ErrorIs(t, err, ErrDecimalisationTable)
	_, err = IBMNaturalPIN(pvk, "4000001234562000", decTable, 3)
	assert.ErrorIs(t, err, ErrPinLength)
	_, err = IBMNaturalPIN([]byte{1}, "4000001234562000", decTable, 4)
	assert.Error(t, err)
	_, err = IBMVerify(pvk, "4000001234562000", decTable, "1234", "12", 4)
	assert.Error(t, err)
	_, err = IBMVerify(pvk, "4000001234562000", decTable, "1234", "1234", 3)
	assert.ErrorIs(t, err, ErrPinLength)
	_, err = IBMVerify(pvk, "BAD", decTable, "1234", "1234", 4)
	assert.Error(t, err)
	_, err = decimalise("G", decTable)
	assert.Error(t, err)
}
