package crypto

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testBDK = "0123456789ABCDEFFEDCBA9876543210"

func TestDukptIPEK(t *testing.T) {
	ipek, err := DukptIPEK(h(t, testBDK), h(t, "FFFF9876543210E00000"))
	require.NoError(t, err)
	assert.Equal(t, "6AC292FAA1315B4D858AB3A3D7D5933A", X(ipek))
}

func TestDukptPinBlockVector(t *testing.T) {
	// ANSI X9.24-1 sample: PIN 1234, PAN 4012345678909, KSN counter 1.
	key, err := DukptPinKey(h(t, testBDK), h(t, "FFFF9876543210E00001"))
	require.NoError(t, err)
	clear, err := EncodePinBlock(PinFormatISO0, "1234", "401234567890")
	require.NoError(t, err)
	enc, err := EncryptECB(key, clear)
	require.NoError(t, err)
	assert.Equal(t, "1B9C1845EB993A7A", X(enc))
}

func TestDukptVariantsDiffer(t *testing.T) {
	ksn := h(t, "FFFF9876543210E00003")
	p, err := DukptPinKey(h(t, testBDK), ksn)
	require.NoError(t, err)
	m, err := DukptMacKey(h(t, testBDK), ksn)
	require.NoError(t, err)
	d, err := DukptDataKey(h(t, testBDK), ksn)
	require.NoError(t, err)
	assert.NotEqual(t, p, m)
	assert.NotEqual(t, m, d)
}

func TestDukptErrors(t *testing.T) {
	_, err := DukptIPEK(make([]byte, 8), make([]byte, 10))
	assert.Error(t, err)
	_, err = DukptIPEK(make([]byte, 16), make([]byte, 8))
	assert.Error(t, err)
	_, err = DukptPinKey(make([]byte, 8), make([]byte, 10))
	assert.Error(t, err)
	_, err = DukptDataKey(make([]byte, 8), make([]byte, 10))
	assert.Error(t, err)
	assert.Panics(t, func() { mustHex("zz") })
}

func TestDukptPinKeySingle(t *testing.T) {
	k1, err := DukptPinKeySingle(h(t, testBDK), h(t, "FFFF9876543210E00001"))
	require.NoError(t, err)
	assert.Len(t, k1, 8)
	k2, err := DukptPinKeySingle(h(t, testBDK), h(t, "FFFF9876543210E00002"))
	require.NoError(t, err)
	assert.NotEqual(t, k1, k2)
	_, err = DukptPinKeySingle(make([]byte, 8), make([]byte, 10))
	assert.Error(t, err)
}
