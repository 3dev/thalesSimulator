package crypto

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVariantWorkedExample(t *testing.T) {
	// Known vector: MK-SMI under LMK 28-29 variant 2, scheme U.
	lmk, err := ApplyPairVariant(h(t, "1A1A1A1A1A1A1A1A1C1C1C1C1C1C1C1C"), 2)
	require.NoError(t, err)
	assert.Equal(t, "401A1A1A1A1A1A1A1C1C1C1C1C1C1C1C", X(lmk))
	enc, err := EncryptUnderKEK(lmk, h(t, "F1F1F1F1F1F1F1F1C1C1C1C1C1C1C1C1"), SchemeU)
	require.NoError(t, err)
	assert.Equal(t, "5178C9D3D1052B15BF6AEC458B4A4564", X(enc))
}

func TestEncryptUnderKEKRoundTrip(t *testing.T) {
	kek := h(t, "0123456789ABCDEFFEDCBA9876543210")
	tests := []struct {
		scheme byte
		n      int
	}{{SchemeZ, 8}, {SchemeU, 16}, {SchemeT, 24}, {SchemeX, 16}, {SchemeY, 24}}
	for _, tc := range tests {
		t.Run(string(tc.scheme), func(t *testing.T) {
			k, err := RandomKey(tc.n)
			require.NoError(t, err)
			e, err := EncryptUnderKEK(kek, k, tc.scheme)
			require.NoError(t, err)
			d, err := DecryptUnderKEK(kek, e, tc.scheme)
			require.NoError(t, err)
			assert.Equal(t, k, d)
		})
	}
}

func TestEncryptUnderKEKErrors(t *testing.T) {
	_, err := EncryptUnderKEK(make([]byte, 16), make([]byte, 8), SchemeU)
	assert.ErrorIs(t, err, ErrSchemeLength)
	_, err = EncryptUnderKEK(make([]byte, 16), make([]byte, 8), 'Q')
	assert.Error(t, err)
	_, err = EncryptUnderKEK(h(t, "0123456789ABCDEF"), make([]byte, 16), SchemeU)
	assert.Error(t, err)
	_, err = ApplyPairVariant(make([]byte, 16), 10)
	assert.Error(t, err)
}

func TestSchemeHelpers(t *testing.T) {
	assert.Equal(t, SchemeZ, DefaultScheme(8))
	assert.Equal(t, SchemeU, DefaultScheme(16))
	assert.Equal(t, SchemeT, DefaultScheme(24))
}

func TestAtallaVariant(t *testing.T) {
	k := h(t, "0123456789ABCDEFFEDCBA9876543210")
	assert.Equal(t, k, ApplyAtallaVariant(k, 0))
	v := ApplyAtallaVariant(k, 1)
	assert.Equal(t, byte(0x01^0x08), v[0])
	assert.Equal(t, byte(0xFE^0x08), v[8])
}

func TestCheckValue(t *testing.T) {
	cv, err := CheckValue(h(t, "0123456789ABCDEFFEDCBA9876543210"), 6)
	require.NoError(t, err)
	assert.Equal(t, "08D7B4", cv)
	cv, err = CheckValue(h(t, "0123456789ABCDEFFEDCBA9876543210"), 16)
	require.NoError(t, err)
	assert.Len(t, cv, 16)
	_, err = CheckValue([]byte{1}, 6)
	assert.Error(t, err)
}
