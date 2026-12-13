package crypto

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEMVRoundTripPerScheme(t *testing.T) {
	mk := h(t, "0123456789ABCDEFFEDCBA9876543210")
	panPSN := h(t, "5413330089600010")
	atc := h(t, "0001")
	un := h(t, "01020304")
	data := h(t, "0000000010000000000000000826000000000008260901010012345678")
	for id, s := range EMVSchemes {
		t.Run(s.Name, func(t *testing.T) {
			udk, err := EMVDeriveUDK(mk, panPSN)
			require.NoError(t, err)
			assert.True(t, IsOddParity(udk))
			sk, err := s.SessionKey(udk, atc, un)
			require.NoError(t, err)
			ac, err := EMVApplicationCryptogram(sk, data)
			require.NoError(t, err)
			assert.Len(t, ac, 8)
			arpc, err := EMVARPCMethod1(sk, ac, []byte{0x30, 0x30})
			require.NoError(t, err)
			assert.Len(t, arpc, 8)
			_ = id
		})
	}
}

func TestEMVSessionKeyDiffersByATC(t *testing.T) {
	udk := h(t, "0123456789ABCDEFFEDCBA9876543210")
	a, err := EMVCommonSessionKey(udk, []byte{0, 1})
	require.NoError(t, err)
	b, err := EMVCommonSessionKey(udk, []byte{0, 2})
	require.NoError(t, err)
	assert.NotEqual(t, a, b)
}

func TestEMVMastercardSessionKey(t *testing.T) {
	udk := h(t, "0123456789ABCDEFFEDCBA9876543210")
	a, err := EMVMastercardSessionKey(udk, []byte{0, 1}, []byte{1, 2, 3, 4})
	require.NoError(t, err)
	b, err := EMVMastercardSessionKey(udk, []byte{0, 1}, []byte{1, 2, 3, 5})
	require.NoError(t, err)
	assert.NotEqual(t, a, b, "the UN changes the session key")
	// Each half is TDES(UDK, ATC || F0/0F || 00 || UN), with odd parity.
	l, err := EncryptECB(udk, h(t, "0001F00001020304"))
	require.NoError(t, err)
	assert.Equal(t, FixParity(l), a[:8])
	_, err = EMVMastercardSessionKey(udk, []byte{0}, []byte{1, 2, 3, 4})
	assert.Error(t, err)
	_, err = EMVMastercardSessionKey(make([]byte, 3), []byte{0, 1}, []byte{1, 2, 3, 4})
	assert.Error(t, err)
}

func TestEMVZeroPadding(t *testing.T) {
	sk := h(t, "0123456789ABCDEFFEDCBA9876543210")
	// Data already a whole block gets no extra padding block.
	a, err := EMVApplicationCryptogram(sk, h(t, "1122334455667788"))
	require.NoError(t, err)
	b, err := MACAlg3(sk, nil, h(t, "1122334455667788"))
	require.NoError(t, err)
	assert.Equal(t, b, a)
}

func TestEMVErrors(t *testing.T) {
	_, err := EMVDeriveUDK(make([]byte, 8), make([]byte, 8))
	assert.Error(t, err)
	_, err = EMVDeriveUDK(make([]byte, 16), make([]byte, 4))
	assert.Error(t, err)
	_, err = EMVCommonSessionKey(make([]byte, 16), []byte{1})
	assert.Error(t, err)
	_, err = EMVCommonSessionKey(make([]byte, 3), []byte{1, 2})
	assert.Error(t, err)
	_, err = EMVARPCMethod1(make([]byte, 16), make([]byte, 7), make([]byte, 2))
	assert.Error(t, err)
	_, err = EMVApplicationCryptogram(make([]byte, 3), []byte{1})
	assert.Error(t, err)
}
