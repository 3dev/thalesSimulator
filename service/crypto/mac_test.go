package crypto

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestX99MACFIPS113(t *testing.T) {
	// FIPS 113 / ANSI X9.9 example.
	mac, err := X99MAC(h(t, "0123456789ABCDEF"), []byte("7654321 Now is the time for "))
	require.NoError(t, err)
	assert.Equal(t, "F1D30F68", X(mac)[:8])
}

func TestMACAlg3MatchesStepByStepComputation(t *testing.T) {
	key := h(t, "0123456789ABCDEFFEDCBA9876543210")
	data, err := Pad([]byte("7654321 Now is the time for "), PadMethod1)
	require.NoError(t, err)
	got, err := MACAlg3(key, nil, data)
	require.NoError(t, err)
	chain, _ := CBCChain(key[:8], nil, data)
	d, _ := DecryptECB(key[8:], chain)
	want, _ := EncryptECB(key[:8], d)
	assert.Equal(t, want, got)

	x919, err := X99MAC(key, []byte("7654321 Now is the time for "))
	require.NoError(t, err)
	assert.Equal(t, got, x919)

	_, err = MACAlg3(key[:8], nil, data)
	assert.Error(t, err)
}

func TestPad(t *testing.T) {
	tests := []struct {
		name   string
		in     []byte
		method int
		want   string
		err    bool
	}{
		{"method1 empty", nil, PadMethod1, "0000000000000000", false},
		{"method1 short", []byte{1}, PadMethod1, "0100000000000000", false},
		{"method2 aligned adds block", make([]byte, 8), PadMethod2, "00000000000000008000000000000000", false},
		// Method 3: the bit length (3 bytes = 24 bits = 0x18) as a block, then zero padded data.
		{"method3 short", []byte{1, 2, 3}, PadMethod3, "00000000000000180102030000000000", false},
		{"method3 aligned", make([]byte, 8), PadMethod3, "00000000000000400000000000000000", false},
		{"none aligned", make([]byte, 8), PadNone, "0000000000000000", false},
		{"none misaligned", []byte{1}, PadNone, "", true},
		{"bad method", []byte{1}, 9, "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Pad(tc.in, tc.method)
			if tc.err {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, X(got))
		})
	}
	_, err := X99MAC(h(t, "0123456789ABCDEF"), nil)
	assert.NoError(t, err)
	_, err = CBCChain([]byte{1}, nil, make([]byte, 8))
	assert.Error(t, err)
}
