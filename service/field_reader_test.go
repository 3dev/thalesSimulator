package service

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/3dev/thalesSimulator/model"
)

func TestReadKey(t *testing.T) {
	tests := []struct {
		name  string
		in    string
		plain int
		tag   byte
		n     int
		code  string
	}{
		{"untagged 16", "0123456789ABCDEF", 16, 0, 8, ""},
		{"untagged 32", "0123456789ABCDEF0123456789ABCDEF", 32, 0, 16, ""},
		{"U", "U0123456789ABCDEF0123456789ABCDEF", 16, 'U', 16, ""},
		{"X", "X0123456789ABCDEF0123456789ABCDEF", 16, 'X', 16, ""},
		{"T", "T0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF", 16, 'T', 24, ""},
		{"Y", "Y0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF", 16, 'Y', 24, ""},
		{"Z", "Z0123456789ABCDEF", 16, 'Z', 8, ""},
		{"user storage", "K001", 16, 0, 0, model.ErrUserStorage},
		{"key block truncated", "S1234", 16, 0, 0, model.ErrInvalidInput},
		{"key block bad length", "S0X056", 16, 0, 0, model.ErrKeyBlockFormat},
		{"key block short body", "S00056", 16, 0, 0, model.ErrInvalidInput},
		{"key block user storage", "SK011", 16, 0, 0, model.ErrUserStorage},
		{"GISKE", "V0123", 16, 0, 0, model.ErrKeyScheme},
		{"short", "0123", 16, 0, 0, model.ErrInvalidInput},
		{"bad hex", "012345678GABCDEF", 16, 0, 0, model.ErrInvalidInput},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			kf, err := newReader([]byte(tc.in)).readKey(tc.plain)
			if tc.code != "" {
				assert.Equal(t, tc.code, model.CodeOf(err))
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.tag, kf.Tag)
			assert.Len(t, kf.Cipher, tc.n)
		})
	}
}

func TestReadKeyBlock(t *testing.T) {
	r := newReader([]byte("R0001612345678901ABCD"))
	kf, err := r.readKey(16)
	require.NoError(t, err)
	assert.Equal(t, byte('R'), kf.Tag)
	assert.Equal(t, "0001612345678901", kf.Block)
	assert.True(t, kf.isKeyBlock())
	assert.Equal(t, 4, r.remaining())
}

func TestReadLMKID(t *testing.T) {
	r := newReader([]byte("%01"))
	assert.Equal(t, model.ErrLMKIdentifier, model.CodeOf(r.finish()))
	r = newReader([]byte("%01"))
	r.lmks = map[string]bool{"00": true, "01": true}
	require.NoError(t, r.finish())
	assert.Equal(t, "01", r.lmkID)
	r = newReader([]byte("%0"))
	assert.Equal(t, model.ErrInvalidInput, model.CodeOf(r.readLMKID()))
}

func TestReaderPrimitives(t *testing.T) {
	r := newReader([]byte("12ab0FFxyz;1U0~%00"))
	d, err := r.readDigits(2)
	require.NoError(t, err)
	assert.Equal(t, "12", d)
	hx, err := r.readHex(2)
	require.NoError(t, err)
	assert.Equal(t, "AB", hx)
	n, err := r.readHexInt(3)
	require.NoError(t, err)
	assert.Equal(t, 0x0FF, n)
	assert.Equal(t, []byte("xyz"), r.readUntil(";"))
	opts, err := r.readOptions(3)
	require.NoError(t, err)
	assert.Equal(t, "1U0", string(opts))
	assert.NoError(t, r.finish())
	assert.Equal(t, byte(0), r.peek())
}

func TestReaderErrors(t *testing.T) {
	_, err := newReader([]byte("1A")).readDigits(2)
	assert.Error(t, err)
	_, err = newReader([]byte("ZZ")).readHex(2)
	assert.Error(t, err)
	_, err = newReader([]byte("Z")).readHexInt(2)
	assert.Error(t, err)
	_, err = newReader([]byte("1")).readN(-1)
	assert.Error(t, err)
	_, err = newReader([]byte(";1")).readOptions(3)
	assert.Error(t, err)
	_, err = newReader(nil).readHexBytes(2)
	assert.Error(t, err)

	tests := []struct {
		name, in, code string
	}{
		{"wrong lmk", "%01", model.ErrLMKIdentifier},
		{"bad lmk id", "%A", model.ErrInvalidInput},
		{"trailing", "zz", model.ErrInvalidInput},
		{"ok", "~%00", model.ErrNone},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.code, model.CodeOf(newReader([]byte(tc.in)).finish()))
		})
	}
}

func TestReadAtalla(t *testing.T) {
	assert.Equal(t, 0, newReader([]byte(";")).readAtalla())
	assert.Equal(t, 7, newReader([]byte("7;")).readAtalla())
	assert.Equal(t, 12, newReader([]byte("123")).readAtalla())
}

func TestHexHelpers(t *testing.T) {
	assert.Equal(t, 10, hexVal('a'))
	assert.Equal(t, -1, hexVal('g'))
	assert.True(t, isHex("aF09"))
	assert.False(t, isHex("G"))
}
