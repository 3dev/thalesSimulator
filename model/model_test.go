package model

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResponseCode(t *testing.T) {
	tests := map[string]string{"AA": "AB", "G0": "G1", "KQ": "KR", "NC": "ND", "X": "ZZ", "AZ": "ZZ", "A9": "ZZ"}
	for in, want := range tests {
		assert.Equal(t, want, ResponseCode(in))
	}
}

func TestResponseFlags(t *testing.T) {
	assert.True(t, Response{ErrorCode: ErrNone}.IncludeData())
	assert.False(t, Response{ErrorCode: "15"}.IncludeData())
	assert.True(t, Response{ErrorCode: "01", ForceData: true}.IncludeData())
	assert.True(t, Response{ErrorCode: ErrKeyLength, Warning: true}.IncludeTrailer())
	assert.False(t, Response{ErrorCode: ErrKeyLength}.IncludeTrailer())
	assert.True(t, Response{ErrorCode: ErrVerification, ForceData: true}.IncludeTrailer())
	assert.False(t, Response{ErrorCode: "15"}.IncludeTrailer())
}

func TestErrors(t *testing.T) {
	e := Errorf(ErrInvalidInput, "bad %d", 1)
	assert.Equal(t, "hsm error 15: bad 1", e.Error())
	assert.Equal(t, "hsm error 15", (&HSMError{Code: "15"}).Error())
	wrapped := Wrap(ErrDecTable, errors.New("x"))
	assert.Equal(t, "x", errors.Unwrap(wrapped).Error())
	tests := []struct {
		err  error
		want string
	}{
		{nil, ErrNone},
		{errors.New("plain"), ErrInternal},
		{e, ErrInvalidInput},
		{errors.Join(errors.New("ctx"), wrapped), ErrDecTable},
	}
	for _, tc := range tests {
		assert.Equal(t, tc.want, CodeOf(tc.err))
	}
}

func TestKeyTypes(t *testing.T) {
	tests := []struct {
		code    string
		pair    int
		variant int
		err     bool
	}{
		{"000", 2, 0, false},
		{"001", 3, 0, false},
		{"402", 7, 4, false},
		{"209", 14, 2, false},
		{"00A", 15, 0, false},
		{"X00", 0, 0, true},
		{"0FF", 0, 0, true},
		{"00", 0, 0, true},
	}
	for _, tc := range tests {
		t.Run(tc.code, func(t *testing.T) {
			kt, err := ParseKeyType(tc.code)
			if tc.err {
				assert.Equal(t, ErrKeyTypeCode, CodeOf(err))
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.pair, kt.PairIndex)
			assert.Equal(t, tc.variant, kt.Variant)
			assert.Equal(t, tc.code, kt.String())
		})
	}
	assert.Panics(t, func() { MustKeyType("bad") })
	p, ok := PermissionFor("001")
	assert.True(t, ok)
	assert.True(t, p.Export)
	_, ok = PermissionFor("999")
	assert.False(t, ok)
}
