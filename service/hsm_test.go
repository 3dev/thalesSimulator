package service

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/3dev/thalesSimulator/model"
)

// mockLMK is a testify mock of LMKProvider.
type mockLMK struct{ mock.Mock }

func (m *mockLMK) Encrypt(kt model.KeyType, clear []byte, scheme byte) ([]byte, error) {
	args := m.Called(kt, clear, scheme)
	b, _ := args.Get(0).([]byte)
	return b, args.Error(1)
}

func (m *mockLMK) Decrypt(kt model.KeyType, enc []byte, scheme byte) ([]byte, error) {
	args := m.Called(kt, enc, scheme)
	b, _ := args.Get(0).([]byte)
	return b, args.Error(1)
}

func (m *mockLMK) EncryptData(kt model.KeyType, data []byte) ([]byte, error) {
	args := m.Called(kt, data)
	b, _ := args.Get(0).([]byte)
	return b, args.Error(1)
}

func (m *mockLMK) DecryptData(kt model.KeyType, data []byte) ([]byte, error) {
	args := m.Called(kt, data)
	b, _ := args.Get(0).([]byte)
	return b, args.Error(1)
}

func (m *mockLMK) MAC(kt model.KeyType, data []byte) ([]byte, error) {
	args := m.Called(kt, data)
	b, _ := args.Get(0).([]byte)
	return b, args.Error(1)
}

func (m *mockLMK) CheckValue() string { return m.Called().String(0) }

func TestDiagnostics(t *testing.T) {
	h := newTestHSM(t)
	resp := run(h, "NC", "")
	assert.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Equal(t, "26860474449124220001-SIM0", string(resp.Data))
	assert.Equal(t, model.ErrInvalidInput, run(h, "NC", "junk").ErrorCode)
	// LMK type '0' is the current LMK, '1' the one in key change storage.
	assert.Equal(t, "26860474449124220001-SIM0", string(run(h, "NC", "0").Data))
	assert.Equal(t, "26860474449124220001-SIM0", string(run(h, "NC", "0%00").Data))
	old := run(h, "NC", "1")
	require.Equal(t, model.ErrNone, old.ErrorCode)
	assert.NotEqual(t, resp.Data, old.Data)
	assert.Equal(t, model.ErrInvalidInput, run(h, "NC", "2").ErrorCode)
	noOld := NewHSM(h.lmk, nil, Settings{})
	assert.Equal(t, model.ErrKeyChangeStorage, run(noOld, "NC", "1").ErrorCode)
}

func TestUnknownCommand(t *testing.T) {
	h := newTestHSM(t)
	assert.False(t, h.Supported("QQ"))
	assert.True(t, h.Supported("A0"))
	assert.Equal(t, model.ErrCommandDisabled, run(h, "QQ", "").ErrorCode)
}

func TestMockLMKErrors(t *testing.T) {
	m := &mockLMK{}
	m.On("Decrypt", mock.Anything, mock.Anything, mock.Anything).Return(nil, errors.New("hw failure"))
	m.On("Encrypt", mock.Anything, mock.Anything, mock.Anything).Return(nil, errors.New("hw failure"))
	m.On("CheckValue").Return("1234567890ABCDEF")
	h := NewHSM(m, nil, Settings{DoubleLengthZMK: true, FirmwareVersion: "1.0"})

	assert.Equal(t, "1234567890ABCDEF1.0", string(run(h, "NC", "").Data))
	assert.Equal(t, model.ErrInvalidInput, run(h, "KA", "0123456789ABCDEF01").ErrorCode)
	assert.Equal(t, model.ErrInternal, run(h, "FO", "").ErrorCode)
	m.AssertExpectations(t)
}

func TestResolveScheme(t *testing.T) {
	tests := []struct {
		opt    byte
		n      int
		scheme byte
		tag    byte
		code   string
	}{
		{'0', 8, 'Z', 0, ""},
		{'0', 16, 'X', 0, ""},
		{'0', 24, 'Y', 0, ""},
		{'U', 16, 'U', 'U', ""},
		{'T', 24, 'T', 'T', ""},
		{'X', 16, 'X', 'X', ""},
		{'U', 8, 0, 0, model.ErrKeyScheme},
		{'Q', 8, 0, 0, model.ErrKeyScheme},
	}
	for _, tc := range tests {
		t.Run(string(tc.opt), func(t *testing.T) {
			s, tag, err := resolveScheme(tc.opt, tc.n)
			if tc.code != "" {
				assert.Equal(t, tc.code, model.CodeOf(err))
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.scheme, s)
			assert.Equal(t, tc.tag, tag)
		})
	}
	_, err := schemeKeyLen('Q', 8)
	assert.Error(t, err)
	n, err := schemeKeyLen('Z', 16)
	require.NoError(t, err)
	assert.Equal(t, 8, n)
	_, err = kcvDigits('9')
	assert.Error(t, err)
	assert.Equal(t, "000000", kcv([]byte{1}, 6))
	_, err = encodeKEK(make([]byte, 8), make([]byte, 16), 'U')
	assert.Error(t, err)
}

func TestSettingsDefaults(t *testing.T) {
	lmk, err := NewLMKStore(testLMKPairs, "")
	require.NoError(t, err)
	h := NewHSM(lmk, nil, Settings{})
	assert.Equal(t, "0001-SIM0", h.settings.FirmwareVersion)
	assert.Equal(t, 16, h.zmkChars())
	resp := h.Handle(context.Background(), "AA", []byte(lmkEnc(t, h, model.KeyTPK, clearKey8, '0')))
	assert.Equal(t, model.ErrKeyChangeStorage, resp.ErrorCode)
}
