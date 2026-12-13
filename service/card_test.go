package service

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/3dev/thalesSimulator/model"
)

func TestCVVGenerateAndVerify(t *testing.T) {
	h := newTestHSM(t)
	// Public Visa CVV example: CVK A/B 0123456789ABCDEF/FEDCBA9876543210 -> 561.
	cvk := lmkEnc(t, h, model.KeyCVK, clearZMK, '0')
	cvkU := lmkEnc(t, h, model.KeyCVK, clearZMK, 'U')
	resp := run(h, "CW", cvk+"4123456789012345;8701101")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Equal(t, "561", string(resp.Data))

	tests := []struct {
		name, body, want string
	}{
		{"verify ok", cvk + "561" + "4123456789012345;8701101", model.ErrNone},
		{"verify ok U", cvkU + "561" + "4123456789012345;8701101", model.ErrNone},
		{"verify fail", cvk + "562" + "4123456789012345;8701101", model.ErrVerification},
		{"missing delimiter", cvk + "561" + "41234567890123458701101", model.ErrAccount},
		{"bad pan", cvk + "561" + "41234X;8701101", model.ErrAccount},
		{"short", cvk + "561" + "4123456789012345;87", model.ErrInvalidInput},
		{"single cvk", "Z" + lmkEnc(t, h, model.KeyCVK, clearKey8, 'Z') + "561" + "4123456789012345;8701101", model.ErrIncompatibleLength},
		{"bad cvv", cvk + "5X1", model.ErrInvalidInput},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, run(h, "CY", tc.body).ErrorCode)
		})
	}
	assert.Equal(t, model.ErrInvalidInput, run(h, "CW", cvk+"4123456789012345;8701").ErrorCode)
}
