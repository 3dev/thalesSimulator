package crypto

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPinBlockISO0Example(t *testing.T) {
	// ISO 9564 format 0 example: PIN 92389, account field 400001234562 -> 0592389FFFFFFFFF xor 0000400001234562.
	b, err := EncodePinBlock(PinFormatISO0, "92389", "400001234562")
	require.NoError(t, err)
	assert.Equal(t, "0592789FFEDCBA9D", X(b))
}

func TestPinBlockRoundTrip(t *testing.T) {
	formats := []string{PinFormatISO0, PinFormatDocutel, PinFormatDiebold, PinFormatPLUS, PinFormatISO1, PinFormatISO3}
	for _, f := range formats {
		for _, pin := range []string{"1234", "123456"} {
			t.Run(f+"/"+pin, func(t *testing.T) {
				b, err := EncodePinBlock(f, pin, "123456789012")
				require.NoError(t, err)
				got, err := DecodePinBlock(f, b, "123456789012")
				require.NoError(t, err)
				assert.Equal(t, pin, got)
			})
		}
	}
	assert.True(t, SupportedPinFormat("01"))
	assert.False(t, SupportedPinFormat("99"))
}

func TestPinBlockErrors(t *testing.T) {
	tests := []struct {
		name   string
		format string
		pin    string
		acct   string
		want   error
	}{
		{"short pin", PinFormatISO0, "123", "123456789012", ErrPinLength},
		{"long pin", PinFormatISO0, "1234567890123", "123456789012", ErrPinLength},
		{"bad format", "99", "1234", "123456789012", ErrPinBlockFormat},
		{"bad account", PinFormatISO0, "1234", "12345", ErrAccount},
		{"docutel too long", PinFormatDocutel, "1234567", "123456789012", ErrPinLength},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := EncodePinBlock(tc.format, tc.pin, tc.acct)
			assert.ErrorIs(t, err, tc.want)
		})
	}
}

func TestDecodePinBlockErrors(t *testing.T) {
	acct := "123456789012"
	tests := []struct {
		name   string
		format string
		block  string
		acct   string
		want   error
	}{
		{"short block", PinFormatISO0, "0412", acct, ErrPinBlockContent},
		{"bad format", "99", "0412345FFFFFFFFF", acct, ErrPinBlockFormat},
		{"bad account", PinFormatISO0, "0412345FFFFFFFFF", "1", ErrAccount},
		{"wrong control", PinFormatISO1, "2412345FFFFFFFFF", acct, ErrPinBlockContent},
		{"bad length", PinFormatISO1, "1212345FFFFFFFFF", acct, ErrPinLength},
		{"non digit pin", PinFormatISO1, "141A345FFFFFFFFF", acct, ErrPinBlockContent},
		{"diebold short", PinFormatDiebold, "123FFFFFFFFFFFFF", acct, ErrPinLength},
		{"diebold non digit", PinFormatDiebold, "12A4FFFFFFFFFFFF", acct, ErrPinBlockContent},
		{"docutel bad len", PinFormatDocutel, "9123456000000000", acct, ErrPinLength},
		{"docutel non digit", PinFormatDocutel, "412A400000000000", acct, ErrPinBlockContent},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodePinBlock(tc.format, h(t, padHex(tc.block)), tc.acct)
			assert.ErrorIs(t, err, tc.want)
		})
	}
	// ISO 0 with bad filler.
	b, _ := EncodePinBlock(PinFormatISO0, "1234", acct)
	b[7] ^= 0x01
	_, err := DecodePinBlock(PinFormatISO0, b, acct)
	assert.ErrorIs(t, err, ErrPinBlockContent)
	b, _ = EncodePinBlock(PinFormatISO3, "1234", acct)
	ab, _ := accountBlock(PinFormatISO3, acct)
	clear := XOR(b, ab)
	clear[7] = 0x11
	_, err = DecodePinBlock(PinFormatISO3, XOR(clear, ab), acct)
	assert.ErrorIs(t, err, ErrPinBlockContent)
}

func padHex(s string) string {
	if len(s)%2 == 1 {
		return s + "0"
	}
	return s
}

func TestPinBlockPublishedExamples(t *testing.T) {
	tests := []struct {
		name, format, account, want string
	}{
		{"format 01", PinFormatISO0, "400000123456", "0592789FFFEDCBA9"},
		{"format 03", PinFormatDiebold, "", "92389FFFFFFFFFFF"},
		// PLUS binds the leftmost 12 digits of the 18-character field.
		{"format 04", PinFormatPLUS, "FF2283400000123456", "05921A1CBFFFFFED"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b, err := EncodePinBlock(tc.format, "92389", tc.account)
			require.NoError(t, err)
			assert.Equal(t, tc.want, X(b))
			pin, err := DecodePinBlock(tc.format, b, tc.account)
			require.NoError(t, err)
			assert.Equal(t, "92389", pin)
		})
	}
}

func TestAccountFields(t *testing.T) {
	a, err := ISOAccount("FF2283400000123456")
	require.NoError(t, err)
	assert.Equal(t, "400000123456", a)
	a, err = ISOAccount("123456789012")
	require.NoError(t, err)
	assert.Equal(t, "123456789012", a)
	for _, bad := range []string{"", "12345", "FFFFFFFF1234567890", "FF22834000001234ZZ", "12345678901A"} {
		_, err := ISOAccount(bad)
		assert.ErrorIs(t, err, ErrAccount, bad)
	}
	_, err = EncodePinBlock(PinFormatPLUS, "1234", "FFFFFFFFFF12345678")
	assert.ErrorIs(t, err, ErrAccount)
}
