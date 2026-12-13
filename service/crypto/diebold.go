package crypto

import (
	"errors"
	"fmt"
)

// The Diebold PIN method derives a 4-digit PIN from validation data through
// a 256-byte table held by the HSM and an algorithm number. The real
// algorithm is not public, so this is the simulator's own construction with
// the same inputs and outputs: a walk through the table driven by the
// algorithm number and the validation data's 16 hex digits, then four more
// steps whose table values, modulo 10, are the PIN digits. Its PINs and
// offsets do not match a real HSM's.

// DieboldTableSize is the length of a clear Diebold table in bytes.
const DieboldTableSize = 256

// DieboldPINLength is the length of a Diebold PIN and offset.
const DieboldPINLength = 4

// ErrDieboldTable reports a table that is not 256 bytes.
var ErrDieboldTable = errors.New("diebold table must be 256 bytes")

// DieboldPIN returns the natural PIN for 16 hex digits of validation data.
func DieboldPIN(table []byte, algorithm byte, validation string) (string, error) {
	if len(table) != DieboldTableSize {
		return "", ErrDieboldTable
	}
	if len(validation) != 16 || !isHexString(validation) {
		return "", fmt.Errorf("%w: validation data %q", ErrPinBlockContent, validation)
	}
	s := algorithm
	for i := 0; i < len(validation); i++ {
		s = table[byte(int(s)+hexDigit(validation[i])+16*i)]
	}
	pin := make([]byte, DieboldPINLength)
	for i := range pin {
		s = table[s+byte(i)]
		pin[i] = '0' + s%10
	}
	return string(pin), nil
}

// AddDigits adds two equal-length digit strings digit by digit, modulo 10:
// the natural PIN plus an offset gives the customer PIN.
func AddDigits(a, b string) string {
	out := make([]byte, len(a))
	for i := range out {
		out[i] = '0' + (a[i]-'0'+b[i]-'0')%10
	}
	return string(out)
}

// SubDigits subtracts b from a digit by digit, modulo 10: the customer PIN
// minus the natural PIN gives the offset.
func SubDigits(a, b string) string {
	out := make([]byte, len(a))
	for i := range out {
		out[i] = '0' + (a[i]-b[i]+10)%10
	}
	return string(out)
}

// isHexString reports whether s holds only hex digits.
func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		if hexDigit(s[i]) < 0 {
			return false
		}
	}
	return true
}
