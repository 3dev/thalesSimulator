package crypto

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// HSM PIN block format codes.
// A PIN block is the 8-byte (16 hex digit) structure in which a PIN travels
// encrypted. Layouts produced here, one hex digit per character
// (L = PIN length, P = PIN digit, F = 0xF, R = random, A = account digit):
//
//	ISO 0:        0 L P..P F..F    XOR 0000 A..A (rightmost 12 account digits)
//	PLUS:         0 L P..P F..F    XOR 0000 A..A (leftmost 12 account digits)
//	ISO 1:        1 L P..P R..R    random fill 0-F, no account
//	ISO 3:        3 L P..P R..R    random fill A-F, XOR account as ISO 0
//	Diebold:      P..P F..F        no length digit, no account
//	Docutel:      L P..P 0..0      PIN up to 6 digits, zero padded
//
// XORing in the account number binds the block to one card, so the same PIN
// on different cards encrypts differently; random fill (ISO 1/3) gives the
// same effect between transactions.
const (
	PinFormatISO0    = "01" // ISO 9564-1 format 0 / ANSI X9.8
	PinFormatDocutel = "02"
	PinFormatDiebold = "03"
	PinFormatPLUS    = "04" // ISO 0 layout, XORed with the leftmost account digits
	PinFormatISO1    = "05"
	PinFormatISO3    = "47"
)

// PIN block errors, mapped to HSM error codes by the service layer.
var (
	ErrPinBlockFormat  = errors.New("invalid PIN block format code")           // 23
	ErrPinBlockContent = errors.New("PIN block does not contain valid values") // 20
	ErrPinLength       = errors.New("PIN length outside 4..12")                // 24
	ErrAccount         = errors.New("invalid account number")                  // 22
	ErrOffset          = errors.New("invalid PIN offset")                      // 06
)

// SupportedPinFormat reports whether a PIN block format code is supported.
func SupportedPinFormat(code string) bool {
	switch code {
	case PinFormatISO0, PinFormatDocutel, PinFormatDiebold, PinFormatPLUS, PinFormatISO1, PinFormatISO3, PinFormatISO4:
		return true
	}
	return false
}

// Account fields. Commands carry the account number as 12N, the rightmost 12
// digits excluding the check digit, except when a PLUS (04) block is involved:
// then the field is 18 characters, the account without its check digit
// right-justified and padded on the left with 'F'. PLUS needs the longer field
// because it binds the PIN to the leftmost 12 digits, which the 12N field
// does not carry.

// ISOAccount returns the 12 account digits used by ISO 0 and ISO 3 blocks
// (and by PVV and IBM validation data) from a 12N or 18-character field.
func ISOAccount(field string) (string, error) {
	digits, err := accountDigits(field)
	if err != nil {
		return "", err
	}
	return digits[len(digits)-12:], nil
}

// plusAccount returns the leftmost 12 account digits used by PLUS blocks.
func plusAccount(field string) (string, error) {
	digits, err := accountDigits(field)
	if err != nil {
		return "", err
	}
	return digits[:12], nil
}

// accountDigits strips the 'F' padding of an 18-character field and checks
// that at least 12 digits remain. A 12N field is returned unchanged.
func accountDigits(field string) (string, error) {
	switch len(field) {
	case 12:
	case 18:
		field = strings.TrimLeft(strings.ToUpper(field), "F")
	default:
		return "", ErrAccount
	}
	if len(field) < 12 || !isDigits(field) {
		return "", ErrAccount
	}
	return field, nil
}

// accountBlock builds the 8-byte account field XORed into ISO 0/3 and PLUS
// blocks: four zero digits followed by 12 account digits.
func accountBlock(format, field string) ([]byte, error) {
	pick := ISOAccount
	if format == PinFormatPLUS {
		pick = plusAccount
	}
	digits, err := pick(field)
	if err != nil {
		return nil, err
	}
	return hex.DecodeString("0000" + digits)
}

func isDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// EncodePinBlock builds a clear PIN block. account is the account number
// field as supplied in the host command (12N, or 18 characters with PLUS). It is ignored (and need not
// be valid) for formats that do not use it. The block is first assembled as a
// 16-character hex string, which keeps the nibble layout readable, and then
// decoded to bytes.
func EncodePinBlock(format, pin, account string) ([]byte, error) {
	if len(pin) < 4 || len(pin) > 12 || !isDigits(pin) {
		return nil, ErrPinLength
	}
	// The PIN length is written as one hex digit (%X), so 10..12 become A..C.
	var s string
	switch format {
	case PinFormatISO0, PinFormatPLUS:
		s = fmt.Sprintf("0%X%s", len(pin), pin) + strings.Repeat("F", 14-len(pin))
	case PinFormatISO3:
		s = fmt.Sprintf("3%X%s", len(pin), pin)
		fill, err := randomHexRange(14-len(pin), 'A', 'F')
		if err != nil {
			return nil, err
		}
		s += fill
	case PinFormatISO1:
		s = fmt.Sprintf("1%X%s", len(pin), pin)
		fill, err := randomHexRange(14-len(pin), '0', 'F')
		if err != nil {
			return nil, err
		}
		s += fill
	case PinFormatDiebold:
		s = pin + strings.Repeat("F", 16-len(pin))
	case PinFormatDocutel:
		if len(pin) > 6 {
			return nil, ErrPinLength
		}
		p := pin + strings.Repeat("0", 6-len(pin))
		s = fmt.Sprintf("%d%s", len(pin), p) + "000000000"
	default:
		return nil, ErrPinBlockFormat
	}
	block, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("encode PIN block: %w", err)
	}
	if format == PinFormatISO0 || format == PinFormatISO3 || format == PinFormatPLUS {
		ab, err := accountBlock(format, account)
		if err != nil {
			return nil, err
		}
		block = XOR(block, ab)
	}
	return block, nil
}

// randomHexRange returns n random hex digits between lo and hi inclusive,
// used for the fill of ISO 1 and ISO 3 blocks. The modulo mapping has a slight
// bias when the span does not divide 256 (e.g. A-F); that is harmless for
// padding in a simulator.
func randomHexRange(n int, lo, hi byte) (string, error) {
	b, err := RandomBytes(n)
	if err != nil {
		return "", err
	}
	const digits = "0123456789ABCDEF"
	loIdx := strings.IndexByte(digits, lo)
	span := strings.IndexByte(digits, hi) - loIdx + 1
	out := make([]byte, n)
	for i := range b {
		out[i] = digits[loIdx+int(b[i])%span]
	}
	return string(out), nil
}

// DecodePinBlock extracts the PIN from a clear PIN block.
// It reverses EncodePinBlock in two steps: undo the account XOR where the
// format uses one, then parse the hex digits and check the control digit,
// length and fill. The distinct errors let the service layer return the
// HSM's specific response codes. The random fill of ISO 1 is not checked.
func DecodePinBlock(format string, block []byte, account string) (string, error) {
	if len(block) != BlockSize {
		return "", ErrPinBlockContent
	}
	b := append([]byte(nil), block...)
	switch format {
	case PinFormatISO0, PinFormatISO3, PinFormatPLUS:
		ab, err := accountBlock(format, account)
		if err != nil {
			return "", err
		}
		b = XOR(b, ab)
	case PinFormatISO1, PinFormatDiebold, PinFormatDocutel:
		// No account field in these formats; the block is used as is.
	default:
		return "", ErrPinBlockFormat
	}
	s := strings.ToUpper(hex.EncodeToString(b))
	switch format {
	case PinFormatISO0, PinFormatISO3, PinFormatPLUS, PinFormatISO1:
		// The first digit is the format's control digit, the second the PIN length.
		want := map[string]byte{PinFormatISO0: '0', PinFormatPLUS: '0', PinFormatISO3: '3', PinFormatISO1: '1'}[format]
		if s[0] != want {
			return "", ErrPinBlockContent
		}
		n := hexDigit(s[1])
		if n < 4 || n > 12 {
			return "", ErrPinLength
		}
		pin := s[2 : 2+n]
		if !isDigits(pin) {
			return "", ErrPinBlockContent
		}
		fill := s[2+n:]
		switch format {
		case PinFormatISO0, PinFormatPLUS:
			if strings.Trim(fill, "F") != "" {
				return "", ErrPinBlockContent
			}
		case PinFormatISO3:
			if strings.Trim(fill, "ABCDEF") != "" {
				return "", ErrPinBlockContent
			}
		}
		return pin, nil
	case PinFormatDiebold:
		pin := strings.TrimRight(s, "F")
		if len(pin) < 4 || len(pin) > 12 {
			return "", ErrPinLength
		}
		if !isDigits(pin) {
			return "", ErrPinBlockContent
		}
		return pin, nil
	default: // Docutel
		n := hexDigit(s[0])
		if n < 4 || n > 6 {
			return "", ErrPinLength
		}
		pin := s[1 : 1+n]
		if !isDigits(pin) {
			return "", ErrPinBlockContent
		}
		return pin, nil
	}
}

// hexDigit returns the value of an upper-case hex digit, or -1 if c is not one.
func hexDigit(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}
