package crypto

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// PinFormatISO4 is the AES PIN block (ISO 9564-1 format 4). It is 16 bytes and
// only used with AES PIN keys, while the other formats are 8-byte blocks for
// DES keys.
const PinFormatISO4 = "48"

// ISO format 4 is built from two 16-byte fields:
//
//	PIN field: 4 L P..P A..A  then 8 random bytes   (L = PIN length,
//	           the fill nibbles after the PIN are A, up to nibble 16)
//	PAN field: M A..A 0..0                          (M = account length - 12,
//	           then the whole account, zero padded to 32 nibbles)
//
// Unlike the DES formats, the two fields are not simply XORed: the PIN field is
// enciphered, XORed with the PAN field, and enciphered again:
//
//	block = E(K, E(K, PIN field) XOR PAN field)
//
// The random half of the PIN field makes every block different.

// ISO4PANMin and ISO4PANMax bound the full account number of a format 4 block, check digit
// included.
const (
	ISO4PANMin = 12
	ISO4PANMax = 19
)

// iso4PANField builds the PAN field from the full account number. An account
// shorter than 12 digits is left padded with zeros to 12, with M = 0.
func iso4PANField(pan string) ([]byte, error) {
	if pan == "" || len(pan) > ISO4PANMax || !isDigits(pan) {
		return nil, ErrAccount
	}
	m := 0
	if len(pan) < ISO4PANMin {
		pan = strings.Repeat("0", ISO4PANMin-len(pan)) + pan
	} else {
		m = len(pan) - ISO4PANMin
	}
	s := fmt.Sprintf("%X%s", m, pan)
	return hex.DecodeString(s + strings.Repeat("0", 32-len(s)))
}

// iso4PINField builds the PIN field, taking the 8 random bytes of its right
// half from fill.
func iso4PINField(pin string, fill []byte) ([]byte, error) {
	if len(pin) < 4 || len(pin) > 12 || !isDigits(pin) {
		return nil, ErrPinLength
	}
	s := fmt.Sprintf("4%X%s", len(pin), pin)
	b, err := hex.DecodeString(s + strings.Repeat("A", 16-len(s)))
	if err != nil {
		return nil, fmt.Errorf("encode PIN field: %w", err)
	}
	return append(b, fill...), nil
}

// EncryptPinBlockISO4 builds and enciphers a format 4 PIN block under an AES
// key. pan is the full account number, check digit included.
func EncryptPinBlockISO4(key []byte, pin, pan string) ([]byte, error) {
	fill, err := RandomBytes(8)
	if err != nil {
		return nil, err
	}
	return encryptPinBlockISO4(key, pin, pan, fill)
}

func encryptPinBlockISO4(key []byte, pin, pan string, fill []byte) ([]byte, error) {
	pinField, err := iso4PINField(pin, fill)
	if err != nil {
		return nil, err
	}
	panField, err := iso4PANField(pan)
	if err != nil {
		return nil, err
	}
	c, err := NewAESCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 16)
	c.Encrypt(out, pinField)
	c.Encrypt(out, XOR(out, panField))
	return out, nil
}

// DecryptPinBlockISO4 deciphers a format 4 PIN block under an AES key and
// returns the PIN. A block that does not decode to a valid PIN field returns
// ErrPinBlockContent or ErrPinLength.
func DecryptPinBlockISO4(key, block []byte, pan string) (string, error) {
	if len(block) != 16 {
		return "", ErrPinBlockContent
	}
	panField, err := iso4PANField(pan)
	if err != nil {
		return "", err
	}
	c, err := NewAESCipher(key)
	if err != nil {
		return "", err
	}
	b := make([]byte, 16)
	c.Decrypt(b, block)
	c.Decrypt(b, XOR(b, panField))
	s := strings.ToUpper(hex.EncodeToString(b[:8]))
	if s[0] != '4' {
		return "", ErrPinBlockContent
	}
	n := hexDigit(s[1])
	if n < 4 || n > 12 {
		return "", ErrPinLength
	}
	pin := s[2 : 2+n]
	if !isDigits(pin) || strings.Trim(s[2+n:], "A") != "" {
		return "", ErrPinBlockContent
	}
	return pin, nil
}
