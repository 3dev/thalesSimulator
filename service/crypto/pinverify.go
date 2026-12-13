package crypto

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// ErrDecimalisationTable is returned for an invalid decimalisation table (HSM error 25).
var ErrDecimalisationTable = errors.New("invalid decimalisation table")

// decimalise maps each hex digit of h through a 16-digit decimalisation table.
// Entry i of the table is the decimal digit that replaces hex digit i, e.g.
// the common table 0123456789012345 maps A..F to 0..5. h must be upper case.
func decimalise(h, table string) (string, error) {
	if len(table) != 16 || !isDigits(table) {
		return "", ErrDecimalisationTable
	}
	out := make([]byte, len(h))
	for i := 0; i < len(h); i++ {
		d := hexDigit(h[i])
		if d < 0 {
			return "", fmt.Errorf("invalid hex digit %q", h[i])
		}
		out[i] = table[d]
	}
	return string(out), nil
}

// IBMNaturalPIN computes the IBM 3624 natural PIN of length pinLen.
// validation is the 16 hex character PIN validation data (after 'N' substitution).
// The validation data (typically derived from the account number) is
// encrypted with the PVK, the ciphertext is decimalised, and the leftmost
// pinLen digits form the natural PIN: the PIN the issuer would assign if the
// customer could not choose one.
func IBMNaturalPIN(pvk []byte, validation, decTable string, pinLen int) (string, error) {
	v, err := hex.DecodeString(validation)
	if err != nil || len(v) != BlockSize {
		return "", fmt.Errorf("invalid PIN validation data %q", validation)
	}
	e, err := EncryptECB(pvk, v)
	if err != nil {
		return "", err
	}
	d, err := decimalise(strings.ToUpper(hex.EncodeToString(e)), decTable)
	if err != nil {
		return "", err
	}
	if pinLen < 4 || pinLen > 12 {
		return "", ErrPinLength
	}
	return d[:pinLen], nil
}

// IBMOffset computes the IBM 3624 offset for a customer PIN.
// The offset is the digit-wise difference (customer PIN - natural PIN)
// modulo 10, with no carry. The issuer stores only the offset, which reveals
// nothing about the PIN without the PVK.
func IBMOffset(pvk []byte, validation, decTable, pin string) (string, error) {
	nat, err := IBMNaturalPIN(pvk, validation, decTable, len(pin))
	if err != nil {
		return "", err
	}
	out := make([]byte, len(pin))
	for i := range pin {
		out[i] = byte((int(pin[i]-'0')-int(nat[i]-'0')+10)%10) + '0'
	}
	return string(out), nil
}

// IBMVerify checks a customer PIN against an offset, comparing the leftmost
// checkLen digits. offset may be F-padded on the right.
// Rather than adding the offset to the natural PIN, it recomputes the offset
// from the supplied PIN and compares, which is equivalent.
func IBMVerify(pvk []byte, validation, decTable, pin, offset string, checkLen int) (bool, error) {
	if checkLen < 4 || checkLen > len(pin) {
		return false, ErrPinLength
	}
	off := strings.TrimRight(strings.ToUpper(offset), "F")
	if len(off) < checkLen || !isDigits(off) {
		return false, fmt.Errorf("%w %q", ErrOffset, offset)
	}
	got, err := IBMOffset(pvk, validation, decTable, pin)
	if err != nil {
		return false, err
	}
	return got[:checkLen] == off[:checkLen], nil
}

// visaDecimalise extracts n decimal digits from hex: first the decimal digits
// left to right, then the hex letters A-F converted by subtracting 10.
// This two-pass scan is the decimalisation Visa defines for both PVV and CVV;
// it does not use a decimalisation table. Fewer than n digits can only come
// back if h is shorter than n.
// Decimalise returns n decimal digits from upper-case hex: its digits in
// order, then its letters A-F as 0-5, as the Visa methods decimalise.
func Decimalise(h string, n int) string { return visaDecimalise(h, n) }

func visaDecimalise(h string, n int) string {
	var out []byte
	for i := 0; i < len(h) && len(out) < n; i++ {
		if h[i] >= '0' && h[i] <= '9' {
			out = append(out, h[i])
		}
	}
	for i := 0; i < len(h) && len(out) < n; i++ {
		if h[i] >= 'A' && h[i] <= 'F' {
			out = append(out, h[i]-'A'+'0')
		}
	}
	return string(out)
}

// VisaPVV computes the Visa PIN Verification Value. account is the 12-digit
// account field (rightmost 12 digits excluding check digit); its rightmost 11
// digits are used.
//
// The Transformed Security Parameter (TSP) is 11 account digits || PVKI (the
// key index, 0-9) || the leftmost 4 PIN digits: exactly 16 digits, which are
// read as hex to form one 8-byte block. It is encrypted with the PVK pair
// and the first 4 decimalised digits are the PVV. Only the first four PIN
// digits contribute.
func VisaPVV(pvkPair []byte, account string, pvki byte, pin string) (string, error) {
	if len(account) != 12 || !isDigits(account) {
		return "", ErrAccount
	}
	if len(pin) < 4 || !isDigits(pin) {
		return "", ErrPinLength
	}
	if pvki < '0' || pvki > '9' {
		return "", fmt.Errorf("invalid PVKI %q", pvki)
	}
	tsp := account[1:] + string(pvki) + pin[:4]
	b, err := hex.DecodeString(tsp)
	if err != nil {
		return "", fmt.Errorf("build TSP: %w", err)
	}
	e, err := EncryptECB(pvkPair, b)
	if err != nil {
		return "", err
	}
	return visaDecimalise(strings.ToUpper(hex.EncodeToString(e)), 4), nil
}

// VisaCVV computes a Visa CVV/CVC/CSC: pan, expiry (YYMM as supplied) and
// service code, using a double-length CVK pair.
//
// The digits are concatenated and zero-filled on the right to 32 digits (two
// 8-byte blocks). Block 1 is DES-encrypted with CVK A, XORed with block 2 and
// TDES-encrypted with A||B; this is the same CBC-then-EDE construction as a
// retail MAC. The first 3 decimalised digits are the CVV. The same routine
// serves CVV2 and iCVV, which differ only in the inputs the caller passes
// (e.g. service code 000 or 999).
func VisaCVV(cvk []byte, pan, expiry, serviceCode string) (string, error) {
	if len(cvk) != 16 {
		return "", fmt.Errorf("CVK pair must be 16 bytes, got %d", len(cvk))
	}
	data := pan + expiry + serviceCode
	if !isDigits(data) || len(data) > 32 {
		return "", ErrAccount
	}
	data += strings.Repeat("0", 32-len(data))
	// data is all decimal digits by now, so decoding cannot fail.
	raw, _ := hex.DecodeString(data)
	r, err := EncryptECB(cvk[:8], raw[:8])
	if err != nil {
		return "", err
	}
	r, err = EncryptECB(cvk, XOR(r, raw[8:]))
	if err != nil {
		return "", err
	}
	return visaDecimalise(strings.ToUpper(hex.EncodeToString(r)), 3), nil
}
