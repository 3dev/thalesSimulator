package crypto

import (
	"crypto/sha1" //nolint:gosec // EMV Option B fixes SHA-1 as its hash
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Card and session key derivation, cryptograms and secure messaging for the
// scheme EMV commands. The constructions follow the public EMV descriptions
// (card key Options A, B and C; the EMV2000 tree; the common session key)
// and the published CVC3 method. Where a scheme's own document is not public
// the code says so; those results are consistent within the simulator but
// have not been checked against a card.

// Errors for malformed EMV inputs; the service layer maps them to codes.
var (
	ErrPANPSN       = errors.New("PAN/PSN must be 1 to 99 bytes of decimal digits")
	ErrTreeParams   = errors.New("invalid branch/height parameters")
	ErrEMVKeyLength = errors.New("invalid EMV key length")
)

// panDigits returns the decimal digits of a BCD-packed PAN/PSN field.
func panDigits(panPSN []byte) (string, error) {
	if len(panPSN) == 0 || len(panPSN) > 99 {
		return "", ErrPANPSN
	}
	s := strings.ToUpper(hex.EncodeToString(panPSN))
	if !isDigits(s) {
		return "", ErrPANPSN
	}
	return s, nil
}

// optionABlock returns the 8-byte Option A input: the rightmost 16 digits of
// the PAN/PSN, padded on the left with zeros when shorter.
func optionABlock(digits string) []byte {
	if len(digits) < 16 {
		digits = strings.Repeat("0", 16-len(digits)) + digits
	}
	b, _ := hex.DecodeString(digits[len(digits)-16:])
	return b
}

// EMVOptionA derives a card key with EMV Option A from a PAN/PSN field of
// any length (BCD, the host pads it to whole bytes).
func EMVOptionA(mk, panPSN []byte) ([]byte, error) {
	d, err := panDigits(panPSN)
	if err != nil {
		return nil, err
	}
	return EMVDeriveUDK(mk, optionABlock(d))
}

// EMVOptionB derives a card key with EMV Option B. A PAN/PSN of 16 digits
// or fewer uses Option A. A longer one is hashed with SHA-1; the hash is
// decimalised by taking its decimal digits in order and, if fewer than 16,
// then its hex digits A-F (as 0-5) in order; the 16 digits then go through
// Option A.
func EMVOptionB(mk, panPSN []byte) ([]byte, error) {
	d, err := panDigits(panPSN)
	if err != nil {
		return nil, err
	}
	if len(d) <= 16 {
		return EMVDeriveUDK(mk, optionABlock(d))
	}
	sum := sha1.Sum(panPSN) //nolint:gosec // fixed by the derivation method
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var z []byte
	for i := 0; i < len(h) && len(z) < 16; i++ {
		if h[i] <= '9' {
			z = append(z, h[i])
		}
	}
	for i := 0; i < len(h) && len(z) < 16; i++ {
		if h[i] > '9' {
			z = append(z, h[i]-'A'+'0')
		}
	}
	b, _ := hex.DecodeString(string(z))
	return EMVDeriveUDK(mk, b)
}

// EMVOptionC derives an AES card key: the Option A block, right-justified in
// a 16-byte block of zeros, is encrypted under the AES master key. A longer
// master key gets a second block from the complemented input, truncated to
// the master key's length. This follows the general shape of the public
// AES option and is an approximation.
func EMVOptionC(mk, panPSN []byte) ([]byte, error) {
	d, err := panDigits(panPSN)
	if err != nil {
		return nil, err
	}
	y := append(make([]byte, 8), optionABlock(d)...)
	return aesExpand(mk, y)
}

// aesExpand encrypts y under the AES key and, for keys longer than 16
// bytes, appends the encryption of y's complement, cut to len(mk).
func aesExpand(mk, y []byte) ([]byte, error) {
	l, err := AESEncryptECB(mk, y)
	if err != nil {
		return nil, err
	}
	if len(mk) == 16 {
		return l, nil
	}
	inv := make([]byte, len(y))
	for i := range y {
		inv[i] = ^y[i]
	}
	r, err := AESEncryptECB(mk, inv)
	if err != nil {
		return nil, err
	}
	return append(l, r...)[:len(mk)], nil
}

// EMVCSK derives an EMV common session key from a card key and an 8-byte
// diversification value R (the ATC followed by zeros for cryptograms, or an
// application cryptogram for secure messaging). For 3DES the halves are the
// encryptions of R with its third byte set to F0 and 0F. For AES the input
// block is R followed by eight zero bytes with the third byte set to F0 (and
// 0F for the second block of a longer key); the AES form is an approximation.
func EMVCSK(udk []byte, isAES bool, r []byte) ([]byte, error) {
	if len(r) != 8 {
		return nil, fmt.Errorf("%w: diversification value must be 8 bytes", ErrEMVKeyLength)
	}
	if !isAES {
		if len(udk) != 16 {
			return nil, fmt.Errorf("%w: %d bytes", ErrEMVKeyLength, len(udk))
		}
		return desCSK(udk, r)
	}
	y := append(append([]byte(nil), r...), make([]byte, 8)...)
	y[2] = 0xF0
	l, err := AESEncryptECB(udk, y)
	if err != nil {
		return nil, err
	}
	if len(udk) == 16 {
		return l, nil
	}
	y[2] = 0x0F
	rt, err := AESEncryptECB(udk, y)
	if err != nil {
		return nil, err
	}
	return append(l, rt...)[:len(udk)], nil
}

func desCSK(udk, r []byte) ([]byte, error) {
	f := append([]byte(nil), r...)
	f[2] = 0xF0
	l, err := EncryptECB(udk, f)
	if err != nil {
		return nil, err
	}
	f[2] = 0x0F
	rt, err := EncryptECB(udk, f)
	if err != nil {
		return nil, err
	}
	return FixParity(append(l, rt...)), nil
}

// ATCBlock returns the 8-byte diversification value for an ATC.
func ATCBlock(atc []byte) []byte {
	return append(append([]byte(nil), atc...), make([]byte, 8-len(atc))...)
}

// TreeParams returns the EMV2000 branch factor and tree height for the
// 1N branch/height field: '0' is 2/16, '1' is 4/8.
func TreeParams(c byte) (branch, height int, err error) {
	switch c {
	case '0':
		return 2, 16, nil
	case '1':
		return 4, 8, nil
	}
	return 0, 0, ErrTreeParams
}

// EMV2000SessionKey derives a session key with the EMV2000 tree. Each node
// of the tree is a key: node (h, j) is
//
//	f(X, Y, j) = 3DES(X)[YL xor (j mod b)] || 3DES(X)[YR xor (j mod b) xor F0]
//
// where X is its parent (h-1, j/b) and Y its grandparent (h-2, j/b^2); the
// root is the card key and its parent the IV. The session key for an ATC is
// the leaf (H, ATC) XORed with node (H-2, ATC/b^2).
func EMV2000SessionKey(udk, iv []byte, atc uint16, branch, height int) ([]byte, error) {
	if len(udk) != 16 || len(iv) != 16 {
		return nil, fmt.Errorf("%w: card key and IV must be 16 bytes", ErrEMVKeyLength)
	}
	if (branch != 2 || height != 16) && (branch != 4 || height != 8) {
		return nil, ErrTreeParams
	}
	// level[i] is the node on the path at height i; level -1 is the IV.
	nodes := make([][]byte, height+2)
	nodes[0] = iv
	nodes[1] = udk
	pow := 1
	for i := 0; i < height; i++ {
		pow *= branch
	}
	j := int(atc)
	for h := 1; h <= height; h++ {
		pow /= branch
		idx := j / pow
		k, err := treeStep(nodes[h], nodes[h-1], idx%branch)
		if err != nil {
			return nil, err
		}
		nodes[h+1] = k
	}
	return FixParity(XOR(nodes[height+1], nodes[height-1])), nil
}

// treeStep is the f function of the EMV2000 tree.
func treeStep(x, y []byte, m int) ([]byte, error) {
	l := append([]byte(nil), y[:8]...)
	l[7] ^= byte(m)
	r := append([]byte(nil), y[8:]...)
	r[7] ^= byte(m) ^ 0xF0
	a, err := EncryptECB(x, l)
	if err != nil {
		return nil, err
	}
	b, err := EncryptECB(x, r)
	if err != nil {
		return nil, err
	}
	return FixParity(append(a, b...)), nil
}

// EMVXORSessionKey derives a session key by XORing the ATC into the card
// key: the left half with 00..00 || ATC and the right half with
// 00..00 || NOT ATC.
func EMVXORSessionKey(udk, atc []byte) ([]byte, error) {
	if len(udk) != 16 || len(atc) != 2 {
		return nil, fmt.Errorf("%w: card key must be 16 bytes and ATC 2", ErrEMVKeyLength)
	}
	sk := append([]byte(nil), udk...)
	sk[6] ^= atc[0]
	sk[7] ^= atc[1]
	sk[14] ^= ^atc[0]
	sk[15] ^= ^atc[1]
	return FixParity(sk), nil
}

// EMVRandomSessionKey derives a session key from an 8-byte random value R
// as 3DES(UDK)[R] || 3DES(UDK)[NOT R]. It stands in for scheme-specific
// methods whose documents are not public.
func EMVRandomSessionKey(udk, r []byte) ([]byte, error) {
	if len(udk) != 16 || len(r) != 8 {
		return nil, fmt.Errorf("%w: card key must be 16 bytes and R 8", ErrEMVKeyLength)
	}
	l, err := EncryptECB(udk, r)
	if err != nil {
		return nil, err
	}
	inv := make([]byte, 8)
	for i := range r {
		inv[i] = ^r[i]
	}
	rt, err := EncryptECB(udk, inv)
	if err != nil {
		return nil, err
	}
	return FixParity(append(l, rt...)), nil
}

// EMVCryptogram computes an application cryptogram: for a 3DES key ISO 9797-1
// MAC algorithm 3 over the data zero-padded to whole blocks; for an AES key
// the leftmost 8 bytes of AES-CMAC over the data as given.
func EMVCryptogram(sk []byte, isAES bool, data []byte) ([]byte, error) {
	if !isAES {
		return EMVApplicationCryptogram(sk, data)
	}
	m, err := AESCMAC(sk, data)
	if err != nil {
		return nil, err
	}
	return m[:8], nil
}

// EMVARPC1 is ARPC method 1. For 3DES see EMVARPCMethod1; for AES the
// 8-byte value ARQC XOR (ARC || 00..00) is extended with eight zero bytes,
// encrypted, and the leftmost 8 bytes returned.
func EMVARPC1(sk []byte, isAES bool, arqc, arc []byte) ([]byte, error) {
	if !isAES {
		return EMVARPCMethod1(sk, arqc, arc)
	}
	if len(arqc) != 8 || len(arc) != 2 {
		return nil, fmt.Errorf("ARQC must be 8 bytes and ARC 2 bytes")
	}
	x := append(append([]byte(nil), arqc...), make([]byte, 8)...)
	x[0] ^= arc[0]
	x[1] ^= arc[1]
	c, err := AESEncryptECB(sk, x)
	if err != nil {
		return nil, err
	}
	return c[:8], nil
}

// EMVARPC2 is ARPC method 2: a MAC over ARQC || CSU || proprietary
// authentication data, of which the leftmost 4 bytes are the ARPC. 3DES
// uses ISO 9797-1 MAC algorithm 3 with padding method 2; AES uses CMAC.
func EMVARPC2(sk []byte, isAES bool, arqc, csu, prop []byte) ([]byte, error) {
	m, err := EMVSecureMAC(sk, isAES, cat(arqc, csu, prop))
	if err != nil {
		return nil, err
	}
	return m[:4], nil
}

// EMVSecureMAC is the secure messaging MAC: for 3DES ISO 9797-1 MAC
// algorithm 3 with padding method 2 (X'80' then zeros), for AES the leftmost
// 8 bytes of AES-CMAC.
func EMVSecureMAC(sk []byte, isAES bool, msg []byte) ([]byte, error) {
	if isAES {
		m, err := AESCMAC(sk, msg)
		if err != nil {
			return nil, err
		}
		return m[:8], nil
	}
	p, err := Pad(msg, PadMethod2)
	if err != nil {
		return nil, err
	}
	return MACAlg3(sk, nil, p)
}

// CVC3IV computes the IVCVC3 from static track data: the rightmost 2 bytes
// of ISO 9797-1 MAC algorithm 3 (padding method 2) under the card key.
func CVC3IV(udk, track []byte) ([]byte, error) {
	m, err := EMVSecureMAC(udk, false, track)
	if err != nil {
		return nil, err
	}
	return m[6:], nil
}

// CVC3 computes a 5-digit CVC3: the card key encrypts IVCVC3 (2 bytes) ||
// unpredictable number (4 bytes) || ATC (2 bytes), and the rightmost 2 bytes
// of the result, as a decimal number, are the CVC3.
func CVC3(udk, iv, un, atc []byte) (string, error) {
	if len(iv) != 2 || len(un) != 4 || len(atc) != 2 {
		return "", fmt.Errorf("IVCVC3 must be 2 bytes, UN 4 and ATC 2")
	}
	c, err := EncryptECB(udk, cat(iv, un, atc))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%05d", int(c[6])<<8|int(c[7])), nil
}

// VisaDCVV computes a dynamic CVV with the CVV algorithm under the card key,
// over the PAN, expiry date, service code and the rightmost four digits of
// the ATC. The data layout is an approximation of the scheme method.
func VisaDCVV(dk []byte, pan, expiry, serviceCode, atc string) (string, error) {
	if len(atc) < 4 {
		return "", ErrAccount
	}
	return VisaCVV(dk, pan, expiry, serviceCode+atc[len(atc)-4:])
}
