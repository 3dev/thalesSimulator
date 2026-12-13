package crypto

import "fmt"

// EMV scheme identifiers of the KQ command (ARQC verification / ARPC
// generation). All three derive the card key with EMV Option A; they differ in
// the session key.
const (
	EMVSchemeVisa       = '0' // Visa VIS CVN 10/17: card key used directly
	EMVSchemeMastercard = '1' // Mastercard M/Chip CVN 10/11: proprietary session key
	EMVSchemeAmex       = '2' // Amex AEIPS CVN 01/02: card key used directly
)

// EMVDeriveUDK derives the card unique key from an issuer master key using
// EMV Option A. panPSN is the 8-byte rightmost 16 digits of PAN||PSN.
//
// Per EMV Book 2 (Option A): UDK = TDES(MK, Y) || TDES(MK, NOT Y), where Y is
// the PAN/PSN block and NOT Y its bitwise complement. Every card thus gets its
// own key while the issuer stores only the master key. The ciphertext has
// random parity bits, so parity is forced to odd afterwards; this does not
// change how the key encrypts but makes it a well-formed DES key.
func EMVDeriveUDK(mk, panPSN []byte) ([]byte, error) {
	if len(mk) != 16 {
		return nil, fmt.Errorf("EMV master key must be 16 bytes, got %d", len(mk))
	}
	if len(panPSN) != 8 {
		return nil, fmt.Errorf("PAN/PSN must be 8 bytes, got %d", len(panPSN))
	}
	l, err := EncryptECB(mk, panPSN)
	if err != nil {
		return nil, err
	}
	inv := make([]byte, 8)
	for i := range panPSN {
		inv[i] = ^panPSN[i]
	}
	r, err := EncryptECB(mk, inv)
	if err != nil {
		return nil, err
	}
	return FixParity(append(l, r...)), nil
}

// EMVCommonSessionKey derives the EMV 4.x common session key from a UDK and ATC.
// The two halves are TDES(UDK, ATC || F0 || 00..00) and
// TDES(UDK, ATC || 0F || 00..00). The ATC (application transaction counter,
// incremented by the card) makes the key change per transaction; the F0/0F
// byte keeps the two halves different. Parity is fixed as for the UDK.
func EMVCommonSessionKey(udk, atc []byte) ([]byte, error) {
	if len(atc) != 2 {
		return nil, fmt.Errorf("ATC must be 2 bytes, got %d", len(atc))
	}
	l, err := EncryptECB(udk, []byte{atc[0], atc[1], 0xF0, 0, 0, 0, 0, 0})
	if err != nil {
		return nil, err
	}
	r, err := EncryptECB(udk, []byte{atc[0], atc[1], 0x0F, 0, 0, 0, 0, 0})
	if err != nil {
		return nil, err
	}
	return FixParity(append(l, r...)), nil
}

// EMVMastercardSessionKey derives the Mastercard proprietary (M/Chip CVN
// 10/11) AC session key from a UDK, the ATC and the unpredictable number. The
// two halves are TDES(UDK, ATC || F0 || 00 || UN) and
// TDES(UDK, ATC || 0F || 00 || UN), as published for M/Chip; unlike the EMV
// common session key, the UN from the terminal also changes the key.
func EMVMastercardSessionKey(udk, atc, un []byte) ([]byte, error) {
	if len(atc) != 2 || len(un) != 4 {
		return nil, fmt.Errorf("ATC must be 2 bytes and UN 4 bytes")
	}
	l, err := EncryptECB(udk, []byte{atc[0], atc[1], 0xF0, 0, un[0], un[1], un[2], un[3]})
	if err != nil {
		return nil, err
	}
	r, err := EncryptECB(udk, []byte{atc[0], atc[1], 0x0F, 0, un[0], un[1], un[2], un[3]})
	if err != nil {
		return nil, err
	}
	return FixParity(append(l, r...)), nil
}

// EMVScheme describes how a payment scheme derives its AC session key.
type EMVScheme struct {
	Name string
	// SessionKey derives the AC key from the UDK, ATC and unpredictable number.
	SessionKey func(udk, atc, un []byte) ([]byte, error)
}

// cardKey uses the UDK itself as the AC key (no session key derivation).
func cardKey(udk, _, _ []byte) ([]byte, error) { return udk, nil }

// EMVSchemes maps the KQ scheme identifier to its session key method.
var EMVSchemes = map[byte]EMVScheme{
	EMVSchemeVisa:       {Name: "Visa VIS", SessionKey: cardKey},
	EMVSchemeMastercard: {Name: "Mastercard M/Chip", SessionKey: EMVMastercardSessionKey},
	EMVSchemeAmex:       {Name: "Amex AEIPS", SessionKey: cardKey},
}

// EMVApplicationCryptogram computes an ARQC/TC/AAC over transaction data with
// ISO 9797-1 MAC algorithm 3.
// The card computes the same value; the issuer recomputes the ARQC to
// authenticate the card and the transaction data. data is the concatenated
// transaction fields as sent by the host, including any scheme padding (such
// as X'80'); only zero padding to a whole block is added here.
func EMVApplicationCryptogram(sk []byte, data []byte) ([]byte, error) {
	p, err := Pad(data, PadMethod1)
	if err != nil {
		return nil, err
	}
	return MACAlg3(sk, nil, p)
}

// EMVARPCMethod1 computes ARPC = 3DES(SK, ARQC XOR (ARC || 0..0)).
// This is EMV Book 2 ARPC method 1: the issuer's 2-byte Authorisation Response
// Code is XORed into the first two bytes of the ARQC and the result is
// encrypted, letting the card verify that the response came from its issuer.
func EMVARPCMethod1(sk, arqc, arc []byte) ([]byte, error) {
	if len(arqc) != 8 || len(arc) != 2 {
		return nil, fmt.Errorf("ARQC must be 8 bytes and ARC 2 bytes")
	}
	x := append([]byte(nil), arqc...)
	x[0] ^= arc[0]
	x[1] ^= arc[1]
	return EncryptECB(sk, x)
}
