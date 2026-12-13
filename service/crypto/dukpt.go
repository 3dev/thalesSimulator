package crypto

import (
	"encoding/hex"
	"fmt"
)

// DUKPT (Derived Unique Key Per Transaction, ANSI X9.24-1) lets a terminal use
// a fresh key for every transaction while the host only stores one Base
// Derivation Key (BDK). The 10-byte Key Serial Number (KSN) sent with each
// transaction identifies the device (upper 59 bits) and carries a 21-bit
// transaction counter (lowest 21 bits). The host re-derives the terminal's
// key from BDK + KSN:
//
//	BDK --(KSN, counter cleared)--> IPEK --(one step per set counter bit)--> transaction key
//
// and then XORs in a usage mask to get the PIN, MAC or data key.
//
// The masks below are fixed constants from the standard:
//   - dukptKeyMask derives the second half of a double-length key from the
//     first, inside both the IPEK derivation and the key generation step;
//   - the PIN/MAC/data masks flip one byte in each half of the transaction
//     key, so the three usages always get different keys.
var (
	dukptKeyMask  = mustHex("C0C0C0C000000000C0C0C0C000000000")
	dukptPinMask  = mustHex("00000000000000FF00000000000000FF")
	dukptMacMask  = mustHex("000000000000FF00000000000000FF00")
	dukptDataMask = mustHex("0000000000FF00000000000000FF0000")
)

// mustHex decodes a compile-time hex constant and panics on a typo, so a bad
// mask fails at package initialisation instead of producing wrong keys.
func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// DukptIPEK derives the ANSI X9.24-1 TDES initial key from a double-length BDK
// and a 10-byte key serial number.
//
// The left half is TDES(BDK, KSN') and the right half TDES(BDK XOR
// C0C0C0C000000000C0C0C0C000000000, KSN'), where KSN' is the leftmost 8 KSN
// bytes with the counter bits cleared. The IPEK is the key originally injected
// into the terminal, so it depends only on the device part of the KSN.
func DukptIPEK(bdk, ksn []byte) ([]byte, error) {
	if len(bdk) != 16 {
		return nil, fmt.Errorf("DUKPT BDK must be 16 bytes, got %d", len(bdk))
	}
	if len(ksn) != 10 {
		return nil, fmt.Errorf("KSN must be 10 bytes, got %d", len(ksn))
	}
	// The 21-bit counter occupies the low 5 bits of byte 7 plus bytes 8-9.
	// Bytes 8-9 are outside the first 8 bytes already; masking byte 7 with
	// 0xE0 clears the remaining 5 counter bits.
	reg := append([]byte(nil), ksn[:8]...)
	reg[7] &= 0xE0
	left, err := EncryptECB(bdk, reg)
	if err != nil {
		return nil, err
	}
	right, err := EncryptECB(XOR(bdk, dukptKeyMask), reg)
	if err != nil {
		return nil, err
	}
	return append(left, right...), nil
}

// DukptSessionKey derives the current transaction key for ksn from the BDK.
//
// This is the host-side shortcut of X9.24: instead of replaying every
// transaction, start from the IPEK and walk the counter's set bits from the
// most significant down. For each set bit, that bit is added to a register
// holding the rightmost 8 KSN bytes (counter initially cleared) and the key
// is replaced by NRKGP(key, register). At most 21 steps are needed; the
// terminal reaches the same key through its own future-key table.
func DukptSessionKey(bdk, ksn []byte) ([]byte, error) {
	key, err := DukptIPEK(bdk, ksn)
	if err != nil {
		return nil, err
	}
	base := append([]byte(nil), ksn[2:]...) // rightmost 8 bytes
	// In the rightmost 8 bytes the counter sits in the low 5 bits of byte 5
	// plus bytes 6-7. Extract it, then clear it so bits can be added back one
	// at a time.
	counter := uint32(base[5]&0x1F)<<16 | uint32(base[6])<<8 | uint32(base[7])
	base[5] &= 0xE0
	base[6], base[7] = 0, 0
	for bit := uint32(1 << 20); bit > 0; bit >>= 1 {
		if counter&bit == 0 {
			continue
		}
		base[5] |= byte(bit >> 16)
		base[6] |= byte(bit >> 8)
		base[7] |= byte(bit)
		if key, err = dukptNRKGP(key, base); err != nil {
			return nil, err
		}
	}
	return key, nil
}

// dukptNRKGP is the X9.24 non-reversible key generation process.
// For a double-length key it computes each new half as
// DES(left, reg XOR right) XOR right: once with the key itself (new right
// half) and once with the key XOR C0C0C0C0... (new left half). The outer XOR
// makes the step one-way, so a compromised transaction key does not reveal
// earlier keys.
func dukptNRKGP(key, reg []byte) ([]byte, error) {
	half := func(k []byte) ([]byte, error) {
		msg := XOR(reg, k[8:])
		e, err := EncryptECB(k[:8], msg)
		if err != nil {
			return nil, err
		}
		return XOR(e, k[8:]), nil
	}
	right, err := half(key)
	if err != nil {
		return nil, err
	}
	left, err := half(XOR(key, dukptKeyMask))
	if err != nil {
		return nil, err
	}
	return append(left, right...), nil
}

// DukptPinKey returns the PIN encryption variant of the transaction key.
func DukptPinKey(bdk, ksn []byte) ([]byte, error) {
	return dukptVariant(bdk, ksn, dukptPinMask)
}

// DukptMacKey returns the MAC (request) variant of the transaction key.
func DukptMacKey(bdk, ksn []byte) ([]byte, error) {
	return dukptVariant(bdk, ksn, dukptMacMask)
}

// DukptDataKey returns the data encryption (request) variant of the transaction key.
func DukptDataKey(bdk, ksn []byte) ([]byte, error) {
	k, err := dukptVariant(bdk, ksn, dukptDataMask)
	if err != nil {
		return nil, err
	}
	// X9.24 data key: encrypt each half under the variant key itself.
	// Unlike the PIN and MAC keys, the data key is not just a masked
	// transaction key; this extra one-way step is part of the standard's
	// data-encryption variant.
	l, err := EncryptECB(k, k[:8])
	if err != nil {
		return nil, err
	}
	r, err := EncryptECB(k, k[8:])
	if err != nil {
		return nil, err
	}
	return append(l, r...), nil
}

// dukptVariant derives the transaction key and XORs in a usage mask.
func dukptVariant(bdk, ksn, mask []byte) ([]byte, error) {
	k, err := DukptSessionKey(bdk, ksn)
	if err != nil {
		return nil, err
	}
	return XOR(k, mask), nil
}

// DukptPinKeySingle derives the PIN key of the original single-DES DUKPT
// method (CI command): the initial key is the left half of the TDES
// initial key and the non-reversible key generation uses single DES.
// The counter walk is the same as in DukptSessionKey, with the one-way step
// DES(key, reg XOR key) XOR key; the result is single length (8 bytes) and
// the PIN mask is applied to that one half.
func DukptPinKeySingle(bdk, ksn []byte) ([]byte, error) {
	ipek, err := DukptIPEK(bdk, ksn)
	if err != nil {
		return nil, err
	}
	key := ipek[:8]
	base := append([]byte(nil), ksn[2:]...)
	counter := uint32(base[5]&0x1F)<<16 | uint32(base[6])<<8 | uint32(base[7])
	base[5] &= 0xE0
	base[6], base[7] = 0, 0
	for bit := uint32(1 << 20); bit > 0; bit >>= 1 {
		if counter&bit == 0 {
			continue
		}
		base[5] |= byte(bit >> 16)
		base[6] |= byte(bit >> 8)
		base[7] |= byte(bit)
		e, err := EncryptECB(key, XOR(base, key))
		if err != nil {
			return nil, err
		}
		key = XOR(e, key)
	}
	return XOR(key, dukptPinMask[:8]), nil
}
