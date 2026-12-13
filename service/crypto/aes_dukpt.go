package crypto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
)

// AES DUKPT (ANSI X9.24-3).
//
// Like TDES DUKPT, each transaction gets its own key, derived from a Base
// Derivation Key (BDK) and the Key Serial Number (KSN) the terminal sends. The
// AES variant replaces the TDES bit-twiddling with one NIST SP 800-108
// counter-mode KDF (AES-ECB as the PRF), applied in three stages:
//
//  1. Initial key: derive(BDK, usage 8001, Initial Key ID). It is loaded into
//     the terminal.
//  2. Transaction key: starting from the initial key, one derivation per set
//     bit of the 32-bit transaction counter, from the most significant bit
//     down. Each step uses usage 8000 and the counter value built so far.
//  3. Working key: derive(transaction key, usage, data) for the PIN, MAC or
//     data key, of any type no stronger than the BDK.
//
// The KSN is 12 bytes: the 8-byte Initial Key ID (a 4-byte BDK ID and a
// 4-byte derivation ID), then the 4-byte transaction counter.

// AES DUKPT key usage indicators.
const (
	DukptUsagePIN         uint16 = 0x1000
	DukptUsageMACGenerate uint16 = 0x2000
	DukptUsageMACVerify   uint16 = 0x2001
	DukptUsageMACBoth     uint16 = 0x2002
	DukptUsageDataEncrypt uint16 = 0x3000
	DukptUsageDataDecrypt uint16 = 0x3001
	DukptUsageDataBoth    uint16 = 0x3002
	dukptUsageDerivation  uint16 = 0x8000
	dukptUsageInitialKey  uint16 = 0x8001
)

// AES DUKPT key type (algorithm) indicators.
const (
	DukptKey2TDEA  uint16 = 0x0000
	DukptKey3TDEA  uint16 = 0x0001
	DukptKeyAES128 uint16 = 0x0002
	DukptKeyAES192 uint16 = 0x0003
	DukptKeyAES256 uint16 = 0x0004
)

// AESDukptKSNLen is the length in bytes of an AES DUKPT KSN.
const AESDukptKSNLen = 12

// aesDukptMaxCounterBits is the most set bits a transaction counter may have.
// A terminal skips counters with more, so a KSN carrying one is invalid.
const aesDukptMaxCounterBits = 16

// ErrDukptKSN reports a KSN that is malformed or whose counter is not valid.
var ErrDukptKSN = errors.New("invalid AES DUKPT key serial number")

// dukptKeyBits returns the length in bits of a key type, or 0 if unknown.
func dukptKeyBits(keyType uint16) int {
	switch keyType {
	case DukptKey2TDEA, DukptKeyAES128:
		return 128
	case DukptKey3TDEA, DukptKeyAES192:
		return 192
	case DukptKeyAES256:
		return 256
	}
	return 0
}

// AESDukptKeyType returns the AES key type of a 16, 24 or 32-byte key.
func AESDukptKeyType(key []byte) (uint16, error) {
	switch len(key) {
	case 16:
		return DukptKeyAES128, nil
	case 24:
		return DukptKeyAES192, nil
	case 32:
		return DukptKeyAES256, nil
	}
	return 0, fmt.Errorf("AES DUKPT: unsupported key length %d bytes", len(key))
}

// aesDukptDerive runs the KDF: as many AES encryptions of the 16-byte
// derivation data as the output needs, with the block counter in byte 1
// counting from 1. The data is: version 01, block counter, usage (2 bytes),
// key type (2 bytes), output length in bits (2 bytes), then 8 bytes of KSN
// data.
func aesDukptDerive(key []byte, usage, keyType uint16, ksnData []byte) ([]byte, error) {
	n := dukptKeyBits(keyType)
	if n == 0 {
		return nil, fmt.Errorf("AES DUKPT: unknown key type %04X", keyType)
	}
	c, err := NewAESCipher(key)
	if err != nil {
		return nil, err
	}
	data := make([]byte, 16)
	data[0] = 0x01
	binary.BigEndian.PutUint16(data[2:], usage)
	binary.BigEndian.PutUint16(data[4:], keyType)
	binary.BigEndian.PutUint16(data[6:], uint16(n))
	copy(data[8:], ksnData)
	out := make([]byte, 0, 32)
	block := make([]byte, 16)
	for i := 1; len(out)*8 < n; i++ {
		data[1] = byte(i)
		c.Encrypt(block, data)
		out = append(out, block...)
	}
	return out[:n/8], nil
}

// AESDukptInitialKey derives the initial key loaded into a terminal from the
// BDK and the 8-byte Initial Key ID. The initial key has the BDK's type.
func AESDukptInitialKey(bdk, initialKeyID []byte) ([]byte, error) {
	kt, err := AESDukptKeyType(bdk)
	if err != nil {
		return nil, err
	}
	if len(initialKeyID) != 8 {
		return nil, fmt.Errorf("%w: initial key ID must be 8 bytes", ErrDukptKSN)
	}
	return aesDukptDerive(bdk, dukptUsageInitialKey, kt, initialKeyID)
}

// AESDukptTransactionKey derives the transaction key for a 12-byte KSN. It
// returns ErrDukptKSN for a KSN of the wrong length, a zero counter, or a
// counter with more than 16 bits set, which a terminal never uses.
func AESDukptTransactionKey(bdk, ksn []byte) ([]byte, error) {
	if len(ksn) != AESDukptKSNLen {
		return nil, fmt.Errorf("%w: need %d bytes, got %d", ErrDukptKSN, AESDukptKSNLen, len(ksn))
	}
	counter := binary.BigEndian.Uint32(ksn[8:])
	if counter == 0 || bits.OnesCount32(counter) > aesDukptMaxCounterBits {
		return nil, fmt.Errorf("%w: transaction counter %08X", ErrDukptKSN, counter)
	}
	kt, err := AESDukptKeyType(bdk)
	if err != nil {
		return nil, err
	}
	key, err := AESDukptInitialKey(bdk, ksn[:8])
	if err != nil {
		return nil, err
	}
	data := make([]byte, 8)
	copy(data, ksn[4:8])
	var working uint32
	for mask := uint32(1) << 31; mask != 0; mask >>= 1 {
		if counter&mask == 0 {
			continue
		}
		working |= mask
		binary.BigEndian.PutUint32(data[4:], working)
		if key, err = aesDukptDerive(key, dukptUsageDerivation, kt, data); err != nil {
			return nil, err
		}
	}
	return key, nil
}

// AESDukptWorkingKey derives a working key of the given usage and type for a
// KSN. The working key may not be longer than the BDK.
func AESDukptWorkingKey(bdk, ksn []byte, usage, keyType uint16) ([]byte, error) {
	if dukptKeyBits(keyType) > len(bdk)*8 {
		return nil, fmt.Errorf("AES DUKPT: key type %04X is stronger than the BDK", keyType)
	}
	tk, err := AESDukptTransactionKey(bdk, ksn)
	if err != nil {
		return nil, err
	}
	return aesDukptDerive(tk, usage, keyType, ksn[4:])
}
