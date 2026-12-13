// Package crypto holds the pure cryptographic primitives used by the HSM
// simulator: DES/TDES and AES, the variant LMK key scheme, check values, MAC
// algorithms (including CMAC), PIN block formats, DUKPT, PIN verification and
// EMV.
//
// Key blocks (the 'S' format and TR-31/X9.143) are built here too.
//
// Everything here works on clear byte slices and has no knowledge of LMKs,
// host commands or error codes; the service layer decrypts keys, calls these
// functions and maps the returned errors to HSM response codes. The variant
// LMK commands are DES based (single DES, or two/three-key TDES in EDE mode);
// AES and CMAC are the foundation for key blocks and the AES commands.
package crypto

import (
	"crypto/cipher"
	"crypto/des"
	"crypto/rand"
	"errors"
	"fmt"
)

// BlockSize is the DES block size in bytes.
const BlockSize = 8

// ErrBlockAlignment is returned when data is not a multiple of the DES block size.
var ErrBlockAlignment = errors.New("data length is not a multiple of 8 bytes")

// NewCipher returns a DES or TDES block cipher for an 8, 16 or 24 byte key.
// Single-length keys get plain DES; double and triple-length keys get TDES
// EDE (encrypt K1, decrypt K2, encrypt K3).
func NewCipher(key []byte) (cipher.Block, error) {
	switch len(key) {
	case 8:
		return des.NewCipher(key)
	case 16:
		// Go only accepts 24-byte TDES keys, so a double-length key K1||K2 is
		// expanded to the equivalent two-key form K1||K2||K1.
		k := make([]byte, 0, 24)
		k = append(k, key...)
		k = append(k, key[:8]...)
		return des.NewTripleDESCipher(k)
	case 24:
		return des.NewTripleDESCipher(key)
	default:
		return nil, fmt.Errorf("invalid DES key length %d", len(key))
	}
}

// EncryptECB encrypts data in ECB mode with a DES/TDES key.
func EncryptECB(key, data []byte) ([]byte, error) {
	return ecb(key, data, true)
}

// DecryptECB decrypts data in ECB mode with a DES/TDES key.
func DecryptECB(key, data []byte) ([]byte, error) {
	return ecb(key, data, false)
}

// ecb is implemented by hand because the Go standard library deliberately
// offers no ECB mode; HSM key wrapping, PIN blocks and check values all need
// it. Each 8-byte block is processed independently.
func ecb(key, data []byte, encrypt bool) ([]byte, error) {
	if len(data)%BlockSize != 0 {
		return nil, ErrBlockAlignment
	}
	c, err := NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	for i := 0; i < len(data); i += BlockSize {
		if encrypt {
			c.Encrypt(out[i:i+BlockSize], data[i:i+BlockSize])
		} else {
			c.Decrypt(out[i:i+BlockSize], data[i:i+BlockSize])
		}
	}
	return out, nil
}

// EncryptCBC encrypts data in CBC mode. A nil iv means all zeros.
func EncryptCBC(key, iv, data []byte) ([]byte, error) {
	return cbc(key, iv, data, true)
}

// DecryptCBC decrypts data in CBC mode. A nil iv means all zeros.
func DecryptCBC(key, iv, data []byte) ([]byte, error) {
	return cbc(key, iv, data, false)
}

func cbc(key, iv, data []byte, encrypt bool) ([]byte, error) {
	if len(data)%BlockSize != 0 {
		return nil, ErrBlockAlignment
	}
	if iv == nil {
		iv = make([]byte, BlockSize)
	}
	if len(iv) != BlockSize {
		return nil, fmt.Errorf("invalid IV length %d", len(iv))
	}
	c, err := NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	if encrypt {
		cipher.NewCBCEncrypter(c, iv).CryptBlocks(out, data)
	} else {
		cipher.NewCBCDecrypter(c, iv).CryptBlocks(out, data)
	}
	return out, nil
}

// XOR returns a XOR b; the result has the length of the shorter input.
func XOR(a, b []byte) []byte {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[i] = a[i] ^ b[i]
	}
	return out
}

// IsOddParity reports whether every byte of key has odd parity.
// DES uses only the upper 7 bits of each key byte; the least significant bit
// is a parity bit, and by convention payment keys must have odd parity. The
// HSM rejects or corrects keys that break this rule.
func IsOddParity(key []byte) bool {
	for _, b := range key {
		if !oddParity(b) {
			return false
		}
	}
	return true
}

func oddParity(b byte) bool {
	n := 0
	for i := 0; i < 8; i++ {
		n += int(b>>i) & 1
	}
	return n%2 == 1
}

// FixParity returns a copy of key with every byte adjusted to odd parity
// by flipping its least significant bit when needed. Because DES ignores that
// bit, the fixed key encrypts exactly like the original one.
func FixParity(key []byte) []byte {
	out := make([]byte, len(key))
	for i, b := range key {
		if !oddParity(b) {
			b ^= 0x01
		}
		out[i] = b
	}
	return out
}

// randReader is swappable in tests.
var randReader = rand.Reader

// RandomKey generates a random odd-parity DES key of 8, 16 or 24 bytes.
// For double and triple-length keys the first two 8-byte parts are never
// identical, since K1 == K2 would collapse TDES to single DES. The third part
// of a triple-length key is not compared (a clash is astronomically unlikely).
func RandomKey(length int) ([]byte, error) {
	if length != 8 && length != 16 && length != 24 {
		return nil, fmt.Errorf("invalid key length %d", length)
	}
	for {
		k := make([]byte, length)
		if _, err := randReader.Read(k); err != nil {
			return nil, fmt.Errorf("random key generation failed: %w", err)
		}
		k = FixParity(k)
		if length >= 16 && string(k[:8]) == string(k[8:16]) {
			continue
		}
		return k, nil
	}
}

// RandomBytes returns n random bytes.
func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := randReader.Read(b); err != nil {
		return nil, fmt.Errorf("random generation failed: %w", err)
	}
	return b, nil
}
