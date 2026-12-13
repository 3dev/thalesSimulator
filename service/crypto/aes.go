package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// AESBlockSize is the AES block size in bytes.
const AESBlockSize = aes.BlockSize

// ErrAESBlockAlignment is returned when data is not a multiple of the AES
// block size.
var ErrAESBlockAlignment = errors.New("data length is not a multiple of 16 bytes")

// NewAESCipher returns an AES block cipher for a 16, 24 or 32 byte key
// (AES-128, AES-192 or AES-256).
func NewAESCipher(key []byte) (cipher.Block, error) {
	switch len(key) {
	case 16, 24, 32:
		return aes.NewCipher(key)
	}
	return nil, fmt.Errorf("invalid AES key length %d", len(key))
}

// AESEncryptECB encrypts data in ECB mode with an AES key.
func AESEncryptECB(key, data []byte) ([]byte, error) {
	return aesECB(key, data, true)
}

// AESDecryptECB decrypts data in ECB mode with an AES key.
func AESDecryptECB(key, data []byte) ([]byte, error) {
	return aesECB(key, data, false)
}

// aesECB processes each 16-byte block independently. As for DES, the Go
// standard library offers no ECB mode, but key wrapping, AES PIN blocks
// (ISO format 4) and check values need single-block operations.
func aesECB(key, data []byte, encrypt bool) ([]byte, error) {
	if len(data)%AESBlockSize != 0 {
		return nil, ErrAESBlockAlignment
	}
	c, err := NewAESCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	for i := 0; i < len(data); i += AESBlockSize {
		if encrypt {
			c.Encrypt(out[i:i+AESBlockSize], data[i:i+AESBlockSize])
		} else {
			c.Decrypt(out[i:i+AESBlockSize], data[i:i+AESBlockSize])
		}
	}
	return out, nil
}

// AESEncryptCBC encrypts data in CBC mode. A nil iv means all zeros.
func AESEncryptCBC(key, iv, data []byte) ([]byte, error) {
	return aesCBC(key, iv, data, true)
}

// AESDecryptCBC decrypts data in CBC mode. A nil iv means all zeros.
func AESDecryptCBC(key, iv, data []byte) ([]byte, error) {
	return aesCBC(key, iv, data, false)
}

func aesCBC(key, iv, data []byte, encrypt bool) ([]byte, error) {
	if len(data)%AESBlockSize != 0 {
		return nil, ErrAESBlockAlignment
	}
	if iv == nil {
		iv = make([]byte, AESBlockSize)
	}
	if len(iv) != AESBlockSize {
		return nil, fmt.Errorf("invalid AES IV length %d", len(iv))
	}
	c, err := NewAESCipher(key)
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

// RandomAESKey returns a random AES key of 16, 24 or 32 bytes. AES keys have
// no parity bits, so unlike RandomKey no parity is forced.
func RandomAESKey(length int) ([]byte, error) {
	switch length {
	case 16, 24, 32:
		return RandomBytes(length)
	}
	return nil, fmt.Errorf("invalid AES key length %d", length)
}

// AESCheckValue returns the check value of an AES key: the AES-CMAC of a
// 16-byte block of zeros, as upper-case hex truncated to digits characters
// (normally 6). Using CMAC rather than a plain encryption of zeros means the
// check value is not a ciphertext block an attacker could reuse.
// digits <= 0 or >= 32 returns the full 32 hex characters.
func AESCheckValue(key []byte, digits int) (string, error) {
	c, err := NewAESCipher(key)
	if err != nil {
		return "", err
	}
	mac, err := CMAC(c, make([]byte, AESBlockSize))
	if err != nil {
		return "", err
	}
	s := strings.ToUpper(hex.EncodeToString(mac))
	if digits > 0 && digits < len(s) {
		s = s[:digits]
	}
	return s, nil
}
