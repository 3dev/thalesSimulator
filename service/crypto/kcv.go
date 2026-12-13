package crypto

import (
	"encoding/hex"
	"strings"
)

// CheckValue encrypts a block of zeros with key and returns the result as
// upper-case hex truncated to digits characters (6 or 16).
// This is the standard key check value (KCV): it lets two parties confirm
// they hold the same key without revealing it. digits <= 0 or >= 16 returns
// the full 16 hex characters.
func CheckValue(key []byte, digits int) (string, error) {
	out, err := EncryptECB(key, make([]byte, BlockSize))
	if err != nil {
		return "", err
	}
	s := strings.ToUpper(hex.EncodeToString(out))
	if digits > 0 && digits < len(s) {
		s = s[:digits]
	}
	return s, nil
}
