package service

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// LMKPairs is the number of key pairs in a Variant LMK.
const LMKPairs = 20

// LMKStore is an in-memory double-length Variant LMK.
//
// Each key type is protected by one LMK pair (KeyType.PairIndex) with an LMK
// variant byte XORed into its first byte (KeyType.Variant); that combination
// is the key-encrypting key. Key block LMKs are separate (see KeyBlockLMK).
type LMKStore struct {
	pairs      [LMKPairs][]byte
	checkValue string
}

// NewLMKStore builds an LMK from 20 pairs of 32 hex characters. checkValue is
// the value reported by NC; when empty a simulator-specific value derived from
// the LMK is used (the real HSM's algorithm is not public).
func NewLMKStore(pairs []string, checkValue string) (*LMKStore, error) {
	if len(pairs) != LMKPairs {
		return nil, fmt.Errorf("LMK must have %d pairs, got %d", LMKPairs, len(pairs))
	}
	s := &LMKStore{}
	for i, p := range pairs {
		b, err := hex.DecodeString(strings.ReplaceAll(p, " ", ""))
		if err != nil || len(b) != 16 {
			return nil, fmt.Errorf("LMK pair %d must be 32 hex characters", i)
		}
		s.pairs[i] = b
	}
	// NC returns the check value as a 16H field and callers log its first six
	// digits, so a configured value must be exactly 16 hex characters.
	if checkValue != "" {
		if _, err := hex.DecodeString(checkValue); err != nil || len(checkValue) != 16 {
			return nil, fmt.Errorf("LMK check value must be 16 hex characters, got %q", checkValue)
		}
		checkValue = strings.ToUpper(checkValue)
	}
	if checkValue == "" {
		// Any stable digest would do; SHA-256 just gives different LMKs
		// different values so a host can tell them apart.
		sum := sha256.New()
		for _, p := range s.pairs {
			sum.Write(p)
		}
		checkValue = strings.ToUpper(hex.EncodeToString(sum.Sum(nil))[:16])
	}
	s.checkValue = checkValue
	return s, nil
}

// kek derives the key-encrypting key for a key type: the selected LMK pair with
// the key type's LMK variant applied. The scheme's per-part variant (U/T) is
// applied later by crypto.EncryptUnderKEK.
func (s *LMKStore) kek(kt model.KeyType) ([]byte, error) {
	if kt.PairIndex < 0 || kt.PairIndex >= LMKPairs {
		return nil, fmt.Errorf("invalid LMK pair index %d", kt.PairIndex)
	}
	return crypto.ApplyPairVariant(s.pairs[kt.PairIndex], kt.Variant)
}

// Encrypt implements LMKProvider.
func (s *LMKStore) Encrypt(kt model.KeyType, clear []byte, scheme byte) ([]byte, error) {
	k, err := s.kek(kt)
	if err != nil {
		return nil, err
	}
	return crypto.EncryptUnderKEK(k, clear, scheme)
}

// Decrypt implements LMKProvider.
func (s *LMKStore) Decrypt(kt model.KeyType, enc []byte, scheme byte) ([]byte, error) {
	k, err := s.kek(kt)
	if err != nil {
		return nil, err
	}
	return crypto.DecryptUnderKEK(k, enc, scheme)
}

// EncryptData implements LMKProvider.
func (s *LMKStore) EncryptData(kt model.KeyType, data []byte) ([]byte, error) {
	k, err := s.kek(kt)
	if err != nil {
		return nil, err
	}
	return crypto.EncryptCBC(k, nil, data)
}

// DecryptData implements LMKProvider.
func (s *LMKStore) DecryptData(kt model.KeyType, data []byte) ([]byte, error) {
	k, err := s.kek(kt)
	if err != nil {
		return nil, err
	}
	return crypto.DecryptCBC(k, nil, data)
}

// MAC implements LMKProvider.
func (s *LMKStore) MAC(kt model.KeyType, data []byte) ([]byte, error) {
	k, err := s.kek(kt)
	if err != nil {
		return nil, err
	}
	padded, err := crypto.Pad(data, crypto.PadMethod1)
	if err != nil {
		return nil, err
	}
	return crypto.MACAlg3(k, nil, padded)
}

// CheckValue implements LMKProvider.
func (s *LMKStore) CheckValue() string { return s.checkValue }
