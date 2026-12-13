package crypto

import (
	"errors"
	"fmt"
)

// The variant LMK scheme stores working keys encrypted under one of the
// LMK pairs. Two independent XOR "variants" stop a key encrypted for one
// purpose from being usable for another:
//
//   - the pair variant (PairVariants) is XORed into byte 0 of the LMK pair and
//     separates different key types encrypted under the same pair;
//   - the key-scheme variant (doubleVariants/tripleVariants) is XORed into
//     byte 8 of the KEK, with a different value for each 8-byte part of a
//     double or triple-length key, so the halves cannot be swapped or
//     replaced individually.
//
// The X9.17 schemes (Z, X, Y) skip the per-part variant and simply ECB-encrypt
// the whole key.

// Key scheme tags.
const (
	SchemeZ byte = 'Z' // single-length, X9.17
	SchemeU byte = 'U' // double-length, variant scheme
	SchemeT byte = 'T' // triple-length, variant scheme
	SchemeX byte = 'X' // double-length, X9.17
	SchemeY byte = 'Y' // triple-length, X9.17
)

// LMK pair variants 1..9. Index 0 means no variant.
// Every value has an even number of set bits, so XORing it into an odd-parity
// key byte keeps that byte at odd parity.
var PairVariants = [10]byte{0x00, 0xA6, 0x5A, 0x6A, 0xDE, 0x2B, 0x50, 0x74, 0x9C, 0xFA}

// Key-scheme part variants. Element i is applied
// when encrypting part i of the key; note that they reuse the first values of
// the pair-variant table.
var (
	doubleVariants = []byte{0xA6, 0x5A}
	tripleVariants = []byte{0x6A, 0xDE, 0x2B}
)

// ComponentVariant is XORed into the first LMK byte when encrypting a key component.
// It keeps a stored component from decrypting as a usable key of any type.
const ComponentVariant byte = 0xFF

// ErrSchemeLength is returned when the key length does not match its scheme.
var ErrSchemeLength = errors.New("key length does not match key scheme")

// SchemeKeyLength returns the clear key length in bytes for a scheme.
func SchemeKeyLength(scheme byte) (int, error) {
	switch scheme {
	case SchemeZ:
		return 8, nil
	case SchemeU, SchemeX:
		return 16, nil
	case SchemeT, SchemeY:
		return 24, nil
	default:
		return 0, fmt.Errorf("unsupported key scheme %q", scheme)
	}
}

// DefaultScheme returns the natural variant scheme for a clear key length.
// Any length other than 16 or 24 is treated as single length (Z).
func DefaultScheme(keyLen int) byte {
	switch keyLen {
	case 16:
		return SchemeU
	case 24:
		return SchemeT
	default:
		return SchemeZ
	}
}

// EncryptUnderKEK encrypts a clear key under a key-encrypting key (an LMK pair
// with its pair variant already applied, or a ZMK/TMK) using the given scheme.
// For U/T the per-part variant is XORed into byte 8 of the KEK.
func EncryptUnderKEK(kek, clear []byte, scheme byte) ([]byte, error) {
	return underKEK(kek, clear, scheme, true)
}

// DecryptUnderKEK reverses EncryptUnderKEK.
func DecryptUnderKEK(kek, enc []byte, scheme byte) ([]byte, error) {
	return underKEK(kek, enc, scheme, false)
}

func underKEK(kek, in []byte, scheme byte, encrypt bool) ([]byte, error) {
	n, err := SchemeKeyLength(scheme)
	if err != nil {
		return nil, err
	}
	if len(in) != n {
		return nil, ErrSchemeLength
	}
	op := DecryptECB
	if encrypt {
		op = EncryptECB
	}
	var variants []byte
	switch scheme {
	case SchemeU:
		variants = doubleVariants
	case SchemeT:
		variants = tripleVariants
	default:
		return op(kek, in)
	}
	// The variant goes into byte 8, so the KEK must have a second part.
	if len(kek) < 16 {
		return nil, fmt.Errorf("variant scheme %q requires a double or triple length KEK", scheme)
	}
	out := make([]byte, 0, n)
	for i, v := range variants {
		// Each part gets its own copy of the KEK so variants never accumulate
		// and the caller's slice is left untouched.
		k := append([]byte(nil), kek...)
		k[8] ^= v
		part, err := op(k, in[i*8:(i+1)*8])
		if err != nil {
			return nil, err
		}
		out = append(out, part...)
	}
	return out, nil
}

// ApplyPairVariant returns a copy of an LMK pair with variant v (0..9) XORed into byte 0.
// The result is the KEK to pass to EncryptUnderKEK/DecryptUnderKEK. pair must
// be non-empty; callers pass the 16-byte LMK pair.
func ApplyPairVariant(pair []byte, v int) ([]byte, error) {
	if v < 0 || v >= len(PairVariants) {
		return nil, fmt.Errorf("invalid LMK variant %d", v)
	}
	k := append([]byte(nil), pair...)
	k[0] ^= PairVariants[v]
	return k, nil
}

// ApplyAtallaVariant modifies a ZMK with an Atalla variant: the variant value
// multiplied by 8 is XORed into the first byte of every 8-byte part. Variant 0
// leaves the key unchanged. This follows publicly described Atalla behaviour
// and should be checked against real Atalla peers before relying on it.
// Multiplying by 8 shifts the variant clear of bit 0, so the key's parity
// bits are not disturbed.
func ApplyAtallaVariant(zmk []byte, variant int) []byte {
	k := append([]byte(nil), zmk...)
	if variant == 0 {
		return k
	}
	for i := 0; i < len(k); i += 8 {
		k[i] ^= byte(variant * 8)
	}
	return k
}
