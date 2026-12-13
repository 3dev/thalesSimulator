package crypto

import (
	"encoding/binary"
	"fmt"
)

// Padding methods from ISO/IEC 9797-1.
const (
	PadNone    = 0 // data must already be block aligned
	PadMethod1 = 1 // zero padding (at least one block)
	PadMethod2 = 2 // 0x80 followed by zeros
	PadMethod3 = 3 // zeros, then the data length in bits prepended as a block
)

// Pad applies an ISO 9797-1 padding method and returns a new slice.
//
// Method 1 appends zeros only up to the next block boundary (aligned data is
// left as is), so it is ambiguous: the inputs AB and AB 00 produce the same
// MAC.
// Method 2 always appends a 0x80 marker byte (a single 1 bit) before the
// zeros, even to aligned data, which makes the padding removable and the MAC
// unambiguous. Empty input becomes one zero block under method 1 and is
// rejected under PadNone.
func Pad(data []byte, method int) ([]byte, error) {
	return PadBlock(data, method, BlockSize)
}

// PadBlock is Pad for a cipher with a block size of bs bytes: 8 for DES, 16
// for AES. Under method 3 the length block is bs bytes, the bit length right
// aligned.
func PadBlock(data []byte, method, bs int) ([]byte, error) {
	out := append([]byte(nil), data...)
	switch method {
	case PadNone:
		if len(out)%bs != 0 || len(out) == 0 {
			return nil, ErrBlockAlignment
		}
	case PadMethod1:
		if len(out) == 0 {
			out = make([]byte, bs)
		}
		for len(out)%bs != 0 {
			out = append(out, 0)
		}
	case PadMethod2:
		out = append(out, 0x80)
		for len(out)%bs != 0 {
			out = append(out, 0)
		}
	case PadMethod3:
		// The length block holds the unpadded data length in bits, big
		// endian; the data itself is zero padded only up to a whole block.
		for len(out)%bs != 0 {
			out = append(out, 0)
		}
		lb := make([]byte, bs)
		binary.BigEndian.PutUint64(lb[bs-8:], uint64(len(data))*8)
		out = append(lb, out...)
	default:
		return nil, fmt.Errorf("unsupported padding method %d", method)
	}
	return out, nil
}

// CBCChain runs CBC encryption over block-aligned data and returns the last
// cipher block (the chaining value). A nil iv means zeros.
// Exposed separately so that multi-block MAC commands can feed the chaining
// value of one message part in as the iv of the next.
func CBCChain(key, iv, data []byte) ([]byte, error) {
	out, err := EncryptCBC(key, iv, data)
	if err != nil {
		return nil, err
	}
	return out[len(out)-BlockSize:], nil
}

// MACAlg1 computes ISO 9797-1 MAC algorithm 1 (full CBC-MAC with the whole
// key) over already padded data, starting from iv.
func MACAlg1(key, iv, padded []byte) ([]byte, error) {
	return CBCChain(key, iv, padded)
}

// MACAlg3 computes ISO 9797-1 MAC algorithm 3 (ANSI X9.19 retail MAC): single
// DES CBC with the left key half and a final TDES step with the whole key.
// The key must be 16 bytes.
//
// Running the chain with single DES and only finishing with TDES makes long
// messages much cheaper than full TDES CBC, while the final step still gives
// the result double-length key strength against brute force.
func MACAlg3(key, iv, padded []byte) ([]byte, error) {
	if len(key) != 16 {
		return nil, fmt.Errorf("MAC algorithm 3 requires a double-length key, got %d bytes", len(key))
	}
	h, err := CBCChain(key[:8], iv, padded)
	if err != nil {
		return nil, err
	}
	return FinalizeAlg3(key, h)
}

// FinalizeAlg3 applies the X9.19 output transformation to a single-DES chain value:
// decrypt with the right half, encrypt with the left half. Combined with the
// last single-DES encryption of the chain this amounts to one TDES EDE
// encryption of the final block. key must be at least 16 bytes (it is sliced
// without a length check); callers validate it first.
func FinalizeAlg3(key, chain []byte) ([]byte, error) {
	d, err := DecryptECB(key[8:16], chain)
	if err != nil {
		return nil, err
	}
	return EncryptECB(key[:8], d)
}

// X99MAC computes the ANSI X9.9 MAC (single DES CBC-MAC with zero padding) for
// single-length keys and the X9.19 retail MAC for double-length keys.
// A triple-length key falls through to full TDES CBC-MAC (algorithm 1).
// The full 8-byte MAC is returned; truncation is left to the caller.
func X99MAC(key, data []byte) ([]byte, error) {
	p, err := Pad(data, PadMethod1)
	if err != nil {
		return nil, err
	}
	if len(key) == 16 {
		return MACAlg3(key, nil, p)
	}
	return MACAlg1(key, nil, p)
}
