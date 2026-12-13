package crypto

import (
	"crypto/cipher"
	"fmt"
)

// CMAC computes the cipher-based MAC of NIST SP 800-38B (also ISO/IEC 9797-1
// MAC algorithm 5) over msg with any 64- or 128-bit block cipher: AES, or
// DES/TDES from NewCipher. The full block-size tag is returned; callers
// truncate it.
//
// CMAC is CBC-MAC with a fix for variable-length messages: two subkeys K1
// and K2 are derived by "doubling" the encryption of a zero block in GF(2^n),
// and one of them is XORed into the last block. K1 is used when the last block
// is complete, K2 when it had to be padded with 0x80 then zeros. This makes
// the MAC of a message and of its padded form different, which plain CBC-MAC
// with padding does not guarantee.
func CMAC(c cipher.Block, msg []byte) ([]byte, error) {
	return CMACFrom(c, nil, msg)
}

// CMACFrom computes CMAC over msg starting from the chaining value iv instead
// of zeros (nil means zeros). It lets a long message be MACed in parts: the
// leading parts, block aligned, are run through CBC encryption, and the last
// cipher block is passed here as iv with the final part.
func CMACFrom(c cipher.Block, iv, msg []byte) ([]byte, error) {
	bs := c.BlockSize()
	if iv != nil && len(iv) != bs {
		return nil, fmt.Errorf("CMAC: IV must be %d bytes, got %d", bs, len(iv))
	}
	var rb byte
	switch bs {
	case 8:
		rb = 0x1B
	case 16:
		rb = 0x87
	default:
		return nil, fmt.Errorf("CMAC: unsupported block size %d", bs)
	}
	k1, k2 := cmacSubkeys(c, rb)

	n := (len(msg) + bs - 1) / bs
	complete := n > 0 && len(msg)%bs == 0
	if n == 0 {
		n = 1
	}
	last := make([]byte, bs)
	if complete {
		copy(last, msg[(n-1)*bs:])
		last = XOR(last, k1)
	} else {
		rest := msg[(n-1)*bs:]
		copy(last, rest)
		last[len(rest)] = 0x80
		last = XOR(last, k2)
	}

	x := make([]byte, bs)
	copy(x, iv)
	for i := 0; i < n-1; i++ {
		c.Encrypt(x, XOR(x, msg[i*bs:(i+1)*bs]))
	}
	c.Encrypt(x, XOR(x, last))
	return x, nil
}

// cmacSubkeys derives K1 and K2: L = E(K, 0), K1 = dbl(L), K2 = dbl(K1),
// where dbl is a left shift by one bit, XORed with the constant rb when the
// bit shifted out was set.
func cmacSubkeys(c cipher.Block, rb byte) (k1, k2 []byte) {
	l := make([]byte, c.BlockSize())
	c.Encrypt(l, l)
	k1 = cmacDouble(l, rb)
	k2 = cmacDouble(k1, rb)
	return k1, k2
}

func cmacDouble(in []byte, rb byte) []byte {
	out := make([]byte, len(in))
	carry := in[0] >> 7
	for i := 0; i < len(in)-1; i++ {
		out[i] = in[i]<<1 | in[i+1]>>7
	}
	out[len(in)-1] = in[len(in)-1] << 1
	if carry == 1 {
		out[len(in)-1] ^= rb
	}
	return out
}

// AESCMAC computes AES-CMAC over msg with a 16, 24 or 32 byte key.
func AESCMAC(key, msg []byte) ([]byte, error) {
	c, err := NewAESCipher(key)
	if err != nil {
		return nil, err
	}
	return CMAC(c, msg)
}

// TDESCMAC computes TDES-CMAC over msg with a 16 or 24 byte key. It is used
// by key blocks bound with TDES, which derive their keys with CMAC.
func TDESCMAC(key, msg []byte) ([]byte, error) {
	if len(key) != 16 && len(key) != 24 {
		return nil, fmt.Errorf("TDES CMAC needs a double or triple-length key, got %d bytes", len(key))
	}
	c, err := NewCipher(key)
	if err != nil {
		return nil, err
	}
	return CMAC(c, msg)
}
