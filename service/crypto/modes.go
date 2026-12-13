package crypto

import (
	"crypto/cipher"
	"errors"
	"fmt"
	"math/big"
)

// CipherMode selects how a block cipher processes data longer than one block.
type CipherMode int

// Supported modes. The CFB and OFB variants differ in their segment size: the
// number of bytes enciphered per cipher operation and fed back into the shift
// register (1 byte, or 8 bytes).
const (
	ModeECB CipherMode = iota
	ModeCBC
	ModeCFB8
	ModeCFB64
	ModeOFB8
	ModeOFB64
	ModeCTR
)

// ErrModeAlignment is returned when data does not fit the mode's segment or
// block size.
var ErrModeAlignment = errors.New("data length does not fit the cipher mode")

// ModeParams holds a mode and its inputs. IV is the initial vector, one block
// long (zeros if nil); it is ignored in ECB. In CTR mode the counter is the
// CtrBits-bit field of the IV that starts CtrOffset bits above its least
// significant bit; it increments once per block and wraps within the field,
// and the rest of the IV is a fixed nonce.
type ModeParams struct {
	Mode      CipherMode
	IV        []byte
	CtrOffset int
	CtrBits   int
}

// Crypt encrypts or decrypts data with c in the given mode. It returns the
// result and the IV that continues the chain in the next call: the last cipher
// block (CBC), the shift register (CFB, OFB), the next counter block (CTR), or
// nil (ECB). ECB and CBC need whole blocks and the 64-bit modes whole 8-byte
// segments; CFB8, OFB8 and CTR take any length.
func Crypt(c cipher.Block, p ModeParams, data []byte, encrypt bool) (out, next []byte, err error) {
	bs := c.BlockSize()
	iv := make([]byte, bs)
	if p.IV != nil {
		if len(p.IV) != bs {
			return nil, nil, fmt.Errorf("IV must be %d bytes, got %d", bs, len(p.IV))
		}
		copy(iv, p.IV)
	}
	switch p.Mode {
	case ModeECB, ModeCBC:
		if len(data)%bs != 0 {
			return nil, nil, ErrModeAlignment
		}
		out = make([]byte, len(data))
		if p.Mode == ModeECB {
			for i := 0; i < len(data); i += bs {
				if encrypt {
					c.Encrypt(out[i:i+bs], data[i:i+bs])
				} else {
					c.Decrypt(out[i:i+bs], data[i:i+bs])
				}
			}
			return out, nil, nil
		}
		if encrypt {
			cipher.NewCBCEncrypter(c, iv).CryptBlocks(out, data)
		} else {
			cipher.NewCBCDecrypter(c, iv).CryptBlocks(out, data)
		}
		if len(data) == 0 {
			return out, iv, nil
		}
		last := out
		if !encrypt {
			last = data
		}
		return out, append([]byte(nil), last[len(last)-bs:]...), nil
	case ModeCFB8, ModeOFB8:
		return feedback(c, iv, data, 1, p.Mode == ModeOFB8, encrypt)
	case ModeCFB64, ModeOFB64:
		if len(data)%8 != 0 {
			return nil, nil, ErrModeAlignment
		}
		return feedback(c, iv, data, 8, p.Mode == ModeOFB64, encrypt)
	case ModeCTR:
		return counter(c, iv, data, p.CtrOffset, p.CtrBits)
	}
	return nil, nil, fmt.Errorf("unsupported cipher mode %d", p.Mode)
}

// feedback runs CFB or OFB with a segment of s bytes. Each step enciphers the
// shift register and XORs the leftmost s bytes of the result with the next
// segment. The register then shifts left by s bytes and takes in the
// ciphertext segment (CFB) or the cipher output itself (OFB). OFB is a stream
// cipher, so encryption and decryption are the same operation.
func feedback(c cipher.Block, reg, data []byte, s int, ofb, encrypt bool) (out, next []byte, err error) {
	bs := c.BlockSize()
	out = make([]byte, len(data))
	o := make([]byte, bs)
	for i := 0; i < len(data); i += s {
		end := min(i+s, len(data))
		c.Encrypt(o, reg)
		copy(out[i:end], XOR(data[i:end], o))
		in := o[:end-i]
		if !ofb {
			in = out[i:end]
			if !encrypt {
				in = data[i:end]
			}
		}
		reg = append(append([]byte(nil), reg[len(in):]...), in...)
	}
	return out, reg, nil
}

// counter runs CTR mode: the keystream is the encryption of successive
// counter blocks. Only the counter field changes from block to block.
func counter(c cipher.Block, iv, data []byte, offset, bits int) (out, next []byte, err error) {
	bs := c.BlockSize()
	if bits < 8 || offset < 0 || offset+bits > bs*8 {
		return nil, nil, fmt.Errorf("invalid counter field: offset %d, length %d bits", offset, bits)
	}
	block := new(big.Int).SetBytes(iv)
	one := big.NewInt(1)
	field := new(big.Int).Lsh(new(big.Int).Sub(new(big.Int).Lsh(one, uint(bits)), one), uint(offset))
	step := new(big.Int).Lsh(one, uint(offset))

	out = make([]byte, len(data))
	cur := make([]byte, bs)
	o := make([]byte, bs)
	for i := 0; i < len(data); i += bs {
		block.FillBytes(cur)
		c.Encrypt(o, cur)
		end := min(i+bs, len(data))
		copy(out[i:end], XOR(data[i:end], o))
		// Add one to the counter field and drop any carry out of it.
		ctr := new(big.Int).And(block, field)
		ctr.Add(ctr, step).And(ctr, field)
		block.AndNot(block, field).Or(block, ctr)
	}
	block.FillBytes(cur)
	return out, cur, nil
}
