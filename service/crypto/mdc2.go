package crypto

import "crypto/des"

// MDC2 returns the 16-byte MDC-2 hash of data (the double-length DES-based
// hash function of ISO/IEC 10118-2), with the data zero padded to a whole
// number of 8-byte blocks.
func MDC2(data []byte) []byte {
	a := []byte{0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52}
	b := []byte{0x25, 0x25, 0x25, 0x25, 0x25, 0x25, 0x25, 0x25}
	m, _ := PadBlock(data, PadMethod1, BlockSize) // never fails, and never empty
	v, w := make([]byte, BlockSize), make([]byte, BlockSize)
	for i := 0; i < len(m); i += BlockSize {
		x := m[i : i+BlockSize]
		// The key of each half has its second and third bits forced to
		// 10 (A) and 01 (B), so the two halves never use the same key.
		a[0] = a[0]&0x9F | 0x40
		b[0] = b[0]&0x9F | 0x20
		ca, _ := des.NewCipher(a) //nolint:gosec // MDC-2 is built on single DES
		cb, _ := des.NewCipher(b) //nolint:gosec // as above
		ca.Encrypt(v, x)
		cb.Encrypt(w, x)
		for j := range x {
			v[j] ^= x[j]
			w[j] ^= x[j]
		}
		a = append(append(a[:0], v[:4]...), w[4:]...)
		b = append(append(b[:0], w[:4]...), v[4:]...)
	}
	return append(append([]byte{}, a...), b...)
}
