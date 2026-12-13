package crypto

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Key block formats, named by the key scheme tag that precedes them in a
// host command: 'S' for the proprietary key block used under a key block
// LMK (and for export in the same format), 'R' for ANSI X9.143 / TR-31.
const (
	KeyBlockThales byte = 'S'
	KeyBlockTR31   byte = 'R'
)

// Thales key block versions (header byte 0).
const (
	KeyBlockVersionDES byte = '0' // 3DES protection key, XOR variants
	KeyBlockVersionAES byte = '1' // AES protection key, CMAC-derived keys
)

// KeyBlockHeaderLen is the length of the fixed key block header.
const KeyBlockHeaderLen = 16

// Key block errors. The service layer maps each to an HSM error code.
var (
	ErrKeyBlockFormat        = errors.New("key block format error")
	ErrKeyBlockVersion       = errors.New("unsupported key block version")
	ErrKeyBlockMAC           = errors.New("key block authentication failure")
	ErrKeyBlockKBPK          = errors.New("invalid key block protection key")
	ErrOptionalBlock         = errors.New("optional block error")
	ErrRepeatedOptionalBlock = errors.New("repeated optional block")
)

// OptionalBlock is one optional header block: a 2-character identifier and
// its data. The length field is computed when the header is encoded.
type OptionalBlock struct {
	ID   string
	Data string
}

// KeyBlockHeader is the clear part of a key block.
//
// The fixed header is 16 characters: version (1), total length (4), key
// usage (2), algorithm (1), mode of use (1), key version number (2),
// exportability (1), number of optional blocks (2) and two final characters
// that hold the LMK identifier in a Thales key block and are reserved ("00")
// in a TR-31 block. Optional blocks follow the fixed header.
type KeyBlockHeader struct {
	Version       byte
	Usage         string
	Algorithm     byte
	ModeOfUse     byte
	KeyVersion    string
	Exportability byte
	Reserved      string
	Optional      []OptionalBlock
}

// Block returns the data of the optional block with the given identifier.
func (h KeyBlockHeader) Block(id string) (string, bool) {
	for _, b := range h.Optional {
		if b.ID == id {
			return b.Data, true
		}
	}
	return "", false
}

// WithBlock returns a copy of h with optional block id set to data, replacing
// an existing block with that identifier or adding one before any padding
// block. The padding block itself is dropped: wrapping adds a new one if the
// optional blocks need it.
func (h KeyBlockHeader) WithBlock(id, data string) KeyBlockHeader {
	out := h
	out.Optional = nil
	found := false
	for _, b := range h.Optional {
		switch b.ID {
		case "PB":
			continue
		case id:
			b.Data, found = data, true
		}
		out.Optional = append(out.Optional, b)
	}
	if !found {
		out.Optional = append(out.Optional, OptionalBlock{ID: id, Data: data})
	}
	return out
}

// kbMethod describes how one key block version is protected.
type kbMethod struct {
	blockSize int
	macLen    int
	// keys derives the encryption and authentication keys from the KBPK.
	keys func(kbpk []byte) (enc, auth []byte, err error)
	// cbc encrypts or decrypts the key data.
	cbc func(key, iv, data []byte, encrypt bool) ([]byte, error)
	// mac authenticates data with the authentication key.
	mac func(key, data []byte) ([]byte, error)
	// bound is true for the key derivation binding method (TR-31 B and D):
	// the MAC is computed over the header and the clear key data, and is
	// then used as the CBC IV. Otherwise the key data is encrypted with the
	// header as IV and the MAC covers the header and the ciphertext.
	bound bool
}

// methodFor returns the protection method of a key block version and checks
// that the KBPK suits it.
func methodFor(format, version byte, kbpk []byte) (kbMethod, error) {
	desKey := len(kbpk) == 16 || len(kbpk) == 24
	aesKey := len(kbpk) == 16 || len(kbpk) == 24 || len(kbpk) == 32
	variant := kbMethod{blockSize: BlockSize, macLen: 4, keys: variantKeys, cbc: cbc, mac: cbcMAC}
	switch {
	case format == KeyBlockThales && version == KeyBlockVersionDES,
		format == KeyBlockTR31 && (version == 'A' || version == 'C'):
		if !desKey {
			return kbMethod{}, fmt.Errorf("%w: version %c needs a double or triple-length DES key", ErrKeyBlockKBPK, version)
		}
		// TR-31 versions A and C use the same key variant binding method
		// as the 3DES Thales key block.
		return variant, nil
	case format == KeyBlockTR31 && version == 'B':
		if !desKey {
			return kbMethod{}, fmt.Errorf("%w: version B needs a double or triple-length DES key", ErrKeyBlockKBPK)
		}
		return kbMethod{blockSize: BlockSize, macLen: 8, keys: tdesDerivedKeys, cbc: cbc, mac: TDESCMAC, bound: true}, nil
	case format == KeyBlockThales && version == KeyBlockVersionAES,
		format == KeyBlockTR31 && version == 'D':
		if !aesKey {
			return kbMethod{}, fmt.Errorf("%w: version %c needs an AES key", ErrKeyBlockKBPK, version)
		}
		m := kbMethod{blockSize: AESBlockSize, macLen: 8, keys: aesDerivedKeys, cbc: aesCBC, mac: AESCMAC}
		if format == KeyBlockTR31 {
			m.macLen, m.bound = 16, true
		}
		return m, nil
	}
	return kbMethod{}, fmt.Errorf("%w: %c", ErrKeyBlockVersion, version)
}

// variantKeys derives the encryption and authentication keys by XORing
// every byte of the KBPK with 0x45 and 0x4D respectively.
func variantKeys(kbpk []byte) (enc, auth []byte, err error) {
	enc, auth = make([]byte, len(kbpk)), make([]byte, len(kbpk))
	for i, b := range kbpk {
		enc[i], auth[i] = b^0x45, b^0x4D
	}
	return enc, auth, nil
}

// cbcMAC is the 3DES CBC-MAC with a zero IV over block-aligned data.
func cbcMAC(key, data []byte) ([]byte, error) {
	chain, err := CBCChain(key, nil, data)
	if err != nil {
		return nil, err
	}
	return chain[len(chain)-BlockSize:], nil
}

// tdesDerivedKeys derives the TR-31 version B keys with TDES-CMAC.
func tdesDerivedKeys(kbpk []byte) (enc, auth []byte, err error) {
	c, err := NewCipher(kbpk)
	if err != nil {
		return nil, nil, err
	}
	alg, bits := uint16(0x0000), uint16(128)
	if len(kbpk) == 24 {
		alg, bits = 0x0001, 192
	}
	return derivePair(c, alg, bits)
}

// aesDerivedKeys derives the AES key block keys with AES-CMAC.
func aesDerivedKeys(kbpk []byte) (enc, auth []byte, err error) {
	c, err := NewAESCipher(kbpk)
	if err != nil {
		return nil, nil, err
	}
	alg := map[int]uint16{16: 0x0002, 24: 0x0003, 32: 0x0004}[len(kbpk)]
	return derivePair(c, alg, uint16(len(kbpk)*8))
}

// derivePair derives the encryption (usage 0000) and authentication (usage
// 0001) keys, each as long as the KBPK.
func derivePair(c cipher.Block, alg, bits uint16) (enc, auth []byte, err error) {
	if enc, err = deriveKey(c, 0x0000, alg, bits); err != nil {
		return nil, nil, err
	}
	auth, err = deriveKey(c, 0x0001, alg, bits)
	return enc, auth, err
}

// deriveKey runs the CMAC counter-mode KDF: block i is
// CMAC(KBPK, i || usage || 0x00 || algorithm || length in bits), and the
// blocks are concatenated and truncated to the key length.
func deriveKey(c cipher.Block, usage, alg, bits uint16) ([]byte, error) {
	n := int(bits) / 8
	var out []byte
	for i := byte(1); len(out) < n; i++ {
		data := []byte{i, 0, 0, 0, 0, 0, 0, 0}
		binary.BigEndian.PutUint16(data[1:], usage)
		binary.BigEndian.PutUint16(data[4:], alg)
		binary.BigEndian.PutUint16(data[6:], bits)
		m, err := CMAC(c, data)
		if err != nil {
			return nil, err
		}
		out = append(out, m...)
	}
	return out[:n], nil
}

// encodeHeader writes the header text, including the optional blocks.
func encodeHeader(h KeyBlockHeader, total int, opts string) string {
	return fmt.Sprintf("%c%04d%s%c%c%s%c%02d%s%s", h.Version, total, h.Usage, h.Algorithm,
		h.ModeOfUse, h.KeyVersion, h.Exportability, len(h.Optional), h.Reserved, opts)
}

// encodeOptional encodes the optional blocks, adding a padding block 'PB'
// when needed to make their total length a multiple of blockSize. Any
// padding block already in the header is dropped first, so a header taken
// from one key block can be rewrapped under a key with another block size.
// It rejects a repeated identifier and data that is not printable.
func encodeOptional(h *KeyBlockHeader, blockSize int, pad func(int) (string, error)) (string, error) {
	var sb strings.Builder
	seen := map[string]bool{}
	var kept []OptionalBlock
	for _, b := range h.Optional {
		if b.ID == "PB" {
			continue
		}
		if len(b.ID) != 2 || !printable(b.ID) || !printable(b.Data) {
			return "", fmt.Errorf("%w: invalid block %q", ErrOptionalBlock, b.ID)
		}
		if seen[b.ID] {
			return "", fmt.Errorf("%w: %s", ErrRepeatedOptionalBlock, b.ID)
		}
		seen[b.ID] = true
		kept = append(kept, b)
		n := len(b.Data) + 4
		switch {
		case n <= 0xFF:
			fmt.Fprintf(&sb, "%s%02X%s", b.ID, n, b.Data)
		case n+6 <= 0xFFFF:
			// Extended length: "00", the size of the length in bytes ("02"),
			// then the length as 4H, counting the 10-character prefix.
			fmt.Fprintf(&sb, "%s0002%04X%s", b.ID, n+6, b.Data)
		default:
			return "", fmt.Errorf("%w: block %s too long", ErrOptionalBlock, b.ID)
		}
	}
	h.Optional = kept
	if r := (KeyBlockHeaderLen + sb.Len()) % blockSize; r != 0 {
		n := blockSize - r
		if n < 4 {
			n += blockSize
		}
		data, err := pad(n - 4)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&sb, "PB%02X%s", n, data)
		h.Optional = append(h.Optional, OptionalBlock{ID: "PB", Data: data})
	}
	if len(h.Optional) > 99 {
		return "", fmt.Errorf("%w: more than 99 blocks", ErrOptionalBlock)
	}
	return sb.String(), nil
}

// parseOptional decodes n optional blocks from the start of s and returns
// them with the number of characters they use.
func parseOptional(s string, n int) ([]OptionalBlock, int, error) {
	var out []OptionalBlock
	pos := 0
	seen := map[string]bool{}
	for i := 0; i < n; i++ {
		if len(s)-pos < 4 {
			return nil, 0, fmt.Errorf("%w: block %d truncated", ErrOptionalBlock, i+1)
		}
		id := s[pos : pos+2]
		l, err := strconv.ParseUint(s[pos+2:pos+4], 16, 8)
		if err != nil {
			return nil, 0, fmt.Errorf("%w: bad length for %s", ErrOptionalBlock, id)
		}
		head := 4
		if l == 0 {
			// Extended length: 2H size of the length in bytes, then the
			// length in that many bytes of hex.
			if len(s)-pos < 6 {
				return nil, 0, fmt.Errorf("%w: block %s truncated", ErrOptionalBlock, id)
			}
			ll, err := strconv.ParseUint(s[pos+4:pos+6], 16, 8)
			ll *= 2
			if err != nil || ll == 0 || ll > 8 || len(s)-pos < 6+int(ll) {
				return nil, 0, fmt.Errorf("%w: bad extended length for %s", ErrOptionalBlock, id)
			}
			if l, err = strconv.ParseUint(s[pos+6:pos+6+int(ll)], 16, 32); err != nil {
				return nil, 0, fmt.Errorf("%w: bad extended length for %s", ErrOptionalBlock, id)
			}
			head = 6 + int(ll)
		}
		if int(l) < head || len(s)-pos < int(l) {
			return nil, 0, fmt.Errorf("%w: bad length for %s", ErrOptionalBlock, id)
		}
		if seen[id] {
			return nil, 0, fmt.Errorf("%w: %s", ErrRepeatedOptionalBlock, id)
		}
		seen[id] = true
		out = append(out, OptionalBlock{ID: id, Data: s[pos+head : pos+int(l)]})
		pos += int(l)
	}
	return out, pos, nil
}

// printable reports whether s holds only printable ASCII characters.
func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7E {
			return false
		}
	}
	return true
}

// WrapKeyBlock builds a key block protecting key under kbpk. The header's
// Version selects the protection method within the format; the length,
// optional block count and any padding block are filled in. The result is
// the key block text without the format tag. Padding is random.
func WrapKeyBlock(format byte, kbpk []byte, h KeyBlockHeader, key []byte) (string, error) {
	return wrapKeyBlock(format, kbpk, h, key, RandomBytes, randomPrintable)
}

// wrapKeyBlock is WrapKeyBlock with the padding sources injected for tests.
func wrapKeyBlock(format byte, kbpk []byte, h KeyBlockHeader, key []byte,
	randBytes func(int) ([]byte, error), randText func(int) (string, error)) (string, error) {
	m, err := methodFor(format, h.Version, kbpk)
	if err != nil {
		return "", err
	}
	if len(h.Usage) != 2 || len(h.KeyVersion) != 2 || len(h.Reserved) != 2 ||
		!printable(h.Usage+h.KeyVersion+h.Reserved+string([]byte{h.Algorithm, h.ModeOfUse, h.Exportability})) {
		return "", fmt.Errorf("%w: invalid header field", ErrKeyBlockFormat)
	}
	if len(key) == 0 || len(key) > 0xFFFF/8 {
		return "", fmt.Errorf("%w: invalid key length %d", ErrKeyBlockFormat, len(key))
	}
	opts, err := encodeOptional(&h, m.blockSize, randText)
	if err != nil {
		return "", err
	}
	// Key data: key length in bits (2 bytes), key, random padding to a
	// whole number of cipher blocks.
	n := 2 + len(key)
	padLen := (m.blockSize - n%m.blockSize) % m.blockSize
	pad, err := randBytes(padLen)
	if err != nil {
		return "", err
	}
	payload := make([]byte, 0, n+padLen)
	payload = binary.BigEndian.AppendUint16(payload, uint16(len(key)*8))
	payload = append(payload, key...)
	payload = append(payload, pad...)

	total := KeyBlockHeaderLen + len(opts) + 2*len(payload) + 2*m.macLen
	if total > 9999 {
		return "", fmt.Errorf("%w: key block too long", ErrKeyBlockFormat)
	}
	header := encodeHeader(h, total, opts)
	encKey, authKey, err := m.keys(kbpk)
	if err != nil {
		return "", err
	}
	var enc, mac []byte
	if m.bound {
		if mac, err = m.mac(authKey, append([]byte(header), payload...)); err != nil {
			return "", err
		}
		mac = mac[:m.macLen]
		if enc, err = m.cbc(encKey, mac, payload, true); err != nil {
			return "", err
		}
	} else {
		if enc, err = m.cbc(encKey, []byte(header[:m.blockSize]), payload, true); err != nil {
			return "", err
		}
		if mac, err = m.mac(authKey, macInput(header, enc)); err != nil {
			return "", err
		}
		mac = mac[:m.macLen]
	}
	return header + upper(enc) + upper(mac), nil
}

// macInput is the data the variant and Thales AES methods authenticate:
// the header text followed by the binary ciphertext.
func macInput(header string, enc []byte) []byte {
	return append([]byte(header), enc...)
}

func upper(b []byte) string { return strings.ToUpper(hex.EncodeToString(b)) }

// randomPrintable returns n random alphanumeric characters for a padding block.
func randomPrintable(n int) (string, error) {
	const set = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	b, err := RandomBytes(n)
	if err != nil {
		return "", err
	}
	for i := range b {
		b[i] = set[int(b[i])%len(set)]
	}
	return string(b), nil
}

// ParseKeyBlockHeader decodes the header and optional blocks of a key block
// (without its format tag) and checks the declared length. It returns the
// header and the length of the header text including optional blocks.
func ParseKeyBlockHeader(block string) (KeyBlockHeader, int, error) {
	if len(block) < KeyBlockHeaderLen || !printable(block[:KeyBlockHeaderLen]) {
		return KeyBlockHeader{}, 0, fmt.Errorf("%w: header too short", ErrKeyBlockFormat)
	}
	total, err1 := strconv.Atoi(block[1:5])
	nopt, err2 := strconv.Atoi(block[12:14])
	if err1 != nil || err2 != nil || !isDigits(block[1:5]+block[12:14]) {
		return KeyBlockHeader{}, 0, fmt.Errorf("%w: invalid length or optional block count", ErrKeyBlockFormat)
	}
	if total != len(block) {
		return KeyBlockHeader{}, 0, fmt.Errorf("%w: declared length %d, got %d", ErrKeyBlockFormat, total, len(block))
	}
	h := KeyBlockHeader{
		Version: block[0], Usage: block[5:7], Algorithm: block[7], ModeOfUse: block[8],
		KeyVersion: block[9:11], Exportability: block[11], Reserved: block[14:16],
	}
	opts, n, err := parseOptional(block[KeyBlockHeaderLen:], nopt)
	if err != nil {
		return KeyBlockHeader{}, 0, err
	}
	h.Optional = opts
	return h, KeyBlockHeaderLen + n, nil
}

// UnwrapKeyBlock authenticates and decrypts a key block (without its format
// tag) and returns its header and clear key.
func UnwrapKeyBlock(format byte, kbpk []byte, block string) (KeyBlockHeader, []byte, error) {
	h, hlen, err := ParseKeyBlockHeader(block)
	if err != nil {
		return KeyBlockHeader{}, nil, err
	}
	m, err := methodFor(format, h.Version, kbpk)
	if err != nil {
		return KeyBlockHeader{}, nil, err
	}
	if hlen%m.blockSize != 0 {
		return KeyBlockHeader{}, nil, fmt.Errorf("%w: header not block aligned", ErrOptionalBlock)
	}
	header, rest := block[:hlen], block[hlen:]
	encHex := len(rest) - 2*m.macLen
	if encHex <= 0 || encHex%(2*m.blockSize) != 0 {
		return KeyBlockHeader{}, nil, fmt.Errorf("%w: invalid key data length", ErrKeyBlockFormat)
	}
	enc, err1 := hex.DecodeString(rest[:encHex])
	mac, err2 := hex.DecodeString(rest[encHex:])
	if err1 != nil || err2 != nil {
		return KeyBlockHeader{}, nil, fmt.Errorf("%w: key data is not hex", ErrKeyBlockFormat)
	}
	encKey, authKey, err := m.keys(kbpk)
	if err != nil {
		return KeyBlockHeader{}, nil, err
	}
	var payload, want []byte
	if m.bound {
		if payload, err = m.cbc(encKey, mac, enc, false); err != nil {
			return KeyBlockHeader{}, nil, err
		}
		want, err = m.mac(authKey, append([]byte(header), payload...))
	} else {
		want, err = m.mac(authKey, macInput(header, enc))
		if err == nil {
			payload, err = m.cbc(encKey, []byte(header[:m.blockSize]), enc, false)
		}
	}
	if err != nil {
		return KeyBlockHeader{}, nil, err
	}
	if subtle.ConstantTimeCompare(want[:m.macLen], mac) != 1 {
		return KeyBlockHeader{}, nil, ErrKeyBlockMAC
	}
	bits := int(binary.BigEndian.Uint16(payload))
	if bits == 0 || bits%8 != 0 || bits/8 > len(payload)-2 {
		return KeyBlockHeader{}, nil, fmt.Errorf("%w: invalid key length field", ErrKeyBlockFormat)
	}
	return h, payload[2 : 2+bits/8], nil
}

// WrapClearKeyBlock builds a key block for data that is not secret, such as
// a public key: the header, the data in hex without encryption or padding,
// and the MAC the block's version uses, over the header and the data.
func WrapClearKeyBlock(format byte, kbpk []byte, h KeyBlockHeader, data []byte) (string, error) {
	m, err := methodFor(format, h.Version, kbpk)
	if err != nil {
		return "", err
	}
	if len(data) == 0 {
		return "", fmt.Errorf("%w: empty key data", ErrKeyBlockFormat)
	}
	opts, err := encodeOptional(&h, m.blockSize, randomPrintable)
	if err != nil {
		return "", err
	}
	total := KeyBlockHeaderLen + len(opts) + 2*len(data) + 2*m.macLen
	if total > 9999 {
		return "", fmt.Errorf("%w: key block too long", ErrKeyBlockFormat)
	}
	header := encodeHeader(h, total, opts)
	_, authKey, err := m.keys(kbpk)
	if err != nil {
		return "", err
	}
	mac, err := clearMAC(m, authKey, header, data)
	if err != nil {
		return "", err
	}
	return header + upper(data) + upper(mac[:m.macLen]), nil
}

// UnwrapClearKeyBlock authenticates a block built by WrapClearKeyBlock and
// returns its header and data.
func UnwrapClearKeyBlock(format byte, kbpk []byte, block string) (KeyBlockHeader, []byte, error) {
	h, hlen, err := ParseKeyBlockHeader(block)
	if err != nil {
		return KeyBlockHeader{}, nil, err
	}
	m, err := methodFor(format, h.Version, kbpk)
	if err != nil {
		return KeyBlockHeader{}, nil, err
	}
	header, rest := block[:hlen], block[hlen:]
	n := len(rest) - 2*m.macLen
	if n <= 0 || n%2 != 0 {
		return KeyBlockHeader{}, nil, fmt.Errorf("%w: invalid key data length", ErrKeyBlockFormat)
	}
	data, err1 := hex.DecodeString(rest[:n])
	mac, err2 := hex.DecodeString(rest[n:])
	if err1 != nil || err2 != nil {
		return KeyBlockHeader{}, nil, fmt.Errorf("%w: key data is not hex", ErrKeyBlockFormat)
	}
	_, authKey, err := m.keys(kbpk)
	if err != nil {
		return KeyBlockHeader{}, nil, err
	}
	want, err := clearMAC(m, authKey, header, data)
	if err != nil {
		return KeyBlockHeader{}, nil, err
	}
	if subtle.ConstantTimeCompare(want[:m.macLen], mac) != 1 {
		return KeyBlockHeader{}, nil, ErrKeyBlockMAC
	}
	return h, data, nil
}

// clearMAC authenticates the header and clear data of a clear key block,
// zero padded to a whole number of cipher blocks.
func clearMAC(m kbMethod, authKey []byte, header string, data []byte) ([]byte, error) {
	in, err := PadBlock(append([]byte(header), data...), PadMethod1, m.blockSize)
	if err != nil {
		return nil, err
	}
	return m.mac(authKey, in)
}
