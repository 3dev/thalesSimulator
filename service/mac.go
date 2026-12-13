package service

import (
	"context"
	"crypto/subtle"
	"encoding/hex"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// MAC algorithms (ISO 9797-1).
const (
	macAlg1 = 1
	macAlg3 = 3
)

// registerMAC installs the MAC handlers. The command families are:
//   - MA/MC/ME: X9.9/X9.19 MAC over text data (generate, verify,
//     verify and translate to a second TAK).
//   - MK/MM/MO: the same three operations over length-prefixed binary data.
//   - MQ: X9.9 MAC with a single-length ZAK over a message sent in blocks.
//   - MS: X9.9/X9.19 MAC with a TAK or ZAK over a message sent in blocks.
//   - MU/MW: binary MAC generate/verify in blocks with an LMK-encrypted IV.
//   - M6/M8: ISO 9797-1 alg 1/3 generate/verify (public layout).
//
// The block modes (MQ, MS, MU, MW, M6, M8) let a host MAC a message too
// large for one command: 0 = whole message in one block, 1 = first block,
// 2 = middle block, 3 = last block. Modes 2 and 3 carry the chaining value
// returned by the previous block as their IV. Only modes 0 and 3 pad and
// finalise; modes 1 and 2 need block-aligned data and return the chaining
// value instead of a MAC.
func (h *HSM) registerMAC() {
	h.handlers["MA"] = h.macText(false, false)
	h.handlers["MC"] = h.macText(true, false)
	h.handlers["ME"] = h.macText(true, true)
	h.handlers["MK"] = h.macBinary(false, false)
	h.handlers["MM"] = h.macBinary(true, false)
	h.handlers["MO"] = h.macBinary(true, true)
	h.handlers["MQ"] = h.macLargeMessage
	h.handlers["MS"] = h.macLargeMessageX919
	h.handlers["MU"] = h.macBinaryMessage(false)
	h.handlers["MW"] = h.macBinaryMessage(true)
	h.handlers["M6"] = h.macGenerateM6(false)
	h.handlers["M8"] = h.macGenerateM6(true)
}

// x99Alg returns the X9.9/X9.19 algorithm for a TAK: X9.9 (alg 1) for single
// length keys, X9.19 (alg 3) for double length keys.
func x99Alg(key []byte) int {
	if len(key) == 16 {
		return macAlg3
	}
	return macAlg1
}

// macBlocks runs the MAC chain over data starting from iv. When last is set
// the data is padded and the final transformation applied; otherwise data must
// be block aligned and the chaining value is returned.
//
// For algorithm 3 (X9.19 retail MAC) every block is chained with single DES
// under the left key half, and only the last block gets the triple-DES output
// step. That is why an intermediate chaining value can be handed back to the
// host and resumed later with only the left half. Algorithm 1 chains with the
// whole key. Errors: 02 algorithm 3 with a single-length key, 80 when the
// data can't be padded or an intermediate block isn't block aligned.
func macBlocks(key []byte, alg int, iv, data []byte, last bool, pad int) ([]byte, error) {
	if alg == macAlg3 && len(key) != 16 {
		return nil, model.Errorf(model.ErrKeyLength, "MAC algorithm 3 requires a double length key")
	}
	if last {
		var err error
		if data, err = crypto.Pad(data, pad); err != nil {
			return nil, model.Wrap(model.ErrDataLength, err)
		}
	} else if len(data) == 0 || len(data)%crypto.BlockSize != 0 {
		return nil, model.Errorf(model.ErrDataLength, "intermediate block must be a non-empty multiple of 8 bytes")
	}
	chainKey := key
	if alg == macAlg3 {
		chainKey = key[:8]
	}
	c, err := crypto.CBCChain(chainKey, iv, data)
	if err != nil {
		return nil, model.Wrap(model.ErrInternal, err)
	}
	if last && alg == macAlg3 {
		if c, err = crypto.FinalizeAlg3(key, c); err != nil {
			return nil, model.Wrap(model.ErrInternal, err)
		}
	}
	return c, nil
}

// equalMAC compares a host-supplied MAC a (upper-case hex, as readHex returns
// it) with the leftmost len(a) hex digits of the computed MAC b. MACs are
// usually truncated, so only that prefix counts. The comparison runs in
// constant time so a verify failure does not reveal how many digits matched.
func equalMAC(a string, b []byte) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(upperHex(b)[:len(a)])) == 1
}

// macText: MA / MC / ME. Fields: TAK, [destination TAK], [MAC 8H], data up to '~'.
// MA generates, MC verifies, ME verifies under the source TAK and then
// generates under the destination TAK. The data has no length field, so it
// runs to the '~' delimiter or the end of the message and can't itself
// contain '~'. A '%' LMK identifier is only recognised after a '~'; without
// one it is taken as data.
// Response: MA and ME return a MAC 8H; MC returns no data. Verify failure is 01.
func (h *HSM) macText(verify, translate bool) handler {
	return func(_ context.Context, r *fieldReader) (model.Response, error) {
		src, err := r.readKey(16)
		if err != nil {
			return model.Response{}, err
		}
		var dst keyField
		if translate {
			if dst, err = r.readKey(16); err != nil {
				return model.Response{}, err
			}
		}
		var mac string
		if verify {
			if mac, err = r.readHex(8); err != nil {
				return model.Response{}, err
			}
		}
		data := r.readUntil("~")
		if err := r.finish(); err != nil {
			return model.Response{}, err
		}
		return h.macX99(src, dst, mac, data, verify, translate)
	}
}

// macX99 implements the shared X9.9 generate / verify / translate logic.
// The algorithm follows the key length (X9.9 for single, X9.19 for double),
// the data is zero padded (ISO 9797-1 method 1), and the MAC is the leftmost
// 32 bits (8H), as these commands define it.
func (h *HSM) macX99(src, dst keyField, mac string, data []byte, verify, translate bool) (model.Response, error) {
	tak, err := h.lmkKey(model.KeyTAK, src, model.ErrSourceParity)
	if err != nil {
		return model.Response{}, err
	}
	var dstKey []byte
	if translate {
		if dstKey, err = h.lmkKey(model.KeyTAK, dst, model.ErrDestParity); err != nil {
			return model.Response{}, err
		}
	}
	m, err := macBlocks(tak, x99Alg(tak), nil, data, true, crypto.PadMethod1)
	if err != nil {
		return model.Response{}, err
	}
	if !verify {
		return ok(upperHex(m)[:8])
	}
	if !equalMAC(mac, m) {
		return model.Response{ErrorCode: model.ErrVerification}, nil
	}
	if !translate {
		return ok()
	}
	m2, err := macBlocks(dstKey, x99Alg(dstKey), nil, data, true, crypto.PadMethod1)
	if err != nil {
		return model.Response{}, err
	}
	return ok(upperHex(m2)[:8])
}

// macBinary: MK / MM / MO. Fields: TAK, [destination TAK], [MAC 8H], length 3H, data nB.
// The binary counterparts of MA/MC/ME. The data is raw bytes with an
// explicit length (1..X'320', i.e. up to 800 bytes; 80 otherwise), so it may
// contain any byte value, including '~'.
func (h *HSM) macBinary(verify, translate bool) handler {
	return func(_ context.Context, r *fieldReader) (model.Response, error) {
		src, err := r.readKey(16)
		if err != nil {
			return model.Response{}, err
		}
		var dst keyField
		if translate {
			if dst, err = r.readKey(16); err != nil {
				return model.Response{}, err
			}
		}
		var mac string
		if verify {
			if mac, err = r.readHex(8); err != nil {
				return model.Response{}, err
			}
		}
		data, err := readLengthPrefixed(r, 3, 0x320)
		if err != nil {
			return model.Response{}, err
		}
		if err := r.finish(); err != nil {
			return model.Response{}, err
		}
		return h.macX99(src, dst, mac, data, verify, translate)
	}
}

// readLengthPrefixed reads an n-hex-digit length (1..max) followed by that many bytes.
// A zero, oversized or overrunning length returns 80 (data length), not 15.
func readLengthPrefixed(r *fieldReader, digits, maxLen int) ([]byte, error) {
	n, err := r.readHexInt(digits)
	if err != nil {
		return nil, err
	}
	if n == 0 || n > maxLen {
		return nil, model.Errorf(model.ErrDataLength, "invalid data length %d", n)
	}
	if r.remaining() < n {
		return nil, model.Errorf(model.ErrDataLength, "data shorter than length %d", n)
	}
	return r.readN(n)
}

// readBlockNumber reads the 1N message block number 0..3 (only, first,
// middle, last). code is the error to return for anything else, because the
// commands disagree: MQ/MS use 05, MU/MW/M6/M8 use 15.
func readBlockNumber(r *fieldReader, code string) (int, error) {
	d, err := r.readString(1)
	if err != nil {
		return 0, err
	}
	if len(d) != 1 || d[0] < '0' || d[0] > '3' {
		return 0, model.Errorf(code, "invalid message block number %q", d)
	}
	return int(d[0] - '0'), nil
}

// readIVIf reads a 16H IV when the block number is 2 or 3. Blocks 0 and 1 start
// a new chain, so they have no IV and the chain starts from zero (nil).
func readIVIf(r *fieldReader, block int) ([]byte, error) {
	if block < 2 {
		return nil, nil
	}
	return r.readHexBytes(16)
}

// minMultiBlock is the smallest message block, in bytes, of a multi-block
// MAC (block numbers 1-3) in MQ and MS.
const minMultiBlock = 24

// checkMultiBlock returns 80 when a block of a multi-block message is shorter
// than minMultiBlock bytes.
func checkMultiBlock(block int, data []byte) error {
	if block != 0 && len(data) < minMultiBlock {
		return model.Errorf(model.ErrDataLength, "multi-block message blocks must be at least %d bytes", minMultiBlock)
	}
	return nil
}

// macLargeMessage: MQ. Fields: block number 1N, ZAK 16H, [IV 16H], length 3H, message nB.
// X9.9 (ISO 9797-1 alg 1, single DES, zero padding) with a single-length
// ZAK only (02 otherwise). Up to X'FFF' bytes per block, and at least 24 for
// each block of a multi-block message (80 otherwise).
// Response: the full 16H value, which is the MAC for blocks 0/3 or the clear
// chaining value to send as the IV of the next block for blocks 1/2.
func (h *HSM) macLargeMessage(_ context.Context, r *fieldReader) (model.Response, error) {
	block, err := readBlockNumber(r, model.ErrKeyLengthFlag)
	if err != nil {
		return model.Response{}, err
	}
	kf, err := r.readKey(16)
	if err != nil {
		return model.Response{}, err
	}
	iv, err := readIVIf(r, block)
	if err != nil {
		return model.Response{}, err
	}
	data, err := readLengthPrefixed(r, 3, 0xFFF)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if err := checkMultiBlock(block, data); err != nil {
		return model.Response{}, err
	}
	zak, err := h.lmkKey(model.KeyZAK, kf, model.ErrSourceParity)
	if err != nil {
		return model.Response{}, err
	}
	if len(zak) != 8 {
		return model.Response{}, model.Errorf(model.ErrKeyLength, "ZAK not single length")
	}
	m, err := macBlocks(zak, macAlg1, iv, data, block == 0 || block == 3, crypto.PadMethod1)
	if err != nil {
		return model.Response{}, err
	}
	return ok(upperHex(m))
}

// macLargeMessageX919: MS. Fields: block number 1N, key type 1N, key length 1N,
// message type 1N, key, [IV 16H], length 4H, message (binary or expanded hex).
//
// Key type 0 = TAK, 1 = ZAK; key length 0 = single (X9.9), 1 = double (X9.19)
// and must match the decrypted key (27 otherwise); message type 0 = binary,
// 1 = expanded hex. The length always counts message bytes, so an expanded
// hex message is twice that many characters on the wire. Each block of a
// multi-block message must be at least 24 bytes (80 otherwise).
// Response: 16H, the MAC for blocks 0/3 or the chaining value for blocks 1/2.
//
// Simulator deviation: the intermediate chaining value is returned and
// accepted in clear. A real HSM encrypts it under a key derived from
// the MAC key, so the host never sees the raw chain. The simulator doesn't
// implement that derivation, so a host that only passes
// the value back unchanged works with either.
func (h *HSM) macLargeMessageX919(_ context.Context, r *fieldReader) (model.Response, error) {
	block, err := readBlockNumber(r, model.ErrKeyLengthFlag)
	if err != nil {
		return model.Response{}, err
	}
	// flags = key type, key length and message type, one character each.
	flags, err := r.readString(3)
	if err != nil {
		return model.Response{}, err
	}
	var kt model.KeyType
	switch flags[0] {
	case '0':
		kt = model.KeyTAK
	case '1':
		kt = model.KeyZAK
	default:
		return model.Response{}, model.Errorf(model.ErrKeyTypeCode, "invalid key type %q", flags[0])
	}
	// MS has its own codes for these flags: 06 key length, 03 message type.
	if flags[1] != '0' && flags[1] != '1' {
		return model.Response{}, model.Errorf("06", "invalid key length code %q", flags[1])
	}
	if flags[2] != '0' && flags[2] != '1' {
		return model.Response{}, model.Errorf("03", "invalid message type %q", flags[2])
	}
	kf, err := r.readKey(16)
	if err != nil {
		return model.Response{}, err
	}
	iv, err := readIVIf(r, block)
	if err != nil {
		return model.Response{}, err
	}
	n, err := r.readHexInt(4)
	if err != nil {
		return model.Response{}, err
	}
	// Like MQ/MK/MU, an empty message block is a length error. The upper
	// bound needs no separate check: a length past the end of the frame
	// fails in readN below, also with 80.
	if n == 0 {
		return model.Response{}, model.Errorf(model.ErrDataLength, "message length is zero")
	}
	if flags[2] == '1' {
		n *= 2
	}
	raw, err := r.readN(n)
	if err != nil {
		return model.Response{}, model.Wrap(model.ErrDataLength, err)
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	data := raw
	if flags[2] == '1' {
		if data, err = hex.DecodeString(string(raw)); err != nil {
			return model.Response{}, inputErr("invalid expanded hex message")
		}
	}
	if err := checkMultiBlock(block, data); err != nil {
		return model.Response{}, err
	}
	key, err := h.lmkKey(kt, kf, model.ErrSourceParity)
	if err != nil {
		return model.Response{}, err
	}
	if (flags[1] == '1') != (len(key) == 16) {
		return model.Response{}, model.Errorf(model.ErrIncompatibleLength, "key length flag does not match key")
	}
	m, err := macBlocks(key, x99Alg(key), iv, data, block == 0 || block == 3, crypto.PadMethod1)
	if err != nil {
		return model.Response{}, err
	}
	return ok(upperHex(m))
}

// macBinaryMessage: MU / MW. Fields: mode 1N, TAK, [IV 16H under LMK 16-17 v1],
// [MW: MAC 8H in modes 0/3], length 3H, message nB.
//
// Unlike MQ/MS, the chaining value between blocks never leaves the HSM in
// clear: modes 1/2 return it encrypted under LMK 16-17 variant 1 (key type
// 103), and modes 2/3 decrypt the IV they receive the same way.
// Response: modes 1/2 return the encrypted IV 16H; mode 0/3 MU returns the
// MAC 8H; mode 0/3 MW returns no data (01 on mismatch).
func (h *HSM) macBinaryMessage(verify bool) handler {
	return func(_ context.Context, r *fieldReader) (model.Response, error) {
		mode, err := readBlockNumber(r, model.ErrInvalidInput)
		if err != nil {
			return model.Response{}, err
		}
		kf, err := r.readKey(16)
		if err != nil {
			return model.Response{}, err
		}
		encIV, err := readIVIf(r, mode)
		if err != nil {
			return model.Response{}, err
		}
		last := mode == 0 || mode == 3
		var mac string
		if verify && last {
			if mac, err = r.readHex(8); err != nil {
				return model.Response{}, err
			}
		}
		data, err := readLengthPrefixed(r, 3, 0x320)
		if err != nil {
			return model.Response{}, err
		}
		if err := r.finish(); err != nil {
			return model.Response{}, err
		}
		tak, err := h.lmkKey(model.KeyTAK, kf, model.ErrSourceParity)
		if err != nil {
			return model.Response{}, err
		}
		var iv []byte
		if encIV != nil {
			if iv, err = h.lmk.Decrypt(model.KeyTAKIV, encIV, crypto.SchemeZ); err != nil {
				return model.Response{}, model.Wrap(model.ErrInvalidInput, err)
			}
		}
		m, err := macBlocks(tak, x99Alg(tak), iv, data, last, crypto.PadMethod1)
		if err != nil {
			return model.Response{}, err
		}
		if !last {
			enc, err := h.lmk.Encrypt(model.KeyTAKIV, m, crypto.SchemeZ)
			if err != nil {
				return model.Response{}, model.Wrap(model.ErrInternal, err)
			}
			return ok(upperHex(enc))
		}
		if !verify {
			return ok(upperHex(m)[:8])
		}
		if !equalMAC(mac, m) {
			return model.Response{ErrorCode: model.ErrVerification}, nil
		}
		return ok()
	}
}

// M6/M8-specific error codes.
const (
	m6InvalidMode    = "02"
	m6InvalidFormat  = "03"
	m6InvalidAlg     = "04"
	m6InvalidKeyType = "05"
	m6InvalidLength  = "06"
	m6InvalidPadding = "09"
	// m6MaxLength is the largest message length the command accepts.
	m6MaxLength = 32000
	// m6MinBlock and m6MinBlockAES are the smallest message block, in bytes,
	// of a multi-block MAC with a DES and an AES key.
	m6MinBlock    = 24
	m6MinBlockAES = 48
)

// macGenerateM6 implements M6 (generate) and M8 (verify):
// mode flag 1N, input format 1N, MAC size 1N, MAC algorithm 1N, padding 1N,
// key type 3H, key, [IV 16H/32H for modes 2/3], message length 4H, message,
// [M8: MAC 8H/16H/32H for modes 0/3].
//
// Options: input format 0 binary, 1 hex, 2 text (text is MACed as raw bytes,
// like binary); MAC size 0 = 8H, 1 = 16H, 2 = 32H (AES algorithms only).
// Algorithms 1 and 3 (ISO 9797-1) take a DES key; 5 (CBC-MAC) and 6 (CMAC)
// an AES key, which only a key block can hold. Padding for algorithms 1, 3
// and 5: 0 none, 1 zeros, 2 X'80' then zeros, 3 length block prepended (mode
// 0 only); algorithm 6 takes only 4, CMAC's own padding.
//
// Key type 003 (TAK) or 008 (ZAK) for a variant LMK key. For a key block the
// key type is ignored ('FFF') and the usage must match the algorithm: M1 for
// 1, M3 for 3, M5 for 5, M6 for 6 (A6 otherwise).
//
// The length is the number of characters in the message field as sent (at
// most 32000), so a hex message of n bytes has length 2n. Each block of a
// multi-block message (modes 1-3) must be at least 24 bytes with a DES key
// and 48 with an AES key, and the blocks of modes 1/2 a whole number of
// cipher blocks.
// Response: M6 returns the MAC for modes 0/3, or the chaining value (16H, or
// 32H with an AES key) for modes 1/2 to pass as the next IV. M8 returns the
// chaining value for modes 1/2 and otherwise no data (01 on mismatch).
// Errors: 02 mode, 03 input format, 04 MAC algorithm (including one that does
// not suit the key's algorithm), 05 key type, 06 message length, 09 padding
// method, 15 MAC size, 10 key parity.
func (h *HSM) macGenerateM6(verify bool) handler {
	return func(_ context.Context, r *fieldReader) (model.Response, error) {
		mode, err := readBlockNumber(r, m6InvalidMode)
		if err != nil {
			return model.Response{}, err
		}
		opts, err := r.readString(4)
		if err != nil {
			return model.Response{}, err
		}
		format, size, algC, padC := opts[0], opts[1], opts[2], opts[3]
		aesAlg := algC == '5' || algC == '6'
		switch {
		case format < '0' || format > '2':
			return model.Response{}, model.Errorf(m6InvalidFormat, "invalid input format %q", format)
		case algC != '1' && algC != '3' && !aesAlg:
			return model.Response{}, model.Errorf(m6InvalidAlg, "invalid MAC algorithm %q", algC)
		case size != '0' && size != '1' && (size != '2' || !aesAlg):
			return model.Response{}, inputErr("invalid MAC size %q", size)
		case algC == '6' && padC != '4',
			algC != '6' && (padC < '0' || padC > '3'),
			padC == '3' && mode != 0:
			return model.Response{}, model.Errorf(m6InvalidPadding, "invalid padding method %q", padC)
		}
		alg, pad := int(algC-'0'), int(padC-'0')
		ktCode, err := r.readString(3)
		if err != nil {
			return model.Response{}, err
		}
		kf, err := r.readKey(16)
		if err != nil {
			return model.Response{}, err
		}
		var kt model.KeyType
		if !kf.isKeyBlock() {
			switch ktCode {
			case "003":
				kt = model.KeyTAK
			case "008":
				kt = model.KeyZAK
			default:
				return model.Response{}, model.Errorf(m6InvalidKeyType, "invalid MAC key type %q", ktCode)
			}
		}
		isAES := isAESField(kf)
		if aesAlg != isAES {
			return model.Response{}, model.Errorf(m6InvalidAlg, "MAC algorithm %c does not suit the key", algC)
		}
		bs, minBlock := crypto.BlockSize, m6MinBlock
		if isAES {
			bs, minBlock = crypto.AESBlockSize, m6MinBlockAES
		}
		var iv []byte
		if mode >= 2 {
			if iv, err = r.readHexBytes(2 * bs); err != nil {
				return model.Response{}, err
			}
		}
		n, err := r.readHexInt(4)
		if err != nil {
			return model.Response{}, model.Wrap(m6InvalidLength, err)
		}
		if n > m6MaxLength {
			return model.Response{}, model.Errorf(m6InvalidLength, "message length %d exceeds %d", n, m6MaxLength)
		}
		raw, err := r.readN(n)
		if err != nil {
			return model.Response{}, model.Wrap(m6InvalidLength, err)
		}
		data := raw
		if format == '1' {
			if data, err = hex.DecodeString(string(raw)); err != nil {
				return model.Response{}, model.Errorf(m6InvalidLength, "invalid hex message")
			}
		}
		last := mode == 0 || mode == 3
		if mode != 0 && len(data) < minBlock {
			return model.Response{}, model.Errorf(m6InvalidLength, "multi-block message blocks must be at least %d bytes", minBlock)
		}
		if (!last || pad == crypto.PadNone) && len(data)%bs != 0 {
			return model.Response{}, model.Errorf(m6InvalidLength, "message is not a multiple of %d bytes", bs)
		}
		macLen := map[byte]int{'0': 8, '1': 16, '2': 32}[size]
		// M8 carries the MAC to verify after the message, and only on the
		// block that completes it.
		var mac string
		if verify && last {
			if mac, err = r.readHex(macLen); err != nil {
				return model.Response{}, err
			}
		}
		if err := r.finish(); err != nil {
			return model.Response{}, err
		}
		var m []byte
		if kf.isKeyBlock() {
			usage := map[int]string{macAlg1: "M1", macAlg3: "M3", 5: "M5", 6: "M6"}[alg]
			key, _, err := h.usageKey(kf, model.ErrSourceParity, usage)
			if err != nil {
				return model.Response{}, err
			}
			m, err = m6MAC(key, isAES, alg, iv, data, last, pad)
			if err != nil {
				return model.Response{}, err
			}
		} else {
			key, err := h.lmkKey(kt, kf, model.ErrSourceParity)
			if err != nil {
				return model.Response{}, err
			}
			if m, err = macBlocks(key, alg, iv, data, last, pad); err != nil {
				return model.Response{}, err
			}
		}
		if !last {
			return ok(upperHex(m))
		}
		if !verify {
			return ok(upperHex(m)[:macLen])
		}
		if !equalMAC(mac, m) {
			return model.Response{ErrorCode: model.ErrVerification}, nil
		}
		return ok()
	}
}

// m6MAC computes an M6/M8 MAC, or the chaining value of a leading message
// part, with a key block key: the ISO 9797-1 algorithms for DES, CBC-MAC (5)
// or CMAC (6) for AES. A leading part is CBC encrypted and its last cipher
// block returned; for CMAC the final part continues from that value.
func m6MAC(key []byte, isAES bool, alg int, iv, data []byte, last bool, pad int) ([]byte, error) {
	if !isAES {
		return macBlocks(key, alg, iv, data, last, pad)
	}
	c, err := crypto.NewAESCipher(key)
	if err != nil {
		return nil, model.Wrap(model.ErrInternal, err)
	}
	if last && alg == 6 {
		m, err := crypto.CMACFrom(c, iv, data)
		if err != nil {
			return nil, model.Wrap(model.ErrInternal, err)
		}
		return m, nil
	}
	if last {
		if data, err = crypto.PadBlock(data, pad, crypto.AESBlockSize); err != nil {
			return nil, model.Wrap(model.ErrDataLength, err)
		}
	}
	_, chain, err := crypto.Crypt(c, crypto.ModeParams{Mode: crypto.ModeCBC, IV: iv}, data, true)
	if err != nil {
		return nil, model.Wrap(model.ErrInternal, err)
	}
	return chain, nil
}
