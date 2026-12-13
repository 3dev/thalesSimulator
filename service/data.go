package service

import (
	"context"
	"crypto/cipher"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// registerData installs HE and HG (single block under a TAK), and M0, M2 and
// M4 (encrypt, decrypt and translate data under a data key).
func (h *HSM) registerData() {
	h.handlers["HE"] = h.dataBlock(true)
	h.handlers["HG"] = h.dataBlock(false)
	h.handlers["M0"] = h.cryptData(true)
	h.handlers["M2"] = h.cryptData(false)
	h.handlers["M4"] = h.translateData
}

// dataBlock: HE / HG. Fields: TAK, data 16H. A single 64-bit block is
// encrypted or decrypted in ECB mode under the TAK.
// Single DES for a single-length TAK, triple DES for a double-length one. The
// data must be exactly 16H (15 otherwise), so no padding or chaining is
// involved. Response: the result 16H.
func (h *HSM) dataBlock(encrypt bool) handler {
	return func(_ context.Context, r *fieldReader) (model.Response, error) {
		kf, err := r.readKey(16)
		if err != nil {
			return model.Response{}, err
		}
		data, err := r.readHexBytes(16)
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
		op := crypto.DecryptECB
		if encrypt {
			op = crypto.EncryptECB
		}
		out, err := op(tak, data)
		if err != nil {
			return model.Response{}, model.Wrap(model.ErrInternal, err)
		}
		return ok(upperHex(out))
	}
}

// M0 / M2 / M4 error codes.
const (
	dataInvalidMode      = "02"
	dataInvalidInFormat  = "03"
	dataInvalidOutFormat = "04"
	dataInvalidKeyType   = "05"
	dataInvalidLength    = "06"
	dataInvalidDstMode   = "07" // M4
	dataInvalidDstType   = "08" // M4
	dataLengthTooLong    = "15" // M4
	// dataMaxLength is the largest message, in characters as sent.
	dataMaxLength = 32000
)

// dataMode is a parsed cipher mode flag of M0, M2 or M4.
type dataMode struct {
	code string
	p    crypto.ModeParams
}

// hasIV reports whether the mode takes an IV; returnsIV whether the response
// carries the IV to continue with (CTR does not return one).
func (m dataMode) hasIV() bool     { return m.code != "00" }
func (m dataMode) returnsIV() bool { return m.code != "00" && m.code != "06" }

// readDataMode reads a 2N mode flag. M0 and M2 accept 00 ECB, 01 CBC, 02
// CFB8, 03 CFB64, 05 OFB (8 or 64-bit, from a later field) and 06 CTR (AES
// only); M4 accepts 00 to 03. The licensed and authenticated modes (04 and 13
// Visa, 07 GCM, 08 CCM, 10 BPS, 11 FF1) are not supported and return code like
// an invalid flag.
func readDataMode(r *fieldReader, code string, translate bool) (dataMode, error) {
	s, err := r.readDigits(2)
	if err != nil {
		return dataMode{}, model.Wrap(code, err)
	}
	modes := map[string]crypto.CipherMode{
		"00": crypto.ModeECB, "01": crypto.ModeCBC, "02": crypto.ModeCFB8, "03": crypto.ModeCFB64,
	}
	if !translate {
		modes["05"] = crypto.ModeOFB64
		modes["06"] = crypto.ModeCTR
	}
	m, ok := modes[s]
	if !ok {
		return dataMode{}, model.Errorf(code, "mode flag %s is not supported", s)
	}
	return dataMode{code: s, p: crypto.ModeParams{Mode: m}}, nil
}

// readFormatFlag reads a 1N format flag between '0' and max.
func readFormatFlag(r *fieldReader, max byte, code string) (byte, error) {
	s, err := r.readString(1)
	if err != nil {
		return 0, err
	}
	if s[0] < '0' || s[0] > max {
		return 0, model.Errorf(code, "invalid format flag %q", s)
	}
	return s[0], nil
}

// dataKeyField is a data key as read from a command: key type 3H, the key,
// and the KSN when the key is a BDK.
type dataKeyField struct {
	kt    string
	kf    keyField
	isBDK bool
	isAES bool
	ksn   []byte
}

// dataKeyUsages are the key block usages M0, M2 and M4 accept: BDKs (the
// data key is derived per transaction) and data encryption keys.
var (
	dataBDKUsages = []string{"B0", "41", "42", "43"}
	dataKeyUsages = []string{"D0", "21", "22", "23", "24", "25", "26"}
)

// readDataKey reads a data key field. A variant LMK key's type must be a BDK
// (009, 609, 809, 909) or a ZEK, DEK or TEK (00A, 00B, 30B), else ktCode. A
// key block's type is ignored ('FFF'); its usage says whether it is a BDK.
// A BDK is followed by the KSN descriptor and KSN (see readDUKPTKSN).
func readDataKey(r *fieldReader, ktCode string) (dataKeyField, error) {
	kt, err := r.readString(3)
	if err != nil {
		return dataKeyField{}, err
	}
	kf, err := r.readKey(16)
	if err != nil {
		return dataKeyField{}, err
	}
	f := dataKeyField{kt: strings.ToUpper(kt), kf: kf, isAES: isAESField(kf)}
	if kf.isKeyBlock() {
		f.isBDK = len(kf.Block) > 7 && slices.Contains(dataBDKUsages, kf.Block[5:7])
	} else {
		switch f.kt {
		case "009", "609", "809", "909":
			f.isBDK = true
		case "00A", "00B", "30B":
		default:
			return dataKeyField{}, model.Errorf(ktCode, "invalid data key type %q", kt)
		}
	}
	if f.isBDK {
		if f.ksn, err = readDUKPTKSN(r, f.isAES); err != nil {
			return dataKeyField{}, err
		}
	}
	return f, nil
}

// blockSize is the cipher block size of the key: 16 for AES, 8 for DES.
func (f dataKeyField) blockSize() int {
	if f.isAES {
		return crypto.AESBlockSize
	}
	return crypto.BlockSize
}

// dataCipher decrypts a data key under the LMK and returns its cipher. For a
// BDK it derives the transaction's data encryption key: the X9.24-1 data
// variant for a TDES BDK (which must be double length, 27 otherwise), or the
// AES DUKPT data encryption key, of the BDK's length, for an AES BDK.
func (h *HSM) dataCipher(f dataKeyField, parityCode string) (cipher.Block, error) {
	var key []byte
	var err error
	if f.kf.isKeyBlock() {
		key, _, err = h.usageKey(f.kf, parityCode, append(slices.Clone(dataBDKUsages), dataKeyUsages...)...)
	} else {
		key, err = h.lmkKey(model.MustKeyType(f.kt), f.kf, parityCode)
	}
	if err != nil {
		return nil, err
	}
	switch {
	case f.isBDK && f.isAES:
		kt, err := crypto.AESDukptKeyType(key)
		if err != nil {
			return nil, model.Wrap(model.ErrInternal, err)
		}
		if key, err = crypto.AESDukptWorkingKey(key, f.ksn, crypto.DukptUsageDataEncrypt, kt); err != nil {
			return nil, model.Wrap(model.ErrInvalidInput, err)
		}
	case f.isBDK:
		if len(key) != 16 {
			return nil, model.Errorf(model.ErrIncompatibleLength, "BDK not double length")
		}
		if key, err = crypto.DukptDataKey(key, f.ksn); err != nil {
			return nil, model.Wrap(model.ErrInternal, err)
		}
	}
	var c cipher.Block
	if f.isAES {
		c, err = crypto.NewAESCipher(key)
	} else {
		c, err = crypto.NewCipher(key)
	}
	if err != nil {
		return nil, model.Wrap(model.ErrInternal, err)
	}
	return c, nil
}

// readModeExtras reads the fields that follow the IV in M0 and M2: counter
// offset and length (3N each) for CTR, and the OFB flag (1N: '1' OFB8, '8'
// OFB64) for OFB.
func readModeExtras(r *fieldReader, m *dataMode) error {
	switch m.code {
	case "06":
		off, err := r.readDigits(3)
		if err != nil {
			return err
		}
		n, err := r.readDigits(3)
		if err != nil {
			return err
		}
		m.p.CtrOffset, m.p.CtrBits = atoi(off), atoi(n)
		if m.p.CtrBits < 8 || m.p.CtrOffset+m.p.CtrBits > 128 {
			return inputErr("invalid counter: offset %s, length %s bits", off, n)
		}
	case "05":
		s, err := r.readString(1)
		if err != nil {
			return err
		}
		switch s {
		case "1":
			m.p.Mode = crypto.ModeOFB8
		case "8":
		default:
			return model.Errorf(dataInvalidMode, "invalid OFB mode flag %q", s)
		}
	}
	return nil
}

// readDataMessage reads the message length (4H, characters as sent, at most
// 32000, else tooLong) and the message, decoding hex input (format '1').
// Except in CTR mode the decoded message must be a whole number of cipher
// blocks (06).
func readDataMessage(r *fieldReader, format byte, m dataMode, bs int, tooLong string) ([]byte, error) {
	n, err := r.readHexInt(4)
	if err != nil {
		return nil, model.Wrap(dataInvalidLength, err)
	}
	if n > dataMaxLength {
		return nil, model.Errorf(tooLong, "message length %d exceeds %d", n, dataMaxLength)
	}
	raw, err := r.readN(n)
	if err != nil {
		return nil, model.Wrap(dataInvalidLength, err)
	}
	data := raw
	if format == '1' {
		if data, err = hex.DecodeString(string(raw)); err != nil {
			return nil, model.Errorf(dataInvalidLength, "invalid hex message")
		}
	}
	if m.code != "06" && len(data)%bs != 0 {
		return nil, model.Errorf(dataInvalidLength, "message is not a multiple of %d bytes", bs)
	}
	return data, nil
}

// formatData encodes output for the response: its length in characters as
// sent (4H), then the data, hex encoded for format '1'.
func formatData(data []byte, format byte) string {
	s := string(data)
	if format == '1' {
		s = upperHex(data)
	}
	return fmt.Sprintf("%04X", len(s)) + s
}

// cryptData: M0 (encrypt) / M2 (decrypt).
// Fields: mode flag 2N, input format 1N, output format 1N, key type 3H, key,
// [KSN descriptor 3H and KSN for a BDK], [IV 16H/32H for modes other than
// 00], [CTR: counter offset 3N, counter length 3N], [OFB: OFB flag 1N],
// message length 4H, message.
//
// Formats: input 0 binary, 1 hex, 2 text (M0 only); output 0 binary, 1 hex,
// 2 text (M2 only). The key is a variant ZEK, DEK or TEK, a BDK (with a KSN:
// the transaction's data key is used), or a key block with a data
// encryption or BDK usage; AES keys come only in key blocks. CTR mode needs
// an AES key (D2 otherwise).
// Response: [IV to continue with, for modes 01, 02, 03 and 05], output length
// 4H, output.
// Errors: 02 mode, 03 input format, 04 output format, 05 key type, 06 message
// length, 10 key parity, 27 TDES BDK not double length.
func (h *HSM) cryptData(encrypt bool) handler {
	return func(_ context.Context, r *fieldReader) (model.Response, error) {
		m, err := readDataMode(r, dataInvalidMode, false)
		if err != nil {
			return model.Response{}, err
		}
		maxIn, maxOut := byte('2'), byte('1')
		if !encrypt {
			maxIn, maxOut = '1', '2'
		}
		in, err := readFormatFlag(r, maxIn, dataInvalidInFormat)
		if err != nil {
			return model.Response{}, err
		}
		out, err := readFormatFlag(r, maxOut, dataInvalidOutFormat)
		if err != nil {
			return model.Response{}, err
		}
		f, err := readDataKey(r, dataInvalidKeyType)
		if err != nil {
			return model.Response{}, err
		}
		if m.code == "06" && !f.isAES {
			return model.Response{}, model.Errorf(model.ErrModeNeedsAES, "CTR mode needs an AES key")
		}
		if m.hasIV() {
			if m.p.IV, err = r.readHexBytes(2 * f.blockSize()); err != nil {
				return model.Response{}, err
			}
		}
		if err := readModeExtras(r, &m); err != nil {
			return model.Response{}, err
		}
		data, err := readDataMessage(r, in, m, f.blockSize(), dataInvalidLength)
		if err != nil {
			return model.Response{}, err
		}
		if err := r.finish(); err != nil {
			return model.Response{}, err
		}
		c, err := h.dataCipher(f, model.ErrSourceParity)
		if err != nil {
			return model.Response{}, err
		}
		res, next, err := crypto.Crypt(c, m.p, data, encrypt)
		if err != nil {
			return model.Response{}, model.Wrap(model.ErrInternal, err)
		}
		var iv string
		if m.returnsIV() {
			iv = upperHex(next)
		}
		return ok(iv, formatData(res, out))
	}
}

// translateData: M4. Decrypts a message under one data key and encrypts it
// under another.
// Fields: source mode 2N, destination mode 2N (00 to 03 each), input format
// 1N, output format 1N (0 binary, 1 hex), source key type 3H, source key,
// [source KSN], destination key type 3H, destination key, [destination KSN],
// [source IV], [destination IV], message length 4H, message.
// Keys as for M0/M2.
// Response: [source IV], [destination IV] (each for modes 01-03), output
// length 4H, output.
// Errors: 02 source mode, 07 destination mode, 03 input format, 04 output
// format, 05 source key type, 08 destination key type, 06 message not a whole
// number of blocks, 15 message too long, 10/11 source/destination key parity.
func (h *HSM) translateData(_ context.Context, r *fieldReader) (model.Response, error) {
	sm, err := readDataMode(r, dataInvalidMode, true)
	if err != nil {
		return model.Response{}, err
	}
	dm, err := readDataMode(r, dataInvalidDstMode, true)
	if err != nil {
		return model.Response{}, err
	}
	in, err := readFormatFlag(r, '1', dataInvalidInFormat)
	if err != nil {
		return model.Response{}, err
	}
	out, err := readFormatFlag(r, '1', dataInvalidOutFormat)
	if err != nil {
		return model.Response{}, err
	}
	sf, err := readDataKey(r, dataInvalidKeyType)
	if err != nil {
		return model.Response{}, err
	}
	df, err := readDataKey(r, dataInvalidDstType)
	if err != nil {
		return model.Response{}, err
	}
	if sm.hasIV() {
		if sm.p.IV, err = r.readHexBytes(2 * sf.blockSize()); err != nil {
			return model.Response{}, err
		}
	}
	if dm.hasIV() {
		if dm.p.IV, err = r.readHexBytes(2 * df.blockSize()); err != nil {
			return model.Response{}, err
		}
	}
	data, err := readDataMessage(r, in, sm, sf.blockSize(), dataLengthTooLong)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	sc, err := h.dataCipher(sf, model.ErrSourceParity)
	if err != nil {
		return model.Response{}, err
	}
	dc, err := h.dataCipher(df, model.ErrDestParity)
	if err != nil {
		return model.Response{}, err
	}
	clear, snext, err := crypto.Crypt(sc, sm.p, data, false)
	if err != nil {
		return model.Response{}, model.Wrap(model.ErrInternal, err)
	}
	if dm.p.Mode != crypto.ModeCFB8 && len(clear)%df.blockSize() != 0 {
		return model.Response{}, model.Errorf(dataInvalidLength, "message is not a multiple of %d bytes", df.blockSize())
	}
	res, dnext, err := crypto.Crypt(dc, dm.p, clear, true)
	if err != nil {
		return model.Response{}, model.Wrap(model.ErrInternal, err)
	}
	var ivs string
	if sm.returnsIV() {
		ivs += upperHex(snext)
	}
	if dm.returnsIV() {
		ivs += upperHex(dnext)
	}
	return ok(ivs, formatData(res, out))
}
