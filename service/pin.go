package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// Layouts in this file (CA, CC, DA, EA, DC, EC) follow publicly available
// host command formats. They were reconstructed from jPOS, open-source simulators and EFTlab
// BP-Tools (see README.md), so check them against the host application.
//
// Each command comes as a TPK variant (terminal side: CA, DA, DC) and a ZPK
// variant (interchange side: CC, EA, EC). The variants differ only in the LMK
// key type the incoming PIN key is decrypted with, so one handler factory
// serves both.

// registerPIN installs the PIN translate and PIN verify handlers.
func (h *HSM) registerPIN() {
	h.handlers["CA"] = h.translatePIN(model.KeyTPK)
	h.handlers["CC"] = h.translatePIN(model.KeyZPK)
	h.handlers["DA"] = h.verifyIBM(model.KeyTPK)
	h.handlers["EA"] = h.verifyIBM(model.KeyZPK)
	h.handlers["DC"] = h.verifyPVV(model.KeyTPK)
	h.handlers["EC"] = h.verifyPVV(model.KeyZPK)
}

// pinErr maps crypto PIN errors to HSM error codes: 23 bad PIN block format,
// 20 PIN block content, 24 PIN length, 22 account, 25 decimalisation table,
// 06 PIN offset.
// An error that already carries an HSM code is passed through; anything else
// becomes 15 (invalid input).
func pinErr(err error) error {
	codes := []struct {
		target error
		code   string
	}{
		{crypto.ErrPinBlockFormat, model.ErrPinBlockFormat},
		{crypto.ErrPinBlockContent, model.ErrPinBlock},
		{crypto.ErrPinLength, model.ErrPinLength},
		{crypto.ErrAccount, model.ErrAccount},
		{crypto.ErrDecimalisationTable, model.ErrDecTable},
		{crypto.ErrOffset, model.ErrOffsetLength},
	}
	for _, c := range codes {
		if errors.Is(err, c.target) {
			return model.Wrap(c.code, err)
		}
	}
	var he *model.HSMError
	if errors.As(err, &he) {
		return err
	}
	return model.Wrap(model.ErrInvalidInput, err)
}

// readPinFormat reads a 2N PIN block format code and checks it is supported.
// The check happens at parse time so an unsupported format returns 23 before
// any key is decrypted.
func readPinFormat(r *fieldReader) (string, error) {
	f, err := r.readDigits(2)
	if err != nil {
		return "", err
	}
	if !crypto.SupportedPinFormat(f) {
		return "", model.Errorf(model.ErrPinBlockFormat, "unsupported PIN block format %s", f)
	}
	return f, nil
}

// account is the account number field of a PIN command. Its form depends on
// the PIN block formats involved:
//   - any format 48: the full account number, 12-19 digits with the check
//     digit, followed by ';' (full is set);
//   - otherwise any format 04: 18 characters, the account without its check
//     digit right-justified and padded on the left with 'F';
//   - otherwise 12N, the rightmost 12 digits excluding the check digit.
type account struct {
	field string
	full  bool
}

// forFormat returns the account as a PIN block of format f uses it: the full
// number for 48, the 18-character field for 04 and 12 digits otherwise. A
// full number is converted by dropping its check digit; when fewer than 12
// digits remain they are left padded with zeros.
func (a account) forFormat(f string) string {
	if !a.full || f == crypto.PinFormatISO4 {
		return a.field
	}
	body := a.field[:len(a.field)-1]
	if f == crypto.PinFormatPLUS {
		return strings.Repeat("F", 18-len(body)) + body
	}
	if len(body) < 12 {
		body = strings.Repeat("0", 12-len(body)) + body
	}
	return body[len(body)-12:]
}

// iso12 returns the 12 rightmost account digits excluding the check digit,
// as PVV and IBM validation data use them.
func (a account) iso12() string {
	return isoAccount(a.forFormat(crypto.PinFormatISO0))
}

// readAccount reads the account number field in the form the command's PIN
// block formats call for (see account). A malformed field returns 15.
func readAccount(r *fieldReader, formats ...string) (account, error) {
	if slices.Contains(formats, crypto.PinFormatISO4) {
		s := string(r.readUntil(";"))
		if len(s) < crypto.ISO4PANMin || len(s) > crypto.ISO4PANMax || !isDigitString(s) {
			return account{}, inputErr("invalid account number %q", s)
		}
		if !r.accept(';') {
			return account{}, inputErr("missing ';' after the account number")
		}
		return account{field: s, full: true}, nil
	}
	if slices.Contains(formats, crypto.PinFormatPLUS) {
		s, err := r.readString(18)
		if err != nil {
			return account{}, err
		}
		s = strings.ToUpper(s)
		if _, err := crypto.ISOAccount(s); err != nil {
			return account{}, inputErr("invalid 18-character account field %q", s)
		}
		return account{field: s}, nil
	}
	s, err := r.readDigits(12)
	return account{field: s}, err
}

// isoAccount returns the 12 rightmost account digits of a field already
// validated by readAccount.
func isoAccount(field string) string {
	a, _ := crypto.ISOAccount(field)
	return a
}

// pinKey is a clear PIN encryption key. A DES key forms 8-byte PIN blocks in
// the DES formats; an AES key forms 16-byte format 48 blocks, and only those.
type pinKey struct {
	key   []byte
	isAES bool
}

// readPinBlock reads an encrypted PIN block: 32H under an AES key, else 16H,
// or 'K' + 3H for a PIN block held in user storage.
func readPinBlock(r *fieldReader, isAES bool) ([]byte, error) {
	if isAES {
		return r.readKeyHex(32)
	}
	return r.readKeyHex(16)
}

// readDecTable reads a decimalisation table field: 16 characters (16N
// plaintext or 16H encrypted, per the EncryptedDecTables setting) or 'K' +
// 3H for one held in user storage. The 'L' forms belong to the AES key block
// LMK, which this command path does not support (68).
func readDecTable(r *fieldReader) (string, error) {
	switch r.peek() {
	case 'K':
		return readStoredHex(r, 16)
	case 'L':
		return "", model.Errorf(model.ErrCommandDisabled, "AES key block LMK decimalisation tables are not supported")
	}
	return r.readString(16)
}

// checkPinFormat returns 23 when the PIN block format does not suit the key:
// format 48 needs an AES key, and an AES key can only use format 48.
func checkPinFormat(k pinKey, format string) error {
	if k.isAES != (format == crypto.PinFormatISO4) {
		return model.Errorf(model.ErrPinBlockFormat, "PIN block format %s cannot be used with this key algorithm", format)
	}
	return nil
}

// decryptPIN decrypts an encrypted PIN block (one block, ECB for the DES
// formats) under a clear PIN key and extracts the PIN. A malformed block maps
// to 20/23/24 via pinErr; a cipher failure is internal (41).
func decryptPIN(k pinKey, block []byte, format string, acct account) (string, error) {
	if err := checkPinFormat(k, format); err != nil {
		return "", err
	}
	if k.isAES {
		pin, err := crypto.DecryptPinBlockISO4(k.key, block, acct.field)
		if err != nil {
			return "", pinErr(err)
		}
		return pin, nil
	}
	clear, err := crypto.DecryptECB(k.key, block)
	if err != nil {
		return "", model.Wrap(model.ErrInternal, err)
	}
	pin, err := crypto.DecodePinBlock(format, clear, acct.forFormat(format))
	if err != nil {
		return "", pinErr(err)
	}
	return pin, nil
}

// encryptPIN builds a PIN block in the given format and encrypts it under a
// clear PIN key. It returns the block as upper-case hex: 16 characters for
// the DES formats, 32 for format 48.
func encryptPIN(k pinKey, pin, format string, acct account) (string, error) {
	if err := checkPinFormat(k, format); err != nil {
		return "", err
	}
	if k.isAES {
		enc, err := crypto.EncryptPinBlockISO4(k.key, pin, acct.field)
		if err != nil {
			return "", pinErr(err)
		}
		return upperHex(enc), nil
	}
	clear, err := crypto.EncodePinBlock(format, pin, acct.forFormat(format))
	if err != nil {
		return "", pinErr(err)
	}
	enc, err := crypto.EncryptECB(k.key, clear)
	if err != nil {
		return "", model.Wrap(model.ErrInternal, err)
	}
	return upperHex(enc), nil
}

// pinKeyFor decrypts a PIN encryption key under the LMK. Key blocks may hold
// a DES or an AES key; variant LMK keys are DES.
func (h *HSM) pinKeyFor(kt model.KeyType, kf keyField, parityCode string) (pinKey, error) {
	key, isAES, err := h.workingKey(kt, kf, parityCode)
	return pinKey{key: key, isAES: isAES}, err
}

// translatePIN: CA (TPK -> ZPK) / CC (ZPK -> ZPK).
// Fields: source key, destination ZPK, max PIN length 2N, source PIN block
// (16H, or 32H under an AES key), source format 2N, destination format 2N,
// account (see account: 12N, 18 characters if a format is 04, or the full
// number and ';' if a format is 48). Both keys are under the LMK (16H
// untagged, tagged U/T/X/Y/Z, or a key block); srcType selects TPK (002) or
// ZPK (001) for the source. A key block may hold an AES key, which works only
// with format 48, while a DES key cannot use 48 (23 otherwise). The PIN is
// decrypted, checked against the maximum length, and re-encrypted in the
// destination format.
// Response: PIN length 2N, destination PIN block 16H/32H, destination format 2N.
// Errors: 10/11 source/destination key parity, 20/23/24 PIN block, format or
// length, 22 account.
func (h *HSM) translatePIN(srcType model.KeyType) handler {
	return func(_ context.Context, r *fieldReader) (model.Response, error) {
		// Parse the whole command before touching any key, so a malformed
		// field reports 15 rather than a key or PIN error.
		sf, err := r.readKey(16)
		if err != nil {
			return model.Response{}, err
		}
		df, err := r.readKey(16)
		if err != nil {
			return model.Response{}, err
		}
		maxLen, err := r.readDigits(2)
		if err != nil {
			return model.Response{}, err
		}
		pb, err := readPinBlock(r, isAESField(sf))
		if err != nil {
			return model.Response{}, err
		}
		srcFmt, err := readPinFormat(r)
		if err != nil {
			return model.Response{}, err
		}
		dstFmt, err := readPinFormat(r)
		if err != nil {
			return model.Response{}, err
		}
		account, err := readAccount(r, srcFmt, dstFmt)
		if err != nil {
			return model.Response{}, err
		}
		if err := r.finish(); err != nil {
			return model.Response{}, err
		}
		src, err := h.pinKeyFor(srcType, sf, model.ErrSourceParity)
		if err != nil {
			return model.Response{}, err
		}
		dst, err := h.pinKeyFor(model.KeyZPK, df, model.ErrDestParity)
		if err != nil {
			return model.Response{}, err
		}
		pin, err := decryptPIN(src, pb, srcFmt, account)
		if err != nil {
			return model.Response{}, err
		}
		if len(pin) > atoi(maxLen) {
			return model.Response{}, model.Errorf(model.ErrPinLength, "PIN longer than maximum %s", maxLen)
		}
		out, err := encryptPIN(dst, pin, dstFmt, account)
		if err != nil {
			return model.Response{}, err
		}
		return ok(fmt.Sprintf("%02d", len(pin)), out, dstFmt)
	}
}

// atoi converts a decimal string to an int. It does no validation: callers
// pass only fields already checked by readDigits, which avoids an
// unreachable strconv error path.
func atoi(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		n = n*10 + int(s[i]-'0')
	}
	return n
}

// decimalisationTable resolves a plaintext (16N) or encrypted (16H, under
// LMK 18-19 variant 1) decimalisation table and validates it.
//
// The table maps each hex digit 0-F of the encrypted validation data to a
// decimal digit. A table is rejected with 25 unless it is 16 decimal digits,
// no digit occurs more than 4 times and at least 8 different digits appear.
// These rules stop a host from supplying a degenerate table (for example all
// zeros) that would make every natural PIN the same and leak PIN digits.
func (h *HSM) decimalisationTable(s string) (string, error) {
	table := s
	// The field is 16 characters in both forms, so the form comes from the
	// EncryptedDecTables setting, as on a real HSM, not from the content.
	if h.settings.EncryptedDecTables {
		enc, err := hexBytes(s)
		if err != nil {
			return "", model.Errorf(model.ErrDecTable, "invalid encrypted decimalisation table")
		}
		clear, err := h.lmk.Decrypt(model.KeyDecTable, enc, crypto.SchemeZ)
		if err != nil {
			return "", model.Wrap(model.ErrDecTable, err)
		}
		// The decrypted 8 bytes, written as hex, are the 16-digit table.
		table = upperHex(clear)
	}
	if !isDigitString(table) {
		return "", model.Errorf(model.ErrDecTable, "decimalisation table is not numeric")
	}
	counts := map[byte]int{}
	for i := 0; i < len(table); i++ {
		counts[table[i]]++
		if counts[table[i]] > 4 {
			return "", model.Errorf(model.ErrDecTable, "digit occurs more than 4 times")
		}
	}
	if len(counts) < 8 {
		return "", model.Errorf(model.ErrDecTable, "fewer than 8 different digits")
	}
	return table, nil
}

// validationData builds the 16 hex digit IBM PIN validation data: either
// 12 characters with 'N' replaced by the last 5 account digits (right padded
// with 'F'), or 'P' followed by 16 hex digits.
//
// The 'N' placeholder lets the host bind the validation data to the card
// without repeating the account number. It is replaced once, by 5 digits, so a
// 12-character field with one 'N' grows to exactly 16. Without an 'N' the
// field is padded from 12 to 16 with 'F'. 'P' is a safe prefix because it
// can't start hex validation data. Malformed data returns 15.
func validationData(r *fieldReader, account string) (string, error) {
	if r.accept('P') {
		return r.readHex(16)
	}
	s, err := r.readString(12)
	if err != nil {
		return "", err
	}
	// account is the 12N field, so account[7:] is its last 5 digits.
	s = strings.ToUpper(strings.Replace(s, "N", account[7:], 1))
	if len(s) > 16 || !isHex(s) {
		return "", inputErr("invalid PIN validation data %q", s)
	}
	return s + strings.Repeat("F", 16-len(s)), nil
}

// verifyIBM: DA (TPK) / EA (ZPK).
// Fields: PIN key, PVK, max PIN length 2N, PIN block 16H (32H under an AES
// PIN key), format 2N, check length 2N, account (see account),
// decimalisation table 16N/16H, PIN validation data 12A, offset 12H.
//
// IBM 3624 verification: the PVK encrypts the validation data, the result is
// decimalised into the natural PIN, and the customer PIN minus the natural
// PIN (digit by digit, mod 10) must equal the offset in its leftmost
// check-length digits. The offset may be right padded with 'F'.
// Response: no data. Error 00 match, 01 mismatch, 02 match but the PVK is not
// single length (see below). Other errors: 20/23/24 PIN block, format or
// length (including a check length outside 4..PIN length), 25
// decimalisation table, 15 malformed validation data, 06 malformed offset.
func (h *HSM) verifyIBM(keyType model.KeyType) handler {
	return func(_ context.Context, r *fieldReader) (model.Response, error) {
		kf, err := r.readKey(16)
		if err != nil {
			return model.Response{}, err
		}
		pf, err := r.readKey(16)
		if err != nil {
			return model.Response{}, err
		}
		maxLen, err := r.readDigits(2)
		if err != nil {
			return model.Response{}, err
		}
		pb, err := readPinBlock(r, isAESField(kf))
		if err != nil {
			return model.Response{}, err
		}
		format, err := readPinFormat(r)
		if err != nil {
			return model.Response{}, err
		}
		checkLen, err := r.readDigits(2)
		if err != nil {
			return model.Response{}, err
		}
		account, err := readAccount(r, format)
		if err != nil {
			return model.Response{}, err
		}
		dt, err := readDecTable(r)
		if err != nil {
			return model.Response{}, err
		}
		val, err := validationData(r, account.iso12())
		if err != nil {
			return model.Response{}, err
		}
		offset, err := r.readHex(12)
		if err != nil {
			return model.Response{}, model.Wrap(model.ErrOffsetLength, err)
		}
		if err := r.finish(); err != nil {
			return model.Response{}, err
		}
		key, err := h.pinKeyFor(keyType, kf, model.ErrSourceParity)
		if err != nil {
			return model.Response{}, err
		}
		// In the non-PCI key type table the PVK shares key type 002 (LMK
		// 14-15 variant 0) with the TPK and TMK, hence KeyTPK.
		pvk, err := h.lmkKey(model.KeyTPK, pf, model.ErrDestParity)
		if err != nil {
			return model.Response{}, err
		}
		table, err := h.decimalisationTable(dt)
		if err != nil {
			return model.Response{}, err
		}
		pin, err := decryptPIN(key, pb, format, account)
		if err != nil {
			return model.Response{}, err
		}
		if len(pin) > atoi(maxLen) {
			return model.Response{}, model.Errorf(model.ErrPinLength, "PIN longer than maximum %s", maxLen)
		}
		match, err := crypto.IBMVerify(pvk, val, table, pin, offset, atoi(checkLen))
		if err != nil {
			return model.Response{}, pinErr(err)
		}
		if !match {
			return model.Response{ErrorCode: model.ErrVerification}, nil
		}
		if len(pvk) != 8 {
			// Warning kept for backward compatibility: PVK not single length.
			// 02 is advisory: the PIN did verify. It is only reported after a
			// match, so a host that treats 02 as success still rejects a
			// wrong PIN through 01.
			return model.Response{ErrorCode: model.ErrKeyLength, Warning: true}, nil
		}
		return ok()
	}
}

// verifyPVV: DC (TPK) / EC (ZPK).
// Fields: PIN key, PVK pair 32H/U, PIN block 16H (32H under an AES PIN key),
// format 2N, account (see account), PVKI 1N, PVV 4N.
//
// Visa PVV: the PVV is recomputed from the rightmost 11 account digits, the
// PVK index (PVKI) and the leftmost 4 PIN digits under the PVK pair, then
// compared with the PVV the host holds. The PVK pair must be double length
// (27 otherwise).
// Response: no data. Error 00 match, 01 mismatch; 20/23/24 for PIN block,
// format or length problems.
func (h *HSM) verifyPVV(keyType model.KeyType) handler {
	return func(_ context.Context, r *fieldReader) (model.Response, error) {
		kf, err := r.readKey(16)
		if err != nil {
			return model.Response{}, err
		}
		pf, err := r.readKey(32)
		if err != nil {
			return model.Response{}, err
		}
		pb, err := readPinBlock(r, isAESField(kf))
		if err != nil {
			return model.Response{}, err
		}
		format, err := readPinFormat(r)
		if err != nil {
			return model.Response{}, err
		}
		account, err := readAccount(r, format)
		if err != nil {
			return model.Response{}, err
		}
		pvki, err := r.readDigits(1)
		if err != nil {
			return model.Response{}, err
		}
		pvv, err := r.readDigits(4)
		if err != nil {
			return model.Response{}, err
		}
		if err := r.finish(); err != nil {
			return model.Response{}, err
		}
		key, err := h.pinKeyFor(keyType, kf, model.ErrSourceParity)
		if err != nil {
			return model.Response{}, err
		}
		// PVK pair: key type 002, like the IBM PVK.
		pvk, err := h.lmkKey(model.KeyTPK, pf, model.ErrDestParity)
		if err != nil {
			return model.Response{}, err
		}
		if len(pvk) != 16 {
			return model.Response{}, model.Errorf(model.ErrIncompatibleLength, "PVK pair must be double length")
		}
		pin, err := decryptPIN(key, pb, format, account)
		if err != nil {
			return model.Response{}, err
		}
		got, err := crypto.VisaPVV(pvk, account.iso12(), pvki[0], pin)
		if err != nil {
			return model.Response{}, pinErr(err)
		}
		if got != pvv {
			return model.Response{ErrorCode: model.ErrVerification}, nil
		}
		return ok()
	}
}

// isDigitString reports whether s is non-empty and contains only 0-9.
func isDigitString(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// hexBytes decodes a hex string that is already in memory, reusing the
// fieldReader so that validation and error codes match the command parsers.
func hexBytes(s string) ([]byte, error) {
	r := newReader([]byte(s))
	return r.readHexBytes(len(s))
}
