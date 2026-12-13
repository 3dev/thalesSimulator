package service

import (
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/3dev/thalesSimulator/model"
)

// fieldReader is a cursor over a command body.
//
// Host command fields are positional and mostly fixed-length, with no
// separators except a few delimiters (';', '~', '%'). Handlers therefore read
// fields strictly in order and call finish at the end, so a field of the wrong
// length shows up as error 15 rather than being silently mis-parsed.
type fieldReader struct {
	b   []byte
	pos int
	// lmks is the set of loaded LMK identifiers ('%' + 2N); lmkID is the
	// identifier the command selected, "" when it gave none.
	lmks  map[string]bool
	lmkID string
	// variantOnly marks a command that only works with the Variant LMK:
	// selecting a key block LMK gives A1.
	variantOnly bool
	// storage resolves 'K' + index references to user storage.
	storage *userStorage
}

// variantLMKs is the LMK set of a simulator with only the Variant LMK (ID 00).
var variantLMKs = map[string]bool{"00": true}

func newReader(b []byte) *fieldReader { return &fieldReader{b: b, lmks: variantLMKs} }

// inputErr returns an error carrying code 15 (invalid input data).
func inputErr(format string, args ...any) error {
	return model.Errorf(model.ErrInvalidInput, format, args...)
}

// remaining returns the number of unread bytes.
func (r *fieldReader) remaining() int { return len(r.b) - r.pos }

// peek returns the next byte, or 0 at the end.
func (r *fieldReader) peek() byte {
	if r.pos >= len(r.b) {
		return 0
	}
	return r.b[r.pos]
}

// readN reads n raw bytes. The result aliases the body; error 15 if fewer than
// n bytes remain.
func (r *fieldReader) readN(n int) ([]byte, error) {
	if n < 0 || r.remaining() < n {
		return nil, inputErr("need %d bytes at offset %d, have %d", n, r.pos, r.remaining())
	}
	out := r.b[r.pos : r.pos+n]
	r.pos += n
	return out, nil
}

// readString reads n bytes as a string.
func (r *fieldReader) readString(n int) (string, error) {
	b, err := r.readN(n)
	return string(b), err
}

// readDigits reads n decimal digits.
func (r *fieldReader) readDigits(n int) (string, error) {
	s, err := r.readString(n)
	if err != nil {
		return "", err
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return "", inputErr("expected %d digits, got %q", n, s)
		}
	}
	return s, nil
}

// readHex reads n hex characters and returns them upper-cased. Lower case is
// accepted on input for leniency; output is always upper case.
func (r *fieldReader) readHex(n int) (string, error) {
	s, err := r.readString(n)
	if err != nil {
		return "", err
	}
	s = strings.ToUpper(s)
	if !isHex(s) {
		return "", inputErr("expected %d hex characters, got %q", n, s)
	}
	return s, nil
}

// readHexBytes reads n hex characters and decodes them.
func (r *fieldReader) readHexBytes(n int) ([]byte, error) {
	s, err := r.readHex(n)
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(s)
}

// readHexInt reads n hex characters as an unsigned integer.
func (r *fieldReader) readHexInt(n int) (int, error) {
	s, err := r.readHex(n)
	if err != nil {
		return 0, err
	}
	v := 0
	for i := 0; i < len(s); i++ {
		v = v*16 + hexVal(s[i])
	}
	return v, nil
}

// readUntil reads up to (not including) the first byte in stop, or to the end.
// It is used for variable-length fields ended by a delimiter, such as the
// PAN before ';' (CW/CY) or MAC data before '~'. The stop byte is left unread.
func (r *fieldReader) readUntil(stop string) []byte {
	start := r.pos
	for r.pos < len(r.b) && strings.IndexByte(stop, r.b[r.pos]) < 0 {
		r.pos++
	}
	return r.b[start:r.pos]
}

// accept consumes c if it is the next byte.
func (r *fieldReader) accept(c byte) bool {
	// The remaining check matters for accept(0): peek returns 0 at the end.
	if r.peek() == c && r.remaining() > 0 {
		r.pos++
		return true
	}
	return false
}

// keyField is a key as it appears in a command: scheme tag (0 for untagged)
// and ciphertext, or for a key block ('S' or 'R') the block text after the tag.
type keyField struct {
	Tag    byte
	Cipher []byte
	Block  string
}

// isKeyBlock reports whether the field holds a key block.
func (k keyField) isKeyBlock() bool { return k.Tag == 'S' || k.Tag == 'R' }

// readKey reads an encrypted key. Tagged keys (U, T, X, Y, Z) have a length
// fixed by the tag; an untagged key is plainChars hex characters (16 or 32).
// The untagged length cannot be inferred from the data, because the next
// field may also be hex, so each command passes the length its layout defines
// (16 for most working keys, 32 for CVK pairs, zmkChars for ZMKs).
//
// A key block ('S' or 'R') has its length in header bytes 1-4, so it is
// read whole and decoded later, when the LMK or wrapping key is known.
//
// A key in user storage is referenced by its scheme tag (none for a
// single-length key) + 'K' + 3H index, or 'SK' + 3H for a key block.
//
// Errors: 12/21 for a user storage reference with nothing stored or a bad
// index; 26 for the GISKE scheme 'V' and the CBC/AES transport schemes (M,
// O, P, W); 15 for bad hex or a short field.
func (r *fieldReader) readKey(plainChars int) (keyField, error) {
	switch c := r.peek(); c {
	case 'U', 'X':
		r.pos++
		b, err := r.readKeyHex(32)
		return keyField{Tag: c, Cipher: b}, err
	case 'T', 'Y':
		r.pos++
		b, err := r.readKeyHex(48)
		return keyField{Tag: c, Cipher: b}, err
	case 'Z':
		r.pos++
		b, err := r.readKeyHex(16)
		return keyField{Tag: c, Cipher: b}, err
	case 'K':
		b, err := r.readKeyHex(plainChars)
		return keyField{Cipher: b}, err
	case 'S', 'R':
		return r.readKeyBlock(c)
	case 'V':
		return keyField{}, model.Errorf(model.ErrKeyScheme, "key scheme %q is not supported", c)
	case 'M', 'O', 'P', 'W':
		// CBC (M/O) and AES (P/W) transport schemes.
		return keyField{}, model.Errorf(model.ErrKeyScheme, "key scheme %q is not supported", c)
	default:
		b, err := r.readHexBytes(plainChars)
		return keyField{Cipher: b}, err
	}
}

// readKeyHex reads n hex characters of an encrypted key, or the same from
// user storage when the field is 'K' + 3H.
func (r *fieldReader) readKeyHex(n int) ([]byte, error) {
	if r.peek() != 'K' {
		return r.readHexBytes(n)
	}
	s, err := readStoredHex(r, n)
	if err != nil {
		return nil, err
	}
	return hexBytes(s)
}

// readKeyBlock reads a key block after its tag: version (1), then the total
// length (4N) that counts every character from the version on.
func (r *fieldReader) readKeyBlock(tag byte) (keyField, error) {
	r.pos++
	if tag == 'S' && r.peek() == 'K' {
		r.pos++
		idx, err := readIndex(r)
		if err != nil {
			return keyField{}, err
		}
		if r.storage == nil {
			return keyField{}, model.Errorf(model.ErrUserStorage, "no user storage")
		}
		b, err := r.storage.textAt(idx)
		if err != nil {
			return keyField{}, err
		}
		return keyField{Tag: tag, Block: b}, nil
	}
	if r.remaining() < 5 {
		return keyField{}, inputErr("key block truncated at offset %d", r.pos)
	}
	n, err := strconv.Atoi(string(r.b[r.pos+1 : r.pos+5]))
	if err != nil || n < 5 || !isDigitsOnly(r.b[r.pos+1:r.pos+5]) {
		return keyField{}, model.Errorf(model.ErrKeyBlockFormat, "invalid key block length %q", r.b[r.pos+1:r.pos+5])
	}
	b, err := r.readString(n)
	if err != nil {
		return keyField{}, err
	}
	return keyField{Tag: tag, Block: b}, nil
}

// isDigitsOnly reports whether b holds only decimal digits.
func isDigitsOnly(b []byte) bool {
	for _, c := range b {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// readAtalla reads an optional 1 or 2 digit Atalla variant, returning 0 (no
// variant) when absent. It can be optional without a delimiter because the
// field that may follow it always starts with a non-digit (';', '~', '%') or
// the body ends.
func (r *fieldReader) readAtalla() int {
	v, n := 0, 0
	for n < 2 && r.peek() >= '0' && r.peek() <= '9' && r.remaining() > 0 {
		v = v*10 + int(r.b[r.pos]-'0')
		r.pos++
		n++
	}
	return v
}

// readOptions reads an optional ';' block of n single-character fields.
// If the block is absent, every field defaults to '0'. If ';' is present, all
// n characters must follow (error 15 otherwise).
//
// In the key management commands the three fields are, in order, the key
// scheme for the ZMK/TMK side, the key scheme for the LMK side, and the KCV
// type; '0' means the default behaviour (untagged keys, 16-digit KCV), which
// is what older hosts that never send ';' expect.
func (r *fieldReader) readOptions(n int) ([]byte, error) {
	opts := []byte(strings.Repeat("0", n))
	if !r.accept(';') {
		return opts, nil
	}
	b, err := r.readN(n)
	if err != nil {
		return nil, err
	}
	copy(opts, b)
	return opts, nil
}

// readLMKID consumes an optional '%' + 2N LMK identifier, which selects one
// of the loaded LMKs, and records it in lmkID. An identifier that is not
// loaded returns 13.
func (r *fieldReader) readLMKID() error {
	if !r.accept('%') {
		return nil
	}
	id, err := r.readDigits(2)
	if err != nil {
		return err
	}
	if !r.lmks[id] {
		return model.Errorf(model.ErrLMKIdentifier, "LMK identifier %s not loaded", id)
	}
	if r.variantOnly && id != "00" {
		return model.Errorf(model.ErrLMKScheme, "LMK %s is a key block LMK", id)
	}
	r.lmkID = id
	return nil
}

// finish consumes the optional '~' and '%' + LMK identifier suffix and
// verifies that no unexpected data remains.
//
// '~' is a delimiter some commands place before trailing optional fields; it
// carries no data here. '%' + 2N selects one of the loaded LMKs (see
// readLMKID). Leftover bytes return 15 so layout mistakes are not hidden.
func (r *fieldReader) finish() error {
	r.accept('~')
	if err := r.readLMKID(); err != nil {
		return err
	}
	if r.remaining() != 0 {
		return inputErr("unexpected trailing data %q", r.b[r.pos:])
	}
	return nil
}

// isHex reports whether s contains only hex digits (either case).
func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if hexVal(s[i]) < 0 {
			return false
		}
	}
	return true
}

// hexVal returns the value of a hex digit, or -1 if c is not one.
func hexVal(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	}
	return -1
}
