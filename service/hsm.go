package service

import (
	"bytes"
	"context"
	"encoding/hex"
	"log/slog"
	"strings"
	"time"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// Settings holds the HSM security settings the simulator honours.
type Settings struct {
	// DoubleLengthZMK makes untagged ZMK fields 32 hex characters (CS console setting).
	DoubleLengthZMK bool
	// EncryptedDecTables mirrors the real HSM's security setting for
	// decimalisation tables: when true, DA/EA tables must be 16H encrypted
	// under LMK 18-19 variant 1; when false they must be 16N plaintext.
	// A fixed setting replaces guessing the form from the field's content,
	// which misread an encrypted table whose hex happened to be all digits.
	EncryptedDecTables bool
	// FirmwareVersion is reported by NC.
	FirmwareVersion string
	// KeyBlockLMKs are the loaded key block LMKs (at most one 3DES and one
	// AES), alongside the Variant LMK.
	KeyBlockLMKs []*KeyBlockLMK
	// PINLength is the longest PIN the LMK-encrypted PIN format holds; such
	// a PIN is PINLength+1 digits. Zero means 4.
	PINLength int
	// PrinterDir is the directory PIN mailers are written to; empty means no
	// printer is attached.
	PrinterDir string
	// ClearPINs enables BA and NG, which take or return clear PINs.
	ClearPINs bool
	// MaxConnections is the host connection limit NO reports.
	MaxConnections int
	// UserStorageBlock is the user storage block size: 'S', 'D' or 'T'
	// (16, 32 or 48 hex characters) or 'V' (variable). Zero means 'S'.
	UserStorageBlock byte
	// TestLMKIDs lists the loaded LMKs that are the published test LMKs,
	// which JK reports as test LMKs.
	TestLMKIDs []string
}

// handler executes one host command. r is positioned at the first field after
// the 2-character command code. Failures are returned as an error carrying a
// HSM error code (model.Errorf/Wrap); Handle turns that into the
// response. A handler only builds a Response itself for success or for an
// advisory code that must still carry data (FA/A6 error 01).
type handler func(ctx context.Context, r *fieldReader) (model.Response, error)

// HSM implements CommandService.
type HSM struct {
	lmk LMKProvider
	// old is the LMK in key change storage, used only by the old-to-new LMK
	// translation commands (AA/AC/KC/GE/AY). nil means none is loaded (error 33).
	old      LMKProvider
	settings Settings
	handlers map[string]handler
	// printer is the print format and mailer state of the print commands.
	printer printerState
	// kbLMKs are the key block LMKs; lmkIDs is the set of every loaded LMK
	// identifier, the Variant LMK's included.
	kbLMKs []*KeyBlockLMK
	lmkIDs map[string]bool
	// stats is the utilization and health data of the J commands; network
	// reports the host connections for NI (nil: none).
	stats   *stats
	network NetworkMonitor
	// storage is the user storage area (LA, LE and 'K' references).
	storage *userStorage
	// weak holds the global excluded PIN tables (BM).
	weak weakPINs
}

// NewHSM builds the command service. old is the LMK in key change storage
// used by the old-to-new LMK translation commands; it may be nil.
func NewHSM(lmk, old LMKProvider, s Settings) *HSM {
	if s.FirmwareVersion == "" {
		s.FirmwareVersion = "0001-SIM0"
	}
	h := &HSM{lmk: lmk, old: old, settings: s, kbLMKs: s.KeyBlockLMKs, lmkIDs: map[string]bool{VariantLMKID: true},
		stats: newStats(time.Now), storage: newUserStorage(s.UserStorageBlock)}
	for _, l := range s.KeyBlockLMKs {
		h.lmkIDs[l.id] = true
	}
	// Each command group registers its own codes into the same map; the map is
	// never modified after construction, so concurrent connections can share it.
	h.handlers = map[string]handler{"NC": h.diagnostics}
	h.registerKeyManagement()
	h.registerKeyBlock()
	h.registerMAC()
	h.registerData()
	h.registerDUKPT()
	h.registerPIN()
	h.registerCard()
	h.registerEMV()
	h.registerAsym()
	h.registerTR34()
	h.registerSchemeEMV()
	h.registerMailer()
	h.registerLMKPIN()
	h.registerStatus()
	h.registerUserStorage()
	h.registerMorePIN()
	h.registerMoreKeys()
	h.registerHMAC()
	return h
}

// Supported implements CommandService.
func (h *HSM) Supported(code string) bool {
	_, ok := h.handlers[code]
	return ok
}

// Handle implements CommandService. Unknown codes return 68 (command
// disabled), which is what a real HSM answers for a command that is not
// licensed or enabled. A handler error is reduced to its error code (41 if it
// carries none); the detail is only logged, because the host protocol has no
// room for a message.
func (h *HSM) Handle(ctx context.Context, code string, body []byte) model.Response {
	fn, ok := h.handlers[code]
	if !ok {
		slog.DebugContext(ctx, "command not supported", "code", code)
		return model.Response{ErrorCode: model.ErrCommandDisabled}
	}
	r := newReader(body)
	r.lmks = h.lmkIDs
	r.storage = h.storage
	start := time.Now()
	resp, err := fn(ctx, r)
	h.stats.record(code, start, time.Since(start))
	if err != nil {
		ec := model.CodeOf(err)
		slog.DebugContext(ctx, "command failed", "code", code, "error_code", ec, "error", err)
		return model.Response{ErrorCode: ec}
	}
	if resp.ErrorCode == "" {
		resp.ErrorCode = model.ErrNone
	}
	return resp
}

// ok builds a successful response from concatenated string fields. Response
// fields are fixed-length or self-delimiting (tagged keys), so no separators
// are inserted.
func ok(fields ...string) (model.Response, error) {
	return model.Response{ErrorCode: model.ErrNone, Data: []byte(strings.Join(fields, ""))}, nil
}

// diagnostics serves NC (perform diagnostics). An optional LMK type digit
// selects the LMK whose check value is returned: '0' (the default) the
// current LMK, '1' the one in key change storage (33 if none is loaded).
// The response is the 16H LMK check value followed by the firmware version.
func (h *HSM) diagnostics(_ context.Context, r *fieldReader) (model.Response, error) {
	lmk := h.lmk
	switch {
	case r.accept('0'):
	case r.accept('1'):
		old, err := h.oldLMK()
		if err != nil {
			return model.Response{}, err
		}
		lmk = old
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	return ok(lmk.CheckValue(), h.settings.FirmwareVersion)
}

// --- key helpers ---------------------------------------------------------

// fieldScheme returns the cryptographic scheme for a key field.
//
// Scheme tags: Z = single length (8 bytes), U/T = double/triple length with
// the per-part variant applied to the KEK, X/Y = double/triple length
// in plain ECB (X9.17, no variant). An untagged key has its scheme inferred
// from its length: untagged double/triple-length keys are encrypted
// without the variant, so they map to X/Y rather than U/T.
func fieldScheme(kf keyField) byte {
	if kf.Tag != 0 {
		return kf.Tag
	}
	switch len(kf.Cipher) {
	case 16:
		return crypto.SchemeX
	case 24:
		return crypto.SchemeY
	default:
		return crypto.SchemeZ
	}
}

// decryptLMK decrypts a key under an LMK and enforces odd parity.
//
// Every DES key stored under the LMK was generated or imported with odd
// parity, so even parity after decryption means the ciphertext is wrong or was
// supplied with the wrong key type. Like a real HSM this is reported as a
// parity error; parityCode lets the caller choose 10 (source/first key) or 11
// (destination/second key). A length that does not match the scheme gives 15.
func decryptLMK(lmk LMKProvider, kt model.KeyType, kf keyField, parityCode string) ([]byte, error) {
	if kf.isKeyBlock() {
		return nil, model.Errorf(model.ErrKeyScheme, "key scheme %q needs a key block LMK", kf.Tag)
	}
	clear, err := lmk.Decrypt(kt, kf.Cipher, fieldScheme(kf))
	if err != nil {
		return nil, model.Wrap(model.ErrInvalidInput, err)
	}
	if !crypto.IsOddParity(clear) {
		return nil, model.Errorf(parityCode, "key type %s parity error", kt)
	}
	return clear, nil
}

// lmkKey decrypts a key under the current LMK: the Variant LMK for a
// variant key, or a key block LMK for an 'S' key block, whose usage must
// match the key type the command expects (see kbKey).
func (h *HSM) lmkKey(kt model.KeyType, kf keyField, parityCode string) ([]byte, error) {
	if kf.Tag == 'S' {
		return h.kbKey(kt, kf, parityCode)
	}
	return decryptLMK(h.lmk, kt, kf, parityCode)
}

// oldLMK returns the LMK in key change storage, or error 33 if none is loaded.
func (h *HSM) oldLMK() (LMKProvider, error) {
	if h.old == nil {
		return nil, model.Errorf(model.ErrKeyChangeStorage, "no old LMK loaded in key change storage")
	}
	return h.old, nil
}

// zmkChars is the length of an untagged ZMK field: 32H when the "double
// length ZMKs" security setting is on, otherwise 16H. Tagged ZMKs ignore it.
func (h *HSM) zmkChars() int {
	if h.settings.DoubleLengthZMK {
		return 32
	}
	return 16
}

// zmkKey decrypts a ZMK under LMK 04-05 and applies an Atalla variant.
// A ZMK parity failure is always error 10. The Atalla variant (0 = none) lets
// the HSM exchange keys with Atalla peers, which encrypt working keys under a
// modified ZMK; see crypto.ApplyAtallaVariant for the modification used.
func (h *HSM) zmkKey(kf keyField, atalla int) ([]byte, error) {
	k, err := h.lmkKey(model.KeyZMK, kf, model.ErrSourceParity)
	if err != nil {
		return nil, err
	}
	return crypto.ApplyAtallaVariant(k, atalla), nil
}

// decryptKEK decrypts a key encrypted under a ZMK/TMK. Parity is not checked
// here: callers decide whether a bad-parity imported key is rejected (11) or
// corrected with advisory 01 (FA, A6). A scheme/length mismatch gives 26.
func decryptKEK(kek []byte, kf keyField) ([]byte, error) {
	clear, err := crypto.DecryptUnderKEK(kek, kf.Cipher, fieldScheme(kf))
	if err != nil {
		return nil, model.Wrap(model.ErrKeyScheme, err)
	}
	return clear, nil
}

// resolveScheme maps a key scheme option ('0', 'Z', 'U', 'T', 'X', 'Y') and a
// clear key length to the cryptographic scheme and the output tag (0 = none).
// Error 26 if the option is unknown or does not fit the key length.
func resolveScheme(opt byte, keyLen int) (scheme, tag byte, err error) {
	want := 0
	switch opt {
	// '0' (and an absent option) and 'Z' mean untagged output: the
	// key is written without a tag and encrypted the way an untagged field of
	// that length would be decrypted (see fieldScheme), so it round-trips.
	case 0, '0', 'Z':
		return fieldScheme(keyField{Cipher: make([]byte, keyLen)}), 0, nil
	case 'U', 'X':
		want = 16
	case 'T', 'Y':
		want = 24
	default:
		return 0, 0, model.Errorf(model.ErrKeyScheme, "invalid key scheme %q", opt)
	}
	if keyLen != want {
		return 0, 0, model.Errorf(model.ErrKeyScheme, "key scheme %q incompatible with %d byte key", opt, keyLen)
	}
	return opt, opt, nil
}

// schemeKeyLen returns the key length in bytes implied by a key scheme option;
// '0' gives def. Generation commands use it to choose the length of a new key
// from the LMK scheme option (e.g. HC/IA default to single length).
func schemeKeyLen(opt byte, def int) (int, error) {
	switch opt {
	case 0, '0':
		return def, nil
	case 'Z':
		return 8, nil
	case 'U', 'X':
		return 16, nil
	case 'T', 'Y':
		return 24, nil
	}
	return 0, model.Errorf(model.ErrKeyScheme, "invalid key scheme %q", opt)
}

// encodeTagged formats an encrypted key as upper-case hex, prefixed with its
// scheme tag unless tag is 0.
func encodeTagged(tag byte, enc []byte) string {
	s := strings.ToUpper(hex.EncodeToString(enc))
	if tag != 0 {
		return string(tag) + s
	}
	return s
}

// encodeLMK encrypts a clear key under the LMK and formats it as a key field.
func (h *HSM) encodeLMK(kt model.KeyType, clear []byte, opt byte) (string, error) {
	return encodeWithLMK(h.lmk, kt, clear, opt)
}

// encodeWithLMK is encodeLMK for an explicit LMK. Encryption failures are
// internal (41) because resolveScheme has already validated the length.
func encodeWithLMK(lmk LMKProvider, kt model.KeyType, clear []byte, opt byte) (string, error) {
	scheme, tag, err := resolveScheme(opt, len(clear))
	if err != nil {
		return "", err
	}
	enc, err := lmk.Encrypt(kt, clear, scheme)
	if err != nil {
		return "", model.Wrap(model.ErrInternal, err)
	}
	return encodeTagged(tag, enc), nil
}

// encodeKEK encrypts a clear key under a ZMK/TMK and formats it as a key field.
func encodeKEK(kek, clear []byte, opt byte) (string, error) {
	scheme, tag, err := resolveScheme(opt, len(clear))
	if err != nil {
		return "", err
	}
	enc, err := crypto.EncryptUnderKEK(kek, clear, scheme)
	if err != nil {
		return "", model.Wrap(model.ErrKeyScheme, err)
	}
	return encodeTagged(tag, enc), nil
}

// kcv returns a key check value of the given number of hex digits: the
// leftmost digits of the key encrypting a block of zeros. Callers pass keys
// that have already been validated, so a failure falls back to zeros instead
// of an error.
func kcv(key []byte, digits int) string {
	v, err := crypto.CheckValue(key, digits)
	if err != nil {
		return strings.Repeat("0", digits)
	}
	return v
}

// kcvDigits maps the common Key Check Value Type option: '0' -> 16, '1' -> 6.
// '0' is also the default when the ';' option block is absent. Anything else
// is error 15.
func kcvDigits(opt byte) (int, error) {
	switch opt {
	case 0, '0':
		return 16, nil
	case '1':
		return 6, nil
	}
	return 0, inputErr("invalid key check value type %q", opt)
}

// newKey generates a random odd-parity key.
func newKey(n int) ([]byte, error) {
	k, err := crypto.RandomKey(n)
	if err != nil {
		return nil, model.Wrap(model.ErrInternal, err)
	}
	return k, nil
}

// isZero reports whether b is all zero bytes. Imports reject an all-zero key,
// which would otherwise pass once parity is fixed.
func isZero(b []byte) bool { return len(bytes.Trim(b, "\x00")) == 0 }

// upperHex encodes b as upper-case hex, the case the host protocol uses.
func upperHex(b []byte) string { return strings.ToUpper(hex.EncodeToString(b)) }
