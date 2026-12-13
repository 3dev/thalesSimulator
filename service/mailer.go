package service

import (
	"context"
	"crypto/rand"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// PIN mailers: JA generates a random PIN encrypted under the LMK; PA and PC
// load a print format; LI loads the words for the PIN digits; PE prints a PIN
// mailer and OA a PIN solicitation mailer. Printed forms are written as files
// to the printer directory (Settings.PrinterDir); with none configured the
// print commands answer 16 after the "before printing" response.
//
// The LMK-encrypted PIN uses a construction of the simulator's own, as the
// real algorithm is not public: PINLength+1 decimal digits, the first
// holding the PIN length minus 4 and the rest the PIN followed by zeros,
// each added modulo 10 to a key stream derived from the account number
// under LMK pair 02-03.

// Mailer error codes.
const (
	errExcludedLength = "81" // JA: excluded PIN length differs from the PIN length
)

// lmkPINPair is LMK pair 02-03, which protects LMK-encrypted PINs. It has no
// key type code, so key types for it are built directly.
const lmkPINPair = 1

// printerState is the HSM's single print format, PIN words and the held
// first mailer of a 2-up form. It is shared by all connections.
type printerState struct {
	mu      sync.Mutex
	format  []formToken
	loaded  bool
	words   [10]string
	pending *mailerData
	seq     int
}

// registerMailer installs the PIN mailer handlers.
func (h *HSM) registerMailer() {
	h.printer.words = defaultPINWords
	h.handlers["JA"] = h.generatePIN
	h.handlers["PA"] = h.loadFormat(false)
	h.handlers["PC"] = h.loadFormat(true)
	h.handlers["LI"] = h.loadPINWords
	h.handlers["PE"] = h.printPINMailer
	h.handlers["OA"] = h.printSolicitation
}

// maxPINLength is the longest PIN the LMK-encrypted PIN format holds.
func (h *HSM) maxPINLength() int {
	if h.settings.PINLength == 0 {
		return 4
	}
	return h.settings.PINLength
}

// lmkPINDigits is the length of an LMK-encrypted PIN.
func (h *HSM) lmkPINDigits() int { return h.maxPINLength() + 1 }

// lmkDigits derives n decimal digits from 16 hex digits under LMK pair
// 02-03 with the given variant: the block is encrypted and decimalised.
func (h *HSM) lmkDigits(variant int, block string, n int) (string, error) {
	return lmkDigitsUnder(h.lmk, variant, block, n)
}

// lmkDigitsUnder is lmkDigits under a given LMK, such as the one in key
// change storage.
func lmkDigitsUnder(l LMKProvider, variant int, block string, n int) (string, error) {
	b, err := hexBytes(block)
	if err != nil {
		return "", internal(err)
	}
	c, err := l.EncryptData(model.KeyType{PairIndex: lmkPINPair, Variant: variant}, b)
	if err != nil {
		return "", internal(err)
	}
	return crypto.Decimalise(upperHex(c), n), nil
}

// accountStream is the key stream for an account's LMK-encrypted PIN under
// a given LMK.
func accountStream(l LMKProvider, acct string) (string, error) {
	return lmkDigitsUnder(l, 0, "0000"+acct, 16)
}

// encryptLMKPIN encrypts a PIN under the LMK, bound to the 12-digit account.
//
// A PIN the format cannot hold (under 4 digits or over the configured PIN
// length) returns 24.
func (h *HSM) encryptLMKPIN(pin, acct string) (string, error) {
	if len(pin) < 4 || len(pin) > h.maxPINLength() {
		return "", model.Errorf(model.ErrPinLength, "a %d-digit PIN does not fit the LMK-encrypted PIN format", len(pin))
	}
	ks, err := accountStream(h.lmk, acct)
	if err != nil {
		return "", err
	}
	n := h.lmkPINDigits()
	plain := strconv.Itoa(len(pin)-4) + pin + strings.Repeat("0", n-1-len(pin))
	out := make([]byte, n)
	for i := range out {
		out[i] = '0' + (plain[i]-'0'+ks[i]-'0')%10
	}
	return string(out), nil
}

// decryptLMKPIN reverses encryptLMKPIN. A value that does not decrypt to a
// valid PIN for the account returns 20.
func (h *HSM) decryptLMKPIN(enc, acct string) (string, error) {
	return decryptLMKPINUnder(h.lmk, enc, acct)
}

// decryptLMKPINUnder is decryptLMKPIN under a given LMK.
func decryptLMKPINUnder(l LMKProvider, enc, acct string) (string, error) {
	ks, err := accountStream(l, acct)
	if err != nil {
		return "", err
	}
	plain := make([]byte, len(enc))
	for i := range plain {
		plain[i] = '0' + (enc[i]-'0'+10-(ks[i]-'0'))%10
	}
	n := int(plain[0]-'0') + 4
	if n > len(enc)-1 || strings.Trim(string(plain[1+n:]), "0") != "" {
		return "", model.Errorf(model.ErrPinBlock, "LMK-encrypted PIN does not decrypt to a valid PIN")
	}
	return string(plain[1 : 1+n]), nil
}

// referenceNumber is the 12-digit number printed in place of the account.
func (h *HSM) referenceNumber(acct string) (string, error) {
	return h.lmkDigits(1, "0000"+acct, 12)
}

// referenceCheck is the 12-digit check value on a reference number.
func (h *HSM) referenceCheck(ref string) (string, error) {
	return h.lmkDigits(2, ref+"0000", 12)
}

// pinCheck is the check value on a PIN and account, as long as an
// LMK-encrypted PIN.
func (h *HSM) pinCheck(pin, acct string) (string, error) {
	block := pin + strings.Repeat("F", 12-len(pin)) + acct[8:]
	return h.lmkDigits(3, block, h.lmkPINDigits())
}

// readMailerAccount reads the 12N account field. Under the AES key block
// LMK the field is instead the full account number and ';' (followed in PE
// by 'M' and the PIN block); the simulator does not support that form (68).
func readMailerAccount(r *fieldReader, pinFollows bool) (string, error) {
	acct, err := r.readDigits(12)
	if err != nil {
		return "", err
	}
	i := r.pos
	for i < len(r.b) && i-r.pos <= 7 && r.b[i] >= '0' && r.b[i] <= '9' {
		i++
	}
	if i-r.pos <= 7 && i < len(r.b) && r.b[i] == ';' && (!pinFollows || (i+1 < len(r.b) && r.b[i+1] == 'M')) {
		return "", model.Errorf(model.ErrCommandDisabled, "LMK-encrypted PINs under the AES key block LMK are not supported")
	}
	return acct, nil
}

// checkPINLMK rejects the AES key block LMK, whose LMK-encrypted PIN form
// the simulator does not support (68).
func checkPINLMK(r *fieldReader) error {
	if r.lmkID == KeyBlockAESID {
		return model.Errorf(model.ErrCommandDisabled, "LMK-encrypted PINs under the AES key block LMK are not supported")
	}
	return nil
}

// randomPIN returns n random decimal digits.
func randomPIN(n int) (string, error) {
	b := make([]byte, n)
	for i := range b {
		d, err := rand.Int(rand.Reader, big.NewInt(10))
		if err != nil {
			return "", internal(err)
		}
		b[i] = '0' + byte(d.Int64())
	}
	return string(b), nil
}

// generatePIN: JA. Fields: account 12N, [PIN length 2N (04-12, default 04)],
// [`*` excluded PIN count 2N, excluded PIN length 2N and the excluded PINs].
// The PIN length may not exceed the configured PIN length (24); excluded
// PINs of another length return 81.
// Response: the PIN encrypted under the LMK (PINLength+1 digits).
func (h *HSM) generatePIN(_ context.Context, r *fieldReader) (model.Response, error) {
	acct, err := readMailerAccount(r, false)
	if err != nil {
		return model.Response{}, err
	}
	n := 4
	if p := r.peek(); p >= '0' && p <= '9' {
		s, err := r.readDigits(2)
		if err != nil {
			return model.Response{}, err
		}
		n = atoi(s)
	}
	if n < 4 || n > 12 {
		return model.Response{}, model.Errorf(model.ErrPinLength, "PIN length %d outside 4..12", n)
	}
	excluded := map[string]bool{}
	if r.accept('*') {
		c, err := r.readDigits(2)
		if err != nil {
			return model.Response{}, err
		}
		if count := atoi(c); count > 0 {
			l, err := r.readDigits(2)
			if err != nil {
				return model.Response{}, err
			}
			el := atoi(l)
			if el < 4 || el > 12 {
				return model.Response{}, inputErr("excluded PIN length %d outside 4..12", el)
			}
			for range count {
				p, err := r.readDigits(el)
				if err != nil {
					return model.Response{}, err
				}
				excluded[p] = true
			}
			if el != n {
				return model.Response{}, model.Errorf(errExcludedLength, "excluded PIN length %d differs from PIN length %d", el, n)
			}
		}
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if err := checkPINLMK(r); err != nil {
		return model.Response{}, err
	}
	if n > h.maxPINLength() {
		return model.Response{}, model.Errorf(model.ErrPinLength, "PIN length %d exceeds the configured %d", n, h.maxPINLength())
	}
	var pin string
	for {
		if pin, err = randomPIN(n); err != nil {
			return model.Response{}, err
		}
		if !excluded[pin] && !h.weak.contains(pin) {
			break
		}
	}
	enc, err := h.encryptLMKPIN(pin, acct)
	if err != nil {
		return model.Response{}, err
	}
	return ok(enc)
}

// loadFormat: PA (replace the print format) and PC (append to it). The data
// is the rest of the message. A malformed symbol, a format above 299 symbols
// or PC without a PA return 15.
func (h *HSM) loadFormat(appendMode bool) handler {
	return func(_ context.Context, r *fieldReader) (model.Response, error) {
		data := string(r.readUntil(""))
		tokens, err := parseForm(data)
		if err != nil {
			return model.Response{}, inputErr("%v", err)
		}
		p := &h.printer
		p.mu.Lock()
		defer p.mu.Unlock()
		if appendMode {
			if !p.loaded {
				return model.Response{}, inputErr("PC must follow PA")
			}
			tokens = append(append([]formToken(nil), p.format...), tokens...)
		}
		if formSize(tokens) > maxFormSymbols {
			return model.Response{}, inputErr("print format exceeds %d symbols", maxFormSymbols)
		}
		p.format, p.loaded, p.pending = tokens, true, nil
		return ok()
	}
}

// loadPINWords: LI. Ten entries, one per digit 0-9: a length 1H (0 means
// 16) and that many bytes of text.
func (h *HSM) loadPINWords(_ context.Context, r *fieldReader) (model.Response, error) {
	var words [10]string
	for i := range words {
		n, err := r.readHexInt(1)
		if err != nil {
			return model.Response{}, err
		}
		if n == 0 {
			n = 16
		}
		w, err := r.readN(n)
		if err != nil {
			return model.Response{}, err
		}
		words[i] = string(w)
	}
	if r.remaining() != 0 {
		return model.Response{}, inputErr("unexpected trailing data after the ten PIN words")
	}
	h.printer.mu.Lock()
	h.printer.words = words
	h.printer.mu.Unlock()
	return ok()
}

// readDocType reads the document type: A and B for the two mailers of a
// 2-up form, C for a 1-up form.
func readDocType(r *fieldReader) (byte, error) {
	d, err := r.readN(1)
	if err != nil {
		return 0, err
	}
	if d[0] < 'A' || d[0] > 'C' {
		return 0, inputErr("document type %q is not A, B or C", d)
	}
	return d[0], nil
}

// readPrintFields reads the print fields: separated by ';', the last ended
// by '~' (required before '%' + LMK ID) or the end of the message. At most
// 32 fields.
func readPrintFields(r *fieldReader) ([]string, error) {
	rest := string(r.b[r.pos:])
	text := rest
	if i := strings.IndexByte(rest, '~'); i >= 0 {
		text = rest[:i]
	}
	r.pos += len(text)
	fields := strings.Split(text, ";")
	if len(fields) > 32 {
		return nil, inputErr("%d print fields, at most 32", len(fields))
	}
	return fields, r.finish()
}

// printPINMailer: PE. Fields: document type 1A, account 12N, LMK-encrypted
// PIN (PINLength+1 digits), print fields.
// Responses: PF with the PIN check value (PINLength+1 digits) and the
// reference number check value (12N); then PZ once printed (16 without a
// printer, 15 without a print format).
func (h *HSM) printPINMailer(_ context.Context, r *fieldReader) (model.Response, error) {
	doc, err := readDocType(r)
	if err != nil {
		return model.Response{}, err
	}
	acct, err := readMailerAccount(r, true)
	if err != nil {
		return model.Response{}, err
	}
	enc, err := r.readDigits(h.lmkPINDigits())
	if err != nil {
		return model.Response{}, err
	}
	fields, err := readPrintFields(r)
	if err != nil {
		return model.Response{}, err
	}
	if err := checkPINLMK(r); err != nil {
		return model.Response{}, err
	}
	pin, err := h.decryptLMKPIN(enc, acct)
	if err != nil {
		return model.Response{}, err
	}
	m, err := h.mailer(acct, pin, fields)
	if err != nil {
		return model.Response{}, err
	}
	pc, err := h.pinCheck(pin, acct)
	if err != nil {
		return model.Response{}, err
	}
	rc, err := h.referenceCheck(m.ref)
	if err != nil {
		return model.Response{}, err
	}
	return h.printed("PZ", doc, m, pc+rc), nil
}

// printSolicitation: OA. Fields: document type 1A, account 12N, print
// fields. Responses: OB with the reference number check value (12N); then
// OZ once printed.
func (h *HSM) printSolicitation(_ context.Context, r *fieldReader) (model.Response, error) {
	doc, err := readDocType(r)
	if err != nil {
		return model.Response{}, err
	}
	acct, err := r.readDigits(12)
	if err != nil {
		return model.Response{}, err
	}
	fields, err := readPrintFields(r)
	if err != nil {
		return model.Response{}, err
	}
	if err := checkPINLMK(r); err != nil {
		return model.Response{}, err
	}
	m, err := h.mailer(acct, "", fields)
	if err != nil {
		return model.Response{}, err
	}
	rc, err := h.referenceCheck(m.ref)
	if err != nil {
		return model.Response{}, err
	}
	return h.printed("OZ", doc, m, rc), nil
}

// mailer assembles one mailer's variable data.
func (h *HSM) mailer(acct, pin string, fields []string) (*mailerData, error) {
	ref, err := h.referenceNumber(acct)
	if err != nil {
		return nil, err
	}
	return &mailerData{pin: pin, ref: ref, last6: acct[6:], fields: fields}, nil
}

// printed builds the "before printing" response carrying data and prints
// the mailer, whose outcome is the follow-up response afterCode.
func (h *HSM) printed(afterCode string, doc byte, m *mailerData, data string) model.Response {
	code := h.print(doc, m)
	return model.Response{ErrorCode: model.ErrNone, Data: []byte(data),
		After: &model.Response{ErrorCode: code}, AfterCode: afterCode}
}

// print handles one mailer: A is held for the next B, B prints the 2-up
// form with the held mailer, C prints a 1-up form. It returns the error code
// for the "after printing" response.
func (h *HSM) print(doc byte, m *mailerData) string {
	p := &h.printer
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case h.settings.PrinterDir == "":
		return model.ErrPrinterNotReady
	case !p.loaded:
		return model.ErrInvalidInput
	}
	var m1, m2 *mailerData
	switch doc {
	case 'A':
		p.pending = m
		return model.ErrNone
	case 'B':
		m1, m2, p.pending = p.pending, m, nil
		if m1 == nil {
			m1 = &mailerData{}
		}
	default:
		m1 = m
	}
	out := renderForm(p.format, m1, m2, p.words)
	p.seq++
	name := filepath.Join(h.settings.PrinterDir, fmt.Sprintf("mailer-%s-%06d.prn", time.Now().UTC().Format("20060102T150405"), p.seq))
	// The output holds clear PINs, so only the owner may read it.
	if err := os.WriteFile(name, out, 0o600); err != nil {
		return model.ErrPrinterNotReady
	}
	return model.ErrNone
}
