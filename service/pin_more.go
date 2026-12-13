package service

import (
	"context"
	"strings"
	"sync"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// PIN commands built on the PIN block, IBM 3624, Visa PVV and LMK-encrypted
// PIN helpers:
//
//   - BC/BE verify a PIN block against an LMK-encrypted PIN (comparison).
//   - CG/EG verify, CE generates an offset for and GA derives a PIN with the
//     Diebold method (the table is in user storage; see crypto.DieboldPIN).
//   - BK and DU generate an IBM offset for a customer-selected PIN (DU after
//     verifying the current one); FW and CU do the same for a Visa PVV.
//   - EE derives a PIN from an IBM offset, DE gives the IBM offset and DG
//     the PVV of an LMK-encrypted PIN.
//   - BG moves an LMK-encrypted PIN from the old LMK to the current one, QK
//     re-binds one to a new account.
//   - BM loads the global excluded (weak) PIN tables, which the commands
//     that set a new PIN check.

// Error codes of these commands.
const (
	errWeakPIN      = "86"
	errEncryptedPIN = "14" // CE: the LMK-encrypted PIN does not decrypt
	errPVKWarning   = "02" // advisory: the IBM PVK is not single length
)

// maxExcludedPINs is the most PINs one excluded PIN table holds.
const maxExcludedPINs = 99

// weakPINs holds the global excluded PIN tables loaded by BM, one per PIN
// length.
type weakPINs struct {
	mu     sync.Mutex
	tables map[int]map[string]bool
}

func (w *weakPINs) contains(pin string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.tables[len(pin)][pin]
}

// excludedPINs is a local excluded PIN table given in a command.
type excludedPINs struct {
	length int
	pins   map[string]bool
}

// readExcluded reads the optional '*' + count 2N + length 2N + PINs field.
// An absent field or a zero count gives an empty table.
func readExcluded(r *fieldReader) (excludedPINs, error) {
	var ex excludedPINs
	if !r.accept('*') {
		return ex, nil
	}
	c, err := r.readDigits(2)
	if err != nil {
		return ex, err
	}
	count := atoi(c)
	if count == 0 {
		return ex, nil
	}
	l, err := r.readDigits(2)
	if err != nil {
		return ex, err
	}
	ex.length = atoi(l)
	if ex.length < 4 || ex.length > 12 {
		return ex, inputErr("excluded PIN length %d outside 4..12", ex.length)
	}
	ex.pins = make(map[string]bool, count)
	for range count {
		p, err := r.readDigits(ex.length)
		if err != nil {
			return ex, err
		}
		ex.pins[p] = true
	}
	return ex, nil
}

// checkWeak rejects a new PIN that is in the local or global excluded PIN
// tables (86), or whose length differs from the local table's (81).
func (h *HSM) checkWeak(pin string, ex excludedPINs) error {
	if ex.length > 0 && ex.length != len(pin) {
		return model.Errorf(errExcludedLength, "excluded PIN length %d differs from PIN length %d", ex.length, len(pin))
	}
	if ex.pins[pin] || h.weak.contains(pin) {
		return model.Errorf(errWeakPIN, "PIN is excluded as weak")
	}
	return nil
}

// registerMorePIN installs the handlers of this file.
func (h *HSM) registerMorePIN() {
	h.handlers["BC"] = h.verifyComparison(model.KeyTPK)
	h.handlers["BE"] = h.verifyComparison(model.KeyZPK)
	h.handlers["CG"] = h.verifyDiebold(model.KeyTPK)
	h.handlers["EG"] = h.verifyDiebold(model.KeyZPK)
	h.handlers["CE"] = h.dieboldOffset
	h.handlers["GA"] = h.dieboldDerive
	h.handlers["BK"] = h.ibmOffsetSelected
	h.handlers["DU"] = h.ibmChangePIN
	h.handlers["FW"] = h.pvvSelected
	h.handlers["CU"] = h.pvvChangePIN
	h.handlers["EE"] = h.ibmDerive
	h.handlers["DE"] = h.ibmOffsetLMK
	h.handlers["DG"] = h.pvvLMK
	h.handlers["BG"] = h.translateLMKPIN
	h.handlers["QK"] = h.rebindLMKPIN
	h.handlers["BM"] = h.loadWeakPINs
}

// readLMKPIN reads a PIN encrypted under the LMK. The AES key block LMK form
// ('M' + 32H) is not supported (68).
func (h *HSM) readLMKPIN(r *fieldReader) (string, error) {
	if r.peek() == 'M' {
		return "", model.Errorf(model.ErrCommandDisabled, "AES key block LMK PINs are not supported")
	}
	return r.readDigits(h.lmkPINDigits())
}

// pinKeyField is a PIN block key and the key type it was given as.
type pinKeyField struct {
	kt  model.KeyType
	any bool // 'FFF': a key block of usage P0, 71 or 72
	kf  keyField
}

// readPINKeyType reads a PIN block key type 3H ('001' ZPK, '002' or '70D'
// TPK, 'FFF' a key block) and the key. Other types return 04.
func readPINKeyType(r *fieldReader) (pinKeyField, error) {
	t, err := r.readString(3)
	if err != nil {
		return pinKeyField{}, err
	}
	var pk pinKeyField
	switch strings.ToUpper(t) {
	case "001":
		pk.kt = model.KeyZPK
	case "002", "70D":
		pk.kt = model.KeyTPK
	case "FFF":
		pk.any = true
	default:
		return pinKeyField{}, model.Errorf(model.ErrKeyTypeCode, "PIN block key type %q", t)
	}
	if pk.kf, err = r.readKey(16); err != nil {
		return pinKeyField{}, err
	}
	return pk, nil
}

// key decrypts the PIN block key; parity or usage problems return 10.
func (h *HSM) pinBlockKey(pk pinKeyField) (pinKey, error) {
	if !pk.any {
		return h.pinKeyFor(pk.kt, pk.kf, model.ErrSourceParity)
	}
	if !pk.kf.isKeyBlock() {
		return pinKey{}, model.Errorf(model.ErrKeyTypeCode, "key type FFF needs a key block")
	}
	key, isAES, err := h.usageKey(pk.kf, model.ErrSourceParity, "P0", "71", "72")
	return pinKey{key: key, isAES: isAES}, err
}

// ibmPVK decrypts an IBM PVK (key type 002); parity returns parityCode.
func (h *HSM) ibmPVK(kf keyField, parityCode string) ([]byte, error) {
	return h.lmkKey(model.KeyTPK, kf, parityCode)
}

// visaPVK decrypts a Visa PVK pair, which must be double length (27).
func (h *HSM) visaPVK(kf keyField, parityCode string) ([]byte, error) {
	pvk, err := h.lmkKey(model.KeyTPK, kf, parityCode)
	if err != nil {
		return nil, err
	}
	if len(pvk) != 16 {
		return nil, model.Errorf(model.ErrIncompatibleLength, "PVK pair must be double length")
	}
	return pvk, nil
}

// ibmResult returns an IBM offset response: 00, or the advisory 02 with the
// data when the PVK is not single length.
func ibmResult(pvk []byte, data string) (model.Response, error) {
	if len(pvk) != 8 {
		return model.Response{ErrorCode: errPVKWarning, Warning: true, ForceData: true, Data: []byte(data)}, nil
	}
	return ok(data)
}

// padOffset left-justifies an offset in 12 characters, padded with 'F'.
func padOffset(off string) string { return off + strings.Repeat("F", 12-len(off)) }

// verifyComparison: BC (TPK) / BE (ZPK). Fields: PIN key, PIN block, format
// 2N, account, PIN under the LMK. The PIN block's PIN must equal the LMK
// PIN (01 otherwise).
func (h *HSM) verifyComparison(kt model.KeyType) handler {
	return func(_ context.Context, r *fieldReader) (model.Response, error) {
		kf, err := r.readKey(16)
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
		if err := noFormat48(format); err != nil {
			return model.Response{}, err
		}
		acct, err := readAccount(r, format)
		if err != nil {
			return model.Response{}, err
		}
		enc, err := h.readLMKPIN(r)
		if err != nil {
			return model.Response{}, err
		}
		if err := r.finish(); err != nil {
			return model.Response{}, err
		}
		if err := checkPINLMK(r); err != nil {
			return model.Response{}, err
		}
		key, err := h.pinKeyFor(kt, kf, model.ErrSourceParity)
		if err != nil {
			return model.Response{}, err
		}
		pin, err := decryptPIN(key, pb, format, acct)
		if err != nil {
			return model.Response{}, err
		}
		stored, err := h.decryptLMKPIN(enc, acct.iso12())
		if err != nil {
			return model.Response{}, err
		}
		if pin != stored {
			return model.Response{ErrorCode: model.ErrVerification}, nil
		}
		return ok()
	}
}

// dieboldRef reads the Diebold table reference ('K' + 3H) and the
// algorithm number 2H.
func dieboldRef(r *fieldReader) (int, byte, error) {
	if !r.accept('K') {
		return 0, 0, inputErr("Diebold table index flag must be K")
	}
	idx, err := readIndex(r)
	if err != nil {
		return 0, 0, err
	}
	alg, err := r.readHexInt(2)
	if err != nil {
		return 0, 0, err
	}
	return idx, byte(alg), nil
}

// dieboldValidation reads the 16-character Diebold validation data: 'N' is
// replaced by the last 5 account digits and the rightmost 16 characters are
// kept, as the data is right-justified.
func dieboldValidation(r *fieldReader, acct string) (string, error) {
	s, err := r.readString(16)
	if err != nil {
		return "", err
	}
	s = strings.ToUpper(strings.Replace(s, "N", acct[7:], 1))
	s = s[len(s)-16:]
	if !isHex(s) {
		return "", inputErr("invalid Diebold validation data %q", s)
	}
	return s, nil
}

// dieboldNatural derives the natural Diebold PIN from the table at idx.
func (h *HSM) dieboldNatural(idx int, alg byte, val string) (string, error) {
	table, err := h.dieboldTable(idx)
	if err != nil {
		return "", err
	}
	nat, err := crypto.DieboldPIN(table, alg, val)
	if err != nil {
		return "", internal(err)
	}
	return nat, nil
}

// verifyDiebold: CG (TPK) / EG (ZPK). Fields: PIN key, 'K' + table index,
// algorithm 2H, PIN block, format 2N, account, validation data 16A, offset
// 4N. The PIN must be the natural PIN plus the offset (01 otherwise).
func (h *HSM) verifyDiebold(kt model.KeyType) handler {
	return func(_ context.Context, r *fieldReader) (model.Response, error) {
		kf, err := r.readKey(16)
		if err != nil {
			return model.Response{}, err
		}
		idx, alg, err := dieboldRef(r)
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
		if err := noFormat48(format); err != nil {
			return model.Response{}, err
		}
		acct, err := readAccount(r, format)
		if err != nil {
			return model.Response{}, err
		}
		val, err := dieboldValidation(r, acct.iso12())
		if err != nil {
			return model.Response{}, err
		}
		offset, err := r.readDigits(crypto.DieboldPINLength)
		if err != nil {
			return model.Response{}, err
		}
		if err := r.finish(); err != nil {
			return model.Response{}, err
		}
		key, err := h.pinKeyFor(kt, kf, model.ErrSourceParity)
		if err != nil {
			return model.Response{}, err
		}
		nat, err := h.dieboldNatural(idx, alg, val)
		if err != nil {
			return model.Response{}, err
		}
		pin, err := decryptPIN(key, pb, format, acct)
		if err != nil {
			return model.Response{}, err
		}
		if pin != crypto.AddDigits(nat, offset) {
			return model.Response{ErrorCode: model.ErrVerification}, nil
		}
		return ok()
	}
}

// dieboldOffset: CE. Fields: 'K' + table index, algorithm 2H, PIN under the
// LMK, account 12N, validation data 16A. Response: offset 4N.
// Errors: 14 the LMK PIN does not decrypt, 81 the PIN is not 4 digits.
func (h *HSM) dieboldOffset(_ context.Context, r *fieldReader) (model.Response, error) {
	idx, alg, err := dieboldRef(r)
	if err != nil {
		return model.Response{}, err
	}
	enc, err := h.readLMKPIN(r)
	if err != nil {
		return model.Response{}, err
	}
	acct, err := readMailerAccount(r, false)
	if err != nil {
		return model.Response{}, err
	}
	val, err := dieboldValidation(r, acct)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if err := checkPINLMK(r); err != nil {
		return model.Response{}, err
	}
	pin, err := h.decryptLMKPIN(enc, acct)
	if err != nil {
		return model.Response{}, model.Wrap(errEncryptedPIN, err)
	}
	if len(pin) != crypto.DieboldPINLength {
		return model.Response{}, model.Errorf(errExcludedLength, "a Diebold PIN has %d digits", crypto.DieboldPINLength)
	}
	nat, err := h.dieboldNatural(idx, alg, val)
	if err != nil {
		return model.Response{}, err
	}
	return ok(crypto.SubDigits(pin, nat))
}

// dieboldDerive: GA. Fields: 'K' + table index, algorithm 2H, offset 4N,
// account 12N, validation data 16A, [excluded PINs]. Response: the PIN
// (natural PIN plus offset) under the LMK. Errors: 86 weak PIN.
func (h *HSM) dieboldDerive(_ context.Context, r *fieldReader) (model.Response, error) {
	idx, alg, err := dieboldRef(r)
	if err != nil {
		return model.Response{}, err
	}
	offset, err := r.readDigits(crypto.DieboldPINLength)
	if err != nil {
		return model.Response{}, err
	}
	acct, err := readMailerAccount(r, false)
	if err != nil {
		return model.Response{}, err
	}
	val, err := dieboldValidation(r, acct)
	if err != nil {
		return model.Response{}, err
	}
	ex, err := readExcluded(r)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if err := checkPINLMK(r); err != nil {
		return model.Response{}, err
	}
	nat, err := h.dieboldNatural(idx, alg, val)
	if err != nil {
		return model.Response{}, err
	}
	pin := crypto.AddDigits(nat, offset)
	if err := h.checkWeak(pin, ex); err != nil {
		return model.Response{}, err
	}
	enc, err := h.encryptLMKPIN(pin, acct)
	if err != nil {
		return model.Response{}, err
	}
	return ok(enc)
}

// ibmFields are the IBM 3624 fields after the account: decimalisation table
// and validation data.
func (h *HSM) ibmFields(r *fieldReader, acct string) (table, val string, err error) {
	dt, err := readDecTable(r)
	if err != nil {
		return "", "", err
	}
	if val, err = validationData(r, acct); err != nil {
		return "", "", err
	}
	return dt, val, nil
}

// checkLength validates a check length against a PIN: 4 to the PIN length
// (24 otherwise).
func checkLength(checkLen int, pin string) error {
	if checkLen < 4 || checkLen > len(pin) {
		return model.Errorf(model.ErrPinLength, "check length %d invalid for a %d-digit PIN", checkLen, len(pin))
	}
	return nil
}

// ibmOffsetSelected: BK. Fields: PIN block key type 3H, PIN block key, PVK,
// PIN block, format 2N, check length 2N, account, decimalisation table,
// validation data, [excluded PINs]. Response: offset 12H (F padded).
// Errors: 02 (advisory) PVK not single length, 10/11 parity, 81/86 weak PIN.
func (h *HSM) ibmOffsetSelected(_ context.Context, r *fieldReader) (model.Response, error) {
	pk, err := readPINKeyType(r)
	if err != nil {
		return model.Response{}, err
	}
	pf, err := r.readKey(16)
	if err != nil {
		return model.Response{}, err
	}
	pb, err := readPinBlock(r, isAESField(pk.kf))
	if err != nil {
		return model.Response{}, err
	}
	format, err := readPinFormat(r)
	if err != nil {
		return model.Response{}, err
	}
	if err := noFormat48(format); err != nil {
		return model.Response{}, err
	}
	cl, err := r.readDigits(2)
	if err != nil {
		return model.Response{}, err
	}
	acct, err := readAccount(r, format)
	if err != nil {
		return model.Response{}, err
	}
	dt, val, err := h.ibmFields(r, acct.iso12())
	if err != nil {
		return model.Response{}, err
	}
	ex, err := readExcluded(r)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	key, err := h.pinBlockKey(pk)
	if err != nil {
		return model.Response{}, err
	}
	pvk, err := h.ibmPVK(pf, model.ErrDestParity)
	if err != nil {
		return model.Response{}, err
	}
	table, err := h.decimalisationTable(dt)
	if err != nil {
		return model.Response{}, err
	}
	pin, err := decryptPIN(key, pb, format, acct)
	if err != nil {
		return model.Response{}, err
	}
	if err := checkLength(atoi(cl), pin); err != nil {
		return model.Response{}, err
	}
	if err := h.checkWeak(pin, ex); err != nil {
		return model.Response{}, err
	}
	off, err := crypto.IBMOffset(pvk, val, table, pin)
	if err != nil {
		return model.Response{}, pinErr(err)
	}
	return ibmResult(pvk, padOffset(off))
}

// ibmChangePIN: DU. Fields: PIN block key type 3H, PIN block key, PVK,
// current PIN block, format 2N, check length 2N, account, decimalisation
// table, validation data, current offset 12H, new PIN block, [excluded
// PINs]. The current PIN must verify (01 otherwise). Response: the new PIN's
// offset 12H.
func (h *HSM) ibmChangePIN(_ context.Context, r *fieldReader) (model.Response, error) {
	pk, err := readPINKeyType(r)
	if err != nil {
		return model.Response{}, err
	}
	pf, err := r.readKey(16)
	if err != nil {
		return model.Response{}, err
	}
	isAES := isAESField(pk.kf)
	cur, err := readPinBlock(r, isAES)
	if err != nil {
		return model.Response{}, err
	}
	format, err := readPinFormat(r)
	if err != nil {
		return model.Response{}, err
	}
	if err := noFormat48(format); err != nil {
		return model.Response{}, err
	}
	cl, err := r.readDigits(2)
	if err != nil {
		return model.Response{}, err
	}
	acct, err := readAccount(r, format)
	if err != nil {
		return model.Response{}, err
	}
	dt, val, err := h.ibmFields(r, acct.iso12())
	if err != nil {
		return model.Response{}, err
	}
	offset, err := r.readHex(12)
	if err != nil {
		return model.Response{}, model.Wrap(model.ErrOffsetLength, err)
	}
	next, err := readPinBlock(r, isAES)
	if err != nil {
		return model.Response{}, err
	}
	ex, err := readExcluded(r)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	key, err := h.pinBlockKey(pk)
	if err != nil {
		return model.Response{}, err
	}
	pvk, err := h.ibmPVK(pf, model.ErrDestParity)
	if err != nil {
		return model.Response{}, err
	}
	table, err := h.decimalisationTable(dt)
	if err != nil {
		return model.Response{}, err
	}
	pin, err := decryptPIN(key, cur, format, acct)
	if err != nil {
		return model.Response{}, err
	}
	match, err := crypto.IBMVerify(pvk, val, table, pin, offset, atoi(cl))
	if err != nil {
		return model.Response{}, pinErr(err)
	}
	if !match {
		return model.Response{ErrorCode: model.ErrVerification}, nil
	}
	newPIN, err := decryptPIN(key, next, format, acct)
	if err != nil {
		return model.Response{}, err
	}
	if err := checkLength(atoi(cl), newPIN); err != nil {
		return model.Response{}, err
	}
	if err := h.checkWeak(newPIN, ex); err != nil {
		return model.Response{}, err
	}
	off, err := crypto.IBMOffset(pvk, val, table, newPIN)
	if err != nil {
		return model.Response{}, pinErr(err)
	}
	return ibmResult(pvk, padOffset(off))
}

// pvvSelected: FW. Fields: PIN block key type 3H, PIN block key, PVK pair,
// PIN block, format 2N, account, PVKI 1N, [excluded PINs]. Response: PVV 4N.
func (h *HSM) pvvSelected(_ context.Context, r *fieldReader) (model.Response, error) {
	pk, err := readPINKeyType(r)
	if err != nil {
		return model.Response{}, err
	}
	pf, err := r.readKey(32)
	if err != nil {
		return model.Response{}, err
	}
	pb, err := readPinBlock(r, isAESField(pk.kf))
	if err != nil {
		return model.Response{}, err
	}
	format, err := readPinFormat(r)
	if err != nil {
		return model.Response{}, err
	}
	if err := noFormat48(format); err != nil {
		return model.Response{}, err
	}
	acct, err := readAccount(r, format)
	if err != nil {
		return model.Response{}, err
	}
	pvki, err := r.readDigits(1)
	if err != nil {
		return model.Response{}, err
	}
	ex, err := readExcluded(r)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	key, err := h.pinBlockKey(pk)
	if err != nil {
		return model.Response{}, err
	}
	pvk, err := h.visaPVK(pf, model.ErrDestParity)
	if err != nil {
		return model.Response{}, err
	}
	pin, err := decryptPIN(key, pb, format, acct)
	if err != nil {
		return model.Response{}, err
	}
	if err := h.checkWeak(pin, ex); err != nil {
		return model.Response{}, err
	}
	pvv, err := crypto.VisaPVV(pvk, acct.iso12(), pvki[0], pin)
	if err != nil {
		return model.Response{}, pinErr(err)
	}
	return ok(pvv)
}

// pvvChangePIN: CU. Fields: key type 3H, PIN block key, PVK pair, current
// PIN block, format 2N, account, PVKI 1N, current PVV 4N, new PIN block,
// [excluded PINs]. The current PIN must match its PVV (01 otherwise).
// Response: the new PIN's PVV 4N.
func (h *HSM) pvvChangePIN(_ context.Context, r *fieldReader) (model.Response, error) {
	pk, err := readPINKeyType(r)
	if err != nil {
		return model.Response{}, err
	}
	pf, err := r.readKey(32)
	if err != nil {
		return model.Response{}, err
	}
	isAES := isAESField(pk.kf)
	cur, err := readPinBlock(r, isAES)
	if err != nil {
		return model.Response{}, err
	}
	format, err := readPinFormat(r)
	if err != nil {
		return model.Response{}, err
	}
	if err := noFormat48(format); err != nil {
		return model.Response{}, err
	}
	acct, err := readAccount(r, format)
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
	next, err := readPinBlock(r, isAES)
	if err != nil {
		return model.Response{}, err
	}
	ex, err := readExcluded(r)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	key, err := h.pinBlockKey(pk)
	if err != nil {
		return model.Response{}, err
	}
	pvk, err := h.visaPVK(pf, model.ErrDestParity)
	if err != nil {
		return model.Response{}, err
	}
	pin, err := decryptPIN(key, cur, format, acct)
	if err != nil {
		return model.Response{}, err
	}
	got, err := crypto.VisaPVV(pvk, acct.iso12(), pvki[0], pin)
	if err != nil {
		return model.Response{}, pinErr(err)
	}
	if got != pvv {
		return model.Response{ErrorCode: model.ErrVerification}, nil
	}
	newPIN, err := decryptPIN(key, next, format, acct)
	if err != nil {
		return model.Response{}, err
	}
	if err := h.checkWeak(newPIN, ex); err != nil {
		return model.Response{}, err
	}
	out, err := crypto.VisaPVV(pvk, acct.iso12(), pvki[0], newPIN)
	if err != nil {
		return model.Response{}, pinErr(err)
	}
	return ok(out)
}

// ibmDerive: EE. Fields: PVK, ['#' new PVK], offset 12H (F padded), check
// length 2N, account 12N, decimalisation table, validation data, [excluded
// PINs]. The PIN is the natural PIN plus the offset; its length is the
// offset's (the check length if the offset is all 'F'). Response: the PIN
// under the LMK, and with a new PVK the offset under it (12H).
// Errors: 06 offset shorter than the check length, 86 weak PIN.
func (h *HSM) ibmDerive(_ context.Context, r *fieldReader) (model.Response, error) {
	pf, err := r.readKey(16)
	if err != nil {
		return model.Response{}, err
	}
	var nf keyField
	migrate := r.accept('#')
	if migrate {
		if nf, err = r.readKey(16); err != nil {
			return model.Response{}, err
		}
	}
	offField, err := r.readHex(12)
	if err != nil {
		return model.Response{}, model.Wrap(model.ErrOffsetLength, err)
	}
	cl, err := r.readDigits(2)
	if err != nil {
		return model.Response{}, err
	}
	acct, err := readMailerAccount(r, false)
	if err != nil {
		return model.Response{}, err
	}
	dt, val, err := h.ibmFields(r, acct)
	if err != nil {
		return model.Response{}, err
	}
	ex, err := readExcluded(r)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if err := checkPINLMK(r); err != nil {
		return model.Response{}, err
	}
	checkLen := atoi(cl)
	off := strings.TrimRight(strings.ToUpper(offField), "F")
	if off == "" {
		off = strings.Repeat("0", checkLen)
	}
	if !isDigitString(off) || len(off) < checkLen || len(off) < 4 {
		return model.Response{}, model.Errorf(model.ErrOffsetLength, "invalid offset %q", offField)
	}
	pvk, err := h.ibmPVK(pf, model.ErrSourceParity)
	if err != nil {
		return model.Response{}, err
	}
	table, err := h.decimalisationTable(dt)
	if err != nil {
		return model.Response{}, err
	}
	nat, err := crypto.IBMNaturalPIN(pvk, val, table, len(off))
	if err != nil {
		return model.Response{}, pinErr(err)
	}
	pin := crypto.AddDigits(nat, off)
	if err := h.checkWeak(pin, ex); err != nil {
		return model.Response{}, err
	}
	if len(pin) > h.maxPINLength() {
		return model.Response{}, model.Errorf(model.ErrPinLength, "PIN longer than the configured %d", h.maxPINLength())
	}
	enc, err := h.encryptLMKPIN(pin, acct)
	if err != nil {
		return model.Response{}, err
	}
	if !migrate {
		return ibmResult(pvk, enc)
	}
	npvk, err := h.ibmPVK(nf, model.ErrSourceParity)
	if err != nil {
		return model.Response{}, err
	}
	newOff, err := crypto.IBMOffset(npvk, val, table, pin)
	if err != nil {
		return model.Response{}, pinErr(err)
	}
	return ibmResult(pvk, enc+padOffset(newOff))
}

// ibmOffsetLMK: DE. Fields: PVK, PIN under the LMK, check length 2N, account
// 12N, decimalisation table, validation data. Response: offset 12H.
func (h *HSM) ibmOffsetLMK(_ context.Context, r *fieldReader) (model.Response, error) {
	pf, err := r.readKey(16)
	if err != nil {
		return model.Response{}, err
	}
	enc, err := h.readLMKPIN(r)
	if err != nil {
		return model.Response{}, err
	}
	cl, err := r.readDigits(2)
	if err != nil {
		return model.Response{}, err
	}
	acct, err := readMailerAccount(r, false)
	if err != nil {
		return model.Response{}, err
	}
	dt, val, err := h.ibmFields(r, acct)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if err := checkPINLMK(r); err != nil {
		return model.Response{}, err
	}
	pvk, err := h.ibmPVK(pf, model.ErrSourceParity)
	if err != nil {
		return model.Response{}, err
	}
	table, err := h.decimalisationTable(dt)
	if err != nil {
		return model.Response{}, err
	}
	pin, err := h.decryptLMKPIN(enc, acct)
	if err != nil {
		return model.Response{}, err
	}
	if err := checkLength(atoi(cl), pin); err != nil {
		return model.Response{}, err
	}
	off, err := crypto.IBMOffset(pvk, val, table, pin)
	if err != nil {
		return model.Response{}, pinErr(err)
	}
	return ibmResult(pvk, padOffset(off))
}

// pvvLMK: DG. Fields: PVK pair, PIN under the LMK, account 12N, PVKI 1N,
// [excluded PINs]. Response: PVV 4N. Errors: 86 weak PIN.
func (h *HSM) pvvLMK(_ context.Context, r *fieldReader) (model.Response, error) {
	pf, err := r.readKey(32)
	if err != nil {
		return model.Response{}, err
	}
	enc, err := h.readLMKPIN(r)
	if err != nil {
		return model.Response{}, err
	}
	acct, err := readMailerAccount(r, false)
	if err != nil {
		return model.Response{}, err
	}
	pvki, err := r.readDigits(1)
	if err != nil {
		return model.Response{}, err
	}
	ex, err := readExcluded(r)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if err := checkPINLMK(r); err != nil {
		return model.Response{}, err
	}
	pvk, err := h.visaPVK(pf, model.ErrSourceParity)
	if err != nil {
		return model.Response{}, err
	}
	pin, err := h.decryptLMKPIN(enc, acct)
	if err != nil {
		return model.Response{}, err
	}
	if err := h.checkWeak(pin, ex); err != nil {
		return model.Response{}, err
	}
	pvv, err := crypto.VisaPVV(pvk, acct, pvki[0], pin)
	if err != nil {
		return model.Response{}, pinErr(err)
	}
	return ok(pvv)
}

// translateLMKPIN: BG. Fields: account 12N, PIN under the old LMK (key
// change storage). Response: the PIN under the current LMK. Errors: 33 no
// old LMK, 20 the PIN does not decrypt.
func (h *HSM) translateLMKPIN(_ context.Context, r *fieldReader) (model.Response, error) {
	acct, err := readMailerAccount(r, true)
	if err != nil {
		return model.Response{}, err
	}
	enc, err := h.readLMKPIN(r)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if err := checkPINLMK(r); err != nil {
		return model.Response{}, err
	}
	old, err := h.oldLMK()
	if err != nil {
		return model.Response{}, err
	}
	pin, err := decryptLMKPINUnder(old, enc, acct)
	if err != nil {
		return model.Response{}, err
	}
	out, err := h.encryptLMKPIN(pin, acct)
	if err != nil {
		return model.Response{}, err
	}
	return ok(out)
}

// rebindLMKPIN: QK. Fields: PIN under the LMK, old account 12N, new account
// 12N. Response: the PIN under the LMK, bound to the new account.
func (h *HSM) rebindLMKPIN(_ context.Context, r *fieldReader) (model.Response, error) {
	enc, err := h.readLMKPIN(r)
	if err != nil {
		return model.Response{}, err
	}
	oldAcct, err := readMailerAccount(r, false)
	if err != nil {
		return model.Response{}, err
	}
	newAcct, err := readMailerAccount(r, false)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if err := checkPINLMK(r); err != nil {
		return model.Response{}, err
	}
	pin, err := h.decryptLMKPIN(enc, oldAcct)
	if err != nil {
		return model.Response{}, err
	}
	out, err := h.encryptLMKPIN(pin, newAcct)
	if err != nil {
		return model.Response{}, err
	}
	return ok(out)
}

// loadWeakPINs: BM. Fields: count 2N ('00'-'99'), PIN length 2N ('04'-'12'),
// the PINs. It replaces the global excluded PIN table of that length; a
// count of 00 empties it.
func (h *HSM) loadWeakPINs(_ context.Context, r *fieldReader) (model.Response, error) {
	c, err := r.readDigits(2)
	if err != nil {
		return model.Response{}, err
	}
	l, err := r.readDigits(2)
	if err != nil {
		return model.Response{}, err
	}
	n := atoi(l)
	if n < 4 || n > 12 {
		return model.Response{}, model.Errorf(model.ErrPinLength, "excluded PIN length %d outside 4..12", n)
	}
	count := atoi(c)
	table := make(map[string]bool, count)
	for range min(count, maxExcludedPINs) {
		p, err := r.readDigits(n)
		if err != nil {
			return model.Response{}, err
		}
		table[p] = true
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	h.weak.mu.Lock()
	defer h.weak.mu.Unlock()
	if h.weak.tables == nil {
		h.weak.tables = map[int]map[string]bool{}
	}
	h.weak.tables[n] = table
	return ok()
}
