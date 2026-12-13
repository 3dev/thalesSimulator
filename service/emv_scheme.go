package service

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"strconv"
	"strings"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// Scheme EMV commands: KW (ARQC/ARPC with EMV session keys), K4 (generate an
// ARQC), KU and KY (secure messaging scripts), PM (verify a dynamic CVV/CVC3)
// and QY (generate a dynamic CVV). Options whose scheme documents are not
// public return 68 (command disabled); values outside the documented sets
// return the command's own "unrecognised" code.

// Scheme EMV error codes beyond the shared ones.
const (
	emvInvalidMode    = "04"
	emvUnknownScheme  = "05"
	emvBadOffset      = "06"
	emvBadServiceCode = "07" // QY
	emvCipherLenParam = "07" // KU/KY: ciphertext length not 8, 16, 24 or 32
	emvCipherLen      = "08"
	emvTKParity       = "09"
	emvPEKType        = "50"
	emvBranchHeight   = "52"
	emvNotAES         = "F3"
)

var (
	keySMI      = model.MustKeyType("209")
	keySMC      = model.MustKeyType("309")
	keyMKCVC3   = model.MustKeyType("709")
	emvMaxCiphr = 32
)

// registerSchemeEMV installs the scheme EMV handlers.
func (h *HSM) registerSchemeEMV() {
	h.handlers["KW"] = h.arqcSessionKey
	h.handlers["K4"] = h.generateARQC
	h.handlers["KU"] = h.secureMessage311
	h.handlers["KY"] = h.secureMessage4x
	h.handlers["PM"] = h.verifyDynamicCVV
	h.handlers["QY"] = h.generateDynamicCVV
}

// emvKey is a clear EMV master or session key.
type emvKey struct {
	key   []byte
	isAES bool
}

// masterKey decrypts an EMV master key of type kt. wantAES says which
// algorithm the scheme needs: an AES scheme given a DES key returns notAES
// (F3 where the command defines it), a DES scheme given an AES key A7. A DES
// master key must be double length (27).
func (h *HSM) masterKey(kt model.KeyType, kf keyField, parity string, wantAES bool, notAES string) (emvKey, error) {
	key, isAES, err := h.workingKey(kt, kf, parity)
	if err != nil {
		return emvKey{}, err
	}
	switch {
	case wantAES && !isAES:
		return emvKey{}, model.Errorf(notAES, "scheme needs an AES master key")
	case !wantAES && isAES:
		return emvKey{}, model.Errorf(model.ErrAlgorithm, "scheme needs a 3DES master key")
	case !isAES && len(key) != 16:
		return emvKey{}, model.Errorf(model.ErrIncompatibleLength, "master key must be double length")
	}
	return emvKey{key: key, isAES: isAES}, nil
}

// cardKey derives the card key with Option A, B or C.
func cardKey(mk emvKey, option byte, panPSN []byte) (emvKey, error) {
	var (
		k   []byte
		err error
	)
	switch option {
	case 'A':
		k, err = crypto.EMVOptionA(mk.key, panPSN)
	case 'B':
		k, err = crypto.EMVOptionB(mk.key, panPSN)
	default:
		k, err = crypto.EMVOptionC(mk.key, panPSN)
	}
	if err != nil {
		return emvKey{}, inputErr("PAN/PSN: %v", err)
	}
	return emvKey{key: k, isAES: mk.isAES}, nil
}

// readPANPSN reads the PAN/PSN field: 8 bytes, or with withLength a 2N byte
// count in [lo, hi], that many bytes and ';'.
func readPANPSN(r *fieldReader, withLength bool, lo, hi int) ([]byte, error) {
	if !withLength {
		return r.readN(8)
	}
	s, err := r.readDigits(2)
	if err != nil {
		return nil, err
	}
	n := atoi(s)
	if n < lo || n > hi {
		return nil, inputErr("PAN length %d outside %d..%d", n, lo, hi)
	}
	b, err := r.readN(n)
	if err != nil {
		return nil, err
	}
	if !r.accept(';') {
		return nil, inputErr("missing ';' after the PAN/PSN")
	}
	return b, nil
}

// readTxnData reads transaction data: 2H length (1..255, 0 gives 81), the
// bytes (80 if short) and ';'.
func readTxnData(r *fieldReader) ([]byte, error) {
	n, err := r.readHexInt(2)
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, model.Errorf(model.ErrZeroLengthData, "zero-length transaction data")
	}
	d, err := r.readN(n)
	if err != nil {
		return nil, model.Wrap(model.ErrDataLength, err)
	}
	if !r.accept(';') {
		return nil, inputErr("missing ';' after the transaction data")
	}
	return d, nil
}

// readTree reads the EMV2000 branch/height digit (52 when invalid); the
// caller reads the IV.
func readTree(r *fieldReader) (branch, height int, err error) {
	c, err := r.readN(1)
	if err != nil {
		return 0, 0, err
	}
	if branch, height, err = crypto.TreeParams(c[0]); err != nil {
		return 0, 0, model.Errorf(emvBranchHeight, "invalid branch/height %q", c)
	}
	return branch, height, nil
}

func internal(err error) error { return model.Wrap(model.ErrInternal, err) }

// ---------------------------------------------------------------- KW / K4

// kwScheme describes a supported KW/K4 scheme ID.
type kwScheme struct {
	option   byte // card key option A, B or C
	emv2000  bool // EMV2000 tree session key, else common session key
	aes      bool
	panLen   bool // PAN/PSN carries a length and ';'
	mask     bool // an ARQC mask precedes the ARQC
	modesMax byte
}

var kwSchemes = map[byte]kwScheme{
	'0': {option: 'A', emv2000: true, modesMax: '4'},
	'1': {option: 'B', emv2000: true, panLen: true, modesMax: '4'},
	'2': {option: 'A', modesMax: '4'},
	'3': {option: 'B', panLen: true, modesMax: '4'},
	'9': {option: 'C', aes: true, panLen: true, modesMax: '4'},
	'E': {option: 'C', aes: true, panLen: true, mask: true, modesMax: '4'},
}

// kwUnsupported are documented scheme IDs whose methods are not public.
const kwUnsupported = "45678ABCDF"

// emvSessionKey derives the AC session key for a KW/K4 scheme.
func emvSessionKey(s kwScheme, udk emvKey, iv []byte, atc []byte, branch, height int) (emvKey, error) {
	var (
		sk  []byte
		err error
	)
	if s.emv2000 {
		sk, err = crypto.EMV2000SessionKey(udk.key, iv, binary.BigEndian.Uint16(atc), branch, height)
	} else {
		sk, err = crypto.EMVCSK(udk.key, udk.isAES, crypto.ATCBlock(atc))
	}
	if err != nil {
		return emvKey{}, internal(err)
	}
	return emvKey{key: sk, isAES: udk.isAES}, nil
}

// arqcSessionKey: KW. Fields: mode 1H, scheme ID 1A, MK-AC, IV-AC 16B
// (schemes 0, 1), [PAN length 2N] PAN/PSN [';'], branch/height 1N (schemes 0,
// 1), ATC 2B, transaction data length 2H, data and ';' (modes 0, 1, 3), ARQC
// mask 8B (scheme E), ARQC 8B, ARC 2B (modes 1, 2), CSU 4B and proprietary
// authentication data length 1N and data (modes 3, 4).
// Modes: 0 verify; 1 verify and ARPC method 1; 2 ARPC method 1 only; 3 verify
// and ARPC method 2; 4 ARPC method 2 only. Modes 5-9 return 68.
// Schemes: 0/1 Option A/B with the EMV2000 tree, 2/3 Option A/B with the
// common session key, 9/E Option C with the AES common session key (E adds
// an ARQC mask). Other documented schemes return 68.
// Response: [ARPC 8B, or ARPC 4B || CSU 4B for method 2].
func (h *HSM) arqcSessionKey(_ context.Context, r *fieldReader) (model.Response, error) {
	m, err := r.readN(1)
	if err != nil {
		return model.Response{}, err
	}
	mode := m[0]
	if mode < '0' || mode > '9' {
		return model.Response{}, model.Errorf(emvInvalidMode, "invalid KW mode %q", mode)
	}
	sid, err := r.readN(1)
	if err != nil {
		return model.Response{}, err
	}
	s, found := kwSchemes[sid[0]]
	switch {
	case !found && strings.IndexByte(kwUnsupported, sid[0]) >= 0:
		return model.Response{}, model.Errorf(model.ErrCommandDisabled, "scheme ID %c is not supported", sid[0])
	case !found:
		return model.Response{}, model.Errorf(emvUnknownScheme, "unrecognised scheme ID %q", sid)
	case mode > s.modesMax:
		return model.Response{}, model.Errorf(model.ErrCommandDisabled, "mode %c is not supported", mode)
	}
	kf, err := r.readKey(32)
	if err != nil {
		return model.Response{}, err
	}
	var iv []byte
	if s.emv2000 {
		if iv, err = r.readN(16); err != nil {
			return model.Response{}, err
		}
	}
	panPSN, err := readPANPSN(r, s.panLen, 8, 99)
	if err != nil {
		return model.Response{}, err
	}
	var branch, height int
	if s.emv2000 {
		if branch, height, err = readTree(r); err != nil {
			return model.Response{}, err
		}
	}
	atc, err := r.readN(2)
	if err != nil {
		return model.Response{}, err
	}
	verify := mode == '0' || mode == '1' || mode == '3'
	var data, mask []byte
	if verify {
		if data, err = readTxnData(r); err != nil {
			return model.Response{}, err
		}
	}
	if s.mask {
		if mask, err = r.readN(8); err != nil {
			return model.Response{}, err
		}
	}
	arqc, err := r.readN(8)
	if err != nil {
		return model.Response{}, err
	}
	var arc, csu, prop []byte
	switch mode {
	case '1', '2':
		if arc, err = r.readN(2); err != nil {
			return model.Response{}, err
		}
	case '3', '4':
		if csu, err = r.readN(4); err != nil {
			return model.Response{}, err
		}
		n, err := r.readDigits(1)
		if err != nil {
			return model.Response{}, err
		}
		if atoi(n) > 8 {
			return model.Response{}, inputErr("proprietary authentication data length %s above 8", n)
		}
		if prop, err = r.readN(atoi(n)); err != nil {
			return model.Response{}, err
		}
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	mk, err := h.masterKey(model.KeyMKAC, kf, model.ErrSourceParity, s.aes, emvNotAES)
	if err != nil {
		return model.Response{}, err
	}
	udk, err := cardKey(mk, s.option, panPSN)
	if err != nil {
		return model.Response{}, err
	}
	sk, err := emvSessionKey(s, udk, iv, atc, branch, height)
	if err != nil {
		return model.Response{}, err
	}
	if verify {
		want, err := crypto.EMVCryptogram(sk.key, sk.isAES, data)
		if err != nil {
			return model.Response{}, internal(err)
		}
		got := arqc
		if mask != nil {
			want, got = andBytes(want, mask), andBytes(arqc, mask)
		}
		if subtle.ConstantTimeCompare(want, got) != 1 {
			return model.Response{ErrorCode: model.ErrVerification, Warning: true}, nil
		}
	}
	var out []byte
	switch mode {
	case '0':
		return ok()
	case '1', '2':
		out, err = crypto.EMVARPC1(sk.key, sk.isAES, arqc, arc)
	default:
		out, err = crypto.EMVARPC2(sk.key, sk.isAES, arqc, csu, prop)
		out = append(out, csu...)
	}
	if err != nil {
		return model.Response{}, internal(err)
	}
	return model.Response{ErrorCode: model.ErrNone, Data: out}, nil
}

func andBytes(a, b []byte) []byte {
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] & b[i]
	}
	return out
}

// generateARQC: K4. Fields: mode 1H ('0'), scheme ID 1A ('2', '3' or '9'),
// MK-AC, [PAN length 2N for schemes 3 and 9] PAN/PSN [';'], ATC 2B,
// transaction data length 2H, data and ';'.
// Response: ARQC 8B.
func (h *HSM) generateARQC(_ context.Context, r *fieldReader) (model.Response, error) {
	m, err := r.readN(1)
	if err != nil {
		return model.Response{}, err
	}
	if m[0] != '0' {
		return model.Response{}, model.Errorf(emvInvalidMode, "invalid K4 mode %q", m)
	}
	sid, err := r.readN(1)
	if err != nil {
		return model.Response{}, err
	}
	s, found := kwSchemes[sid[0]]
	if !found || s.emv2000 || s.mask {
		return model.Response{}, model.Errorf(emvUnknownScheme, "unrecognised scheme ID %q", sid)
	}
	kf, err := r.readKey(32)
	if err != nil {
		return model.Response{}, err
	}
	panPSN, err := readPANPSN(r, s.panLen, 8, 99)
	if err != nil {
		return model.Response{}, err
	}
	atc, err := r.readN(2)
	if err != nil {
		return model.Response{}, err
	}
	data, err := readTxnData(r)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	mk, err := h.masterKey(model.KeyMKAC, kf, model.ErrSourceParity, s.aes, emvNotAES)
	if err != nil {
		return model.Response{}, err
	}
	udk, err := cardKey(mk, s.option, panPSN)
	if err != nil {
		return model.Response{}, err
	}
	sk, err := emvSessionKey(s, udk, nil, atc, 0, 0)
	if err != nil {
		return model.Response{}, err
	}
	ac, err := crypto.EMVCryptogram(sk.key, sk.isAES, data)
	if err != nil {
		return model.Response{}, internal(err)
	}
	return model.Response{ErrorCode: model.ErrNone, Data: ac}, nil
}

// ---------------------------------------------------------------- KU / KY

// smPIN holds the PIN change fields of KU/KY modes 3 and 4.
type smPIN struct {
	pek     keyField
	pekType model.KeyType
	src     string
	dst     string
	acct    account
}

// readSMPIN reads the PIN change fields: PIN key type 1N ('0' ZPK, '1' TPK,
// 'F' for a key block), PIN key, source format, destination format and
// account. The destination formats built are 34, the EMV block (ISO format
// 2), and for KY also 05 and 47; 35, 41, 42 and 48 return 69.
func readSMPIN(r *fieldReader, ky bool) (smPIN, error) {
	var p smPIN
	t, err := r.readN(1)
	if err != nil {
		return p, err
	}
	switch t[0] {
	case '0':
		p.pekType = model.KeyZPK
	case '1':
		p.pekType = model.KeyTPK
	case 'F':
		p.pekType = model.KeyZPK // key blocks: ignored, the usage decides
	default:
		return p, model.Errorf(emvPEKType, "PIN key type %q is not 0 or 1", t)
	}
	if p.pek, err = r.readKey(16); err != nil {
		return p, err
	}
	if t[0] == 'F' && !p.pek.isKeyBlock() {
		return p, model.Errorf(emvPEKType, "PIN key type F needs a key block")
	}
	if p.src, err = readPinFormat(r); err != nil {
		return p, err
	}
	if p.dst, err = r.readDigits(2); err != nil {
		return p, err
	}
	switch p.dst {
	case "34":
	case crypto.PinFormatISO1, crypto.PinFormatISO3:
		if !ky {
			return p, model.Errorf(model.ErrPinBlockFormat, "destination PIN block format %s", p.dst)
		}
	case "35", "41", "42", crypto.PinFormatISO4:
		return p, model.Errorf(model.ErrPinFormatDisabled, "destination PIN block format %s is not supported", p.dst)
	default:
		return p, model.Errorf(model.ErrPinBlockFormat, "destination PIN block format %s", p.dst)
	}
	p.acct, err = readAccount(r, p.src)
	return p, err
}

// iso2Block builds an ISO 9564-1 format 2 (EMV) PIN block: '2', the PIN
// length, the PIN and 'F' padding.
func iso2Block(pin string) []byte {
	s := "2" + strconv.FormatInt(int64(len(pin)), 16) + pin
	s += strings.Repeat("F", 16-len(s))
	b, _ := hexBytes(s)
	return b
}

// newPINBlock decrypts the source PIN block and builds the destination one.
func (h *HSM) newPINBlock(p smPIN, ct []byte) ([]byte, error) {
	pk, err := h.pinKeyFor(p.pekType, p.pek, emvTKParity)
	if err != nil {
		return nil, err
	}
	want := 8
	if pk.isAES {
		want = 16
	}
	if len(ct) != want {
		return nil, model.Errorf(emvCipherLen, "PIN block must be %d bytes", want)
	}
	pin, err := decryptPIN(pk, ct, p.src, p.acct)
	if err != nil {
		return nil, err
	}
	if p.dst == "34" {
		return iso2Block(pin), nil
	}
	b, err := crypto.EncodePinBlock(p.dst, pin, p.acct.forFormat(p.dst))
	if err != nil {
		return nil, pinErr(err)
	}
	return b, nil
}

// smCipher holds the confidentiality fields of KU/KY.
type smCipher struct {
	offset int
	ct     []byte
}

// readSMCipher reads offset 4H, ciphertext length 4H (8, 16, 24 or 32: else
// 07), the ciphertext (08 if short) and ';'.
func readSMCipher(r *fieldReader) (smCipher, error) {
	var c smCipher
	off, err := r.readHexInt(4)
	if err != nil {
		return c, err
	}
	c.offset = off
	n, err := r.readHexInt(4)
	if err != nil {
		return c, err
	}
	if n == 0 || n%8 != 0 || n > emvMaxCiphr {
		return c, model.Errorf(emvCipherLenParam, "ciphertext length %d is not 8, 16, 24 or 32", n)
	}
	if c.ct, err = r.readN(n); err != nil {
		return c, model.Wrap(emvCipherLen, err)
	}
	if !r.accept(';') {
		return c, inputErr("missing ';' after the ciphertext")
	}
	return c, nil
}

// readPlaintext reads the 4H length, the message and ';'.
func readPlaintext(r *fieldReader) ([]byte, error) {
	n, err := r.readHexInt(4)
	if err != nil {
		return nil, err
	}
	d, err := r.readN(n)
	if err != nil {
		return nil, model.Wrap(model.ErrDataLength, err)
	}
	if !r.accept(';') {
		return nil, inputErr("missing ';' after the plaintext message")
	}
	return d, nil
}

// smResult inserts the ciphertext into the message at offset, MACs the
// result under the integrity session key and builds the response.
func smResult(ski emvKey, plain []byte, c *smCipher, newCT []byte) (model.Response, error) {
	msg := plain
	if c != nil {
		msg = cat(plain[:c.offset], newCT, plain[c.offset:])
	}
	mac, err := crypto.EMVSecureMAC(ski.key, ski.isAES, msg)
	if err != nil {
		return model.Response{}, internal(err)
	}
	out := mac
	if c != nil {
		out = append(append(out, []byte(hex4(len(newCT)))...), newCT...)
	}
	return model.Response{ErrorCode: model.ErrNone, Data: out}, nil
}

func hex4(n int) string { return strings.ToUpper(strconv.FormatInt(int64(0x10000+n), 16)[1:]) }

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// kuSessionKey derives a KU session key: Visa and Amex (schemes 0 and 2)
// XOR the ATC (the last 2 bytes of the 8-byte data) into the card key;
// Mastercard (1) encrypts the random value (see EMVRandomSessionKey).
func kuSessionKey(scheme byte, udk, data []byte) (emvKey, error) {
	var (
		sk  []byte
		err error
	)
	if scheme == '1' {
		sk, err = crypto.EMVRandomSessionKey(udk, data)
	} else {
		sk, err = crypto.EMVXORSessionKey(udk, data[6:])
	}
	if err != nil {
		return emvKey{}, internal(err)
	}
	return emvKey{key: sk}, nil
}

// secureMessage311: KU. Fields: mode 1N, scheme ID 1N, MK-SMI, PAN/PSN 8B,
// integrity session data 8B, plaintext length 4H, plaintext and ';', MK-SMC
// (modes 2, 4), TK (modes 1, 2), confidentiality session data 8B (modes
// 1-4), offset 4H, ciphertext length 4H, ciphertext and ';' (modes 1-4), and
// for modes 3 and 4 the PIN key type 1N, PIN key, source format 2N,
// destination format 2N ('34') and account.
// Modes: 0 integrity; 1/2 integrity and confidentiality with the same or a
// separate master key; 3/4 integrity and PIN change likewise. Schemes 0
// (Visa), 1 (Mastercard) and 2 (Amex) are supported; 3-6 return 68.
// Response: MAC 8B [re-encrypted ciphertext length 4H and ciphertext].
func (h *HSM) secureMessage311(_ context.Context, r *fieldReader) (model.Response, error) {
	m, err := r.readN(1)
	if err != nil {
		return model.Response{}, err
	}
	mode := m[0]
	if mode < '0' || mode > '4' {
		return model.Response{}, model.Errorf(emvInvalidMode, "invalid KU mode %q", mode)
	}
	sid, err := r.readN(1)
	if err != nil {
		return model.Response{}, err
	}
	scheme := sid[0]
	switch {
	case scheme >= '3' && scheme <= '6':
		return model.Response{}, model.Errorf(model.ErrCommandDisabled, "scheme ID %c is not supported", scheme)
	case scheme < '0' || scheme > '2':
		return model.Response{}, model.Errorf(emvUnknownScheme, "unrecognised scheme ID %q", sid)
	}
	smiField, err := r.readKey(32)
	if err != nil {
		return model.Response{}, err
	}
	panPSN, err := r.readN(8)
	if err != nil {
		return model.Response{}, err
	}
	iData, err := r.readN(8)
	if err != nil {
		return model.Response{}, err
	}
	plain, err := readPlaintext(r)
	if err != nil {
		return model.Response{}, err
	}
	separate := mode == '2' || mode == '4'
	var smcField, tkField keyField
	if separate {
		if smcField, err = r.readKey(32); err != nil {
			return model.Response{}, err
		}
	}
	if mode == '1' || mode == '2' {
		if tkField, err = r.readKey(32); err != nil {
			return model.Response{}, err
		}
	}
	var (
		cData []byte
		c     *smCipher
		pin   smPIN
	)
	if mode != '0' {
		if cData, err = r.readN(8); err != nil {
			return model.Response{}, err
		}
		sc, err := readSMCipher(r)
		if err != nil {
			return model.Response{}, err
		}
		c = &sc
	}
	if mode == '3' || mode == '4' {
		if pin, err = readSMPIN(r, false); err != nil {
			return model.Response{}, err
		}
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if c != nil && c.offset > len(plain) {
		return model.Response{}, model.Errorf(emvBadOffset, "offset %d beyond the plaintext", c.offset)
	}
	smi, err := h.masterKey(keySMI, smiField, model.ErrSourceParity, false, "")
	if err != nil {
		return model.Response{}, err
	}
	udkI, err := cardKey(smi, 'A', panPSN)
	if err != nil {
		return model.Response{}, err
	}
	ski, err := kuSessionKey(scheme, udkI.key, iData)
	if err != nil {
		return model.Response{}, err
	}
	if c == nil {
		return smResult(ski, plain, nil, nil)
	}
	udkC := udkI
	if separate {
		smc, err := h.masterKey(keySMC, smcField, model.ErrDestParity, false, "")
		if err != nil {
			return model.Response{}, err
		}
		if udkC, err = cardKey(smc, 'A', panPSN); err != nil {
			return model.Response{}, err
		}
	}
	skc, err := kuSessionKey(scheme, udkC.key, cData)
	if err != nil {
		return model.Response{}, err
	}
	var clear []byte
	if mode == '1' || mode == '2' {
		if clear, err = h.transportDecrypt(tkField, c.ct); err != nil {
			return model.Response{}, err
		}
	} else if clear, err = h.newPINBlock(pin, c.ct); err != nil {
		return model.Response{}, err
	}
	newCT, err := crypto.EncryptECB(skc.key, clear)
	if err != nil {
		return model.Response{}, internal(err)
	}
	return smResult(ski, plain, c, newCT)
}

// transportDecrypt decrypts a message under the transport key (ZEK, LMK
// 30-31) in ECB mode. A parity error is 09.
func (h *HSM) transportDecrypt(kf keyField, ct []byte) ([]byte, error) {
	tk, err := h.lmkKey(model.KeyZEK, kf, emvTKParity)
	if err != nil {
		return nil, err
	}
	out, err := crypto.DecryptECB(tk, ct)
	if err != nil {
		return nil, internal(err)
	}
	return out, nil
}

// kyScheme describes a KY scheme ID.
type kyScheme struct {
	option  byte
	session byte // 'T' EMV2000 tree, 'C' common session key, 'X' XOR
	aes     bool
	panLen  bool
	atc     bool
	ac      bool
	onlyFor byte // the only mode the scheme allows, 0 for any
}

var kySchemes = map[byte]kyScheme{
	'0': {option: 'A', session: 'T', atc: true},
	'1': {option: 'A', session: 'T', atc: true},
	'4': {option: 'B', session: 'T', panLen: true, atc: true},
	'5': {option: 'A', session: 'C', ac: true},
	'6': {option: 'A', session: 'C', ac: true},
	'7': {option: 'B', session: 'C', panLen: true, ac: true},
	'8': {option: 'C', session: 'C', aes: true, panLen: true, ac: true, onlyFor: '5'},
	'9': {option: 'B', session: 'C', panLen: true, ac: true},
	'A': {option: 'B', session: 'X', panLen: true, atc: true},
	'B': {option: 'C', session: 'C', aes: true, panLen: true, atc: true, ac: true, onlyFor: '4'},
}

// kyParams carries the session key inputs of KY.
type kyParams struct {
	s              kyScheme
	panPSN         []byte
	atc, ac        []byte
	branch, height int
}

func (p kyParams) sessionKey(mk emvKey, iv []byte) (emvKey, error) {
	udk, err := cardKey(mk, p.s.option, p.panPSN)
	if err != nil {
		return emvKey{}, err
	}
	var sk []byte
	switch p.s.session {
	case 'T':
		sk, err = crypto.EMV2000SessionKey(udk.key, iv, binary.BigEndian.Uint16(p.atc), p.branch, p.height)
	case 'X':
		sk, err = crypto.EMVXORSessionKey(udk.key, p.atc)
	default:
		sk, err = crypto.EMVCSK(udk.key, udk.isAES, p.ac)
	}
	if err != nil {
		return emvKey{}, internal(err)
	}
	return emvKey{key: sk, isAES: udk.isAES}, nil
}

// secureMessage4x: KY. Fields: mode 1N, scheme ID 1A (modes 2, 4, 5),
// MK-SMI, IV-SMI 16B (mode 0, schemes 0, 1, 4), [PAN length 2N] PAN/PSN
// [';'], branch/height 1N (mode 0, schemes 0, 1, 4), ATC 2B (mode 0,
// schemes 0, 1, 4, A, B), application cryptogram 8B (schemes 5-9, B),
// plaintext length 4H, plaintext and ';', then for modes 2 and 4 MK-SMC,
// IV-SMC 16B (schemes 0, 1, 4), TK (mode 2), offset 4H, ciphertext length
// 4H, ciphertext and ';', and for mode 4 the PIN change fields.
// Modes: 0 integrity (Option A, EMV2000 tree), 2 integrity and
// confidentiality, 4 integrity and PIN change, 5 integrity with the scheme's
// derivation; 1 and 3 return 04.
// Response: MAC 8B [re-encrypted ciphertext length 4H and ciphertext].
func (h *HSM) secureMessage4x(_ context.Context, r *fieldReader) (model.Response, error) {
	m, err := r.readN(1)
	if err != nil {
		return model.Response{}, err
	}
	mode := m[0]
	if mode != '0' && mode != '2' && mode != '4' && mode != '5' {
		return model.Response{}, model.Errorf(emvInvalidMode, "invalid KY mode %q", mode)
	}
	p := kyParams{s: kySchemes['0']}
	if mode != '0' {
		sid, err := r.readN(1)
		if err != nil {
			return model.Response{}, err
		}
		s, found := kySchemes[sid[0]]
		if !found || (s.onlyFor != 0 && s.onlyFor != mode) {
			return model.Response{}, model.Errorf(emvUnknownScheme, "invalid scheme ID %q for mode %c", sid, mode)
		}
		p.s = s
	}
	smiField, err := r.readKey(32)
	if err != nil {
		return model.Response{}, err
	}
	tree := p.s.session == 'T'
	var ivI, ivC []byte
	if tree {
		if ivI, err = r.readN(16); err != nil {
			return model.Response{}, err
		}
	}
	if p.panPSN, err = readPANPSN(r, p.s.panLen, 1, 19); err != nil {
		return model.Response{}, err
	}
	if tree {
		if p.branch, p.height, err = readTree(r); err != nil {
			return model.Response{}, err
		}
	}
	if p.s.atc {
		if p.atc, err = r.readN(2); err != nil {
			return model.Response{}, err
		}
	}
	if p.s.ac {
		if p.ac, err = r.readN(8); err != nil {
			return model.Response{}, err
		}
	}
	plain, err := readPlaintext(r)
	if err != nil {
		return model.Response{}, err
	}
	var (
		smcField, tkField keyField
		c                 *smCipher
		pin               smPIN
	)
	if mode == '2' || mode == '4' {
		if smcField, err = r.readKey(32); err != nil {
			return model.Response{}, err
		}
		if tree {
			if ivC, err = r.readN(16); err != nil {
				return model.Response{}, err
			}
		}
		if mode == '2' {
			if tkField, err = r.readKey(32); err != nil {
				return model.Response{}, err
			}
		}
		sc, err := readSMCipher(r)
		if err != nil {
			return model.Response{}, err
		}
		c = &sc
	}
	if mode == '4' {
		if pin, err = readSMPIN(r, true); err != nil {
			return model.Response{}, err
		}
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if c != nil && c.offset > len(plain) {
		return model.Response{}, model.Errorf(emvBadOffset, "offset %d beyond the plaintext", c.offset)
	}
	smi, err := h.masterKey(keySMI, smiField, model.ErrSourceParity, p.s.aes, model.ErrAlgorithm)
	if err != nil {
		return model.Response{}, err
	}
	ski, err := p.sessionKey(smi, ivI)
	if err != nil {
		return model.Response{}, err
	}
	if c == nil {
		return smResult(ski, plain, nil, nil)
	}
	smc, err := h.masterKey(keySMC, smcField, model.ErrDestParity, p.s.aes, model.ErrAlgorithm)
	if err != nil {
		return model.Response{}, err
	}
	skc, err := p.sessionKey(smc, ivC)
	if err != nil {
		return model.Response{}, err
	}
	var clear []byte
	if mode == '2' {
		if clear, err = h.transportDecrypt(tkField, c.ct); err != nil {
			return model.Response{}, err
		}
	} else if clear, err = h.newPINBlock(pin, c.ct); err != nil {
		return model.Response{}, err
	}
	var newCT []byte
	if skc.isAES {
		if len(clear)%16 != 0 {
			return model.Response{}, model.Errorf(emvCipherLen, "AES confidentiality needs a multiple of 16 bytes")
		}
		newCT, err = crypto.AESEncryptCBC(skc.key, make([]byte, 16), clear)
	} else {
		newCT, err = crypto.EncryptCBC(skc.key, make([]byte, 8), clear)
	}
	if err != nil {
		return model.Response{}, internal(err)
	}
	return smResult(ski, plain, c, newCT)
}

// ---------------------------------------------------------------- PM / QY

// readPAN reads a PAN of up to max digits ended by ';'.
func readPAN(r *fieldReader, max int) (string, error) {
	pan := string(r.readUntil(";"))
	if pan == "" || len(pan) > max || !isDigitString(pan) {
		return "", inputErr("invalid PAN %q", pan)
	}
	if !r.accept(';') {
		return "", inputErr("missing ';' after the PAN")
	}
	return pan, nil
}

// digitsKey derives the card key from decimal PAN||PSN digits with Option
// A or B; an odd count gets a leading zero to make whole bytes.
func digitsKey(mk emvKey, option byte, digits string) ([]byte, error) {
	if len(digits)%2 == 1 {
		digits = "0" + digits
	}
	b, _ := hexBytes(digits)
	k, err := cardKey(mk, option, b)
	return k.key, err
}

// readDerivation reads the key derivation method: A or B, else 05.
func readDerivation(r *fieldReader) (byte, error) {
	d, err := r.readN(1)
	if err != nil {
		return 0, err
	}
	if d[0] != 'A' && d[0] != 'B' {
		return 0, model.Errorf(emvUnknownScheme, "unrecognised key derivation method %q", d)
	}
	return d[0], nil
}

// readDecimal16 reads an nN decimal field of at most 65535 as 2 bytes.
func readDecimal16(r *fieldReader, n int) ([]byte, error) {
	s, err := r.readDigits(n)
	if err != nil {
		return nil, err
	}
	v, _ := strconv.Atoi(s)
	if v > 0xFFFF {
		return nil, inputErr("value %s above 65535", s)
	}
	return []byte{byte(v >> 8), byte(v)}, nil
}

// readUN reads the unpredictable number: 10N decimal or 8 BCD digits. The
// form is told apart by how many characters remain before the ATC (5N) and
// CVC3 (5A) that follow it.
func readUN(r *fieldReader) ([]byte, error) {
	rest := r.b[r.pos:]
	end := len(rest)
	if i := strings.IndexByte(string(rest), '%'); i >= 0 {
		end = i
	}
	switch end - 10 {
	case 10:
		s, err := r.readDigits(10)
		if err != nil {
			return nil, err
		}
		v, _ := strconv.ParseUint(s, 10, 64)
		if v > 0xFFFFFFFF {
			return nil, inputErr("unpredictable number %s above 4294967295", s)
		}
		return binary.BigEndian.AppendUint32(nil, uint32(v)), nil
	case 8:
		s, err := r.readDigits(8)
		if err != nil {
			return nil, err
		}
		return hexBytes(s)
	}
	return nil, inputErr("unpredictable number must be 10N or 8 BCD digits")
}

// matchCVC3 compares a CVC3 field, whose leading 'X' characters are
// wildcards, with the calculated value.
func matchCVC3(field, calc string) bool {
	i := 0
	for i < len(field) && field[i] == 'X' {
		i++
	}
	return subtle.ConstantTimeCompare([]byte(field[i:]), []byte(calc[i:])) == 1
}

// verifyDynamicCVV: PM. Fields: scheme ID 1N, version 1N, MK-DCVV,
// derivation method 1A, PAN and ';', PAN sequence number 2N (scheme 1
// versions 1 and 2), then the scheme fields:
//   - scheme 0 version 0 (Visa dCVV): expiry 4N, service code 3N, ATC 6N,
//     dCVV 3N;
//   - scheme 1 versions 0/1 (Mastercard CVC3, IVCVC3 given): IVCVC3 5N,
//     unpredictable number 10N or 8D, ATC 5N, CVC3 5A;
//   - scheme 1 version 2 (IVCVC3 from track data): track data length 3N,
//     track data nB, unpredictable number, ATC 5N, CVC3 5A.
//
// Other documented scheme and version pairs return 68.
// Errors: 01 verification failure, 05 unrecognised scheme, version or
// derivation method, 10 MK parity.
func (h *HSM) verifyDynamicCVV(_ context.Context, r *fieldReader) (model.Response, error) {
	sv, err := r.readDigits(2)
	if err != nil {
		return model.Response{}, err
	}
	scheme, version := sv[0], sv[1]
	switch {
	case scheme == '0' && version == '0', scheme == '1' && version <= '2':
	case scheme == '0' && version <= '3', scheme == '1' && version <= '4',
		scheme >= '2' && scheme <= '7':
		return model.Response{}, model.Errorf(model.ErrCommandDisabled, "scheme %c version %c is not supported", scheme, version)
	default:
		return model.Response{}, model.Errorf(emvUnknownScheme, "unrecognised scheme %c version %c", scheme, version)
	}
	kf, err := r.readKey(32)
	if err != nil {
		return model.Response{}, err
	}
	method, err := readDerivation(r)
	if err != nil {
		return model.Response{}, err
	}
	maxPAN, kt := 19, keyMKCVC3
	if scheme == '0' {
		maxPAN, kt = 16, model.KeyMKAC
	}
	pan, err := readPAN(r, maxPAN)
	if err != nil {
		return model.Response{}, err
	}
	if scheme == '0' {
		return h.verifyDCVV(r, kf, method, pan)
	}
	psn := "00"
	if version != '0' {
		if psn, err = r.readDigits(2); err != nil {
			return model.Response{}, err
		}
	}
	var iv, track []byte
	if version == '2' {
		n, err := r.readDigits(3)
		if err != nil {
			return model.Response{}, err
		}
		if track, err = r.readN(atoi(n)); err != nil {
			return model.Response{}, err
		}
	} else if iv, err = readDecimal16(r, 5); err != nil {
		return model.Response{}, err
	}
	un, err := readUN(r)
	if err != nil {
		return model.Response{}, err
	}
	atc, err := readDecimal16(r, 5)
	if err != nil {
		return model.Response{}, err
	}
	cvc3, err := r.readString(5)
	if err != nil {
		return model.Response{}, err
	}
	if t := strings.TrimLeft(cvc3, "X"); !isDigitString(t) {
		return model.Response{}, inputErr("invalid CVC3 %q", cvc3)
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	mk, err := h.masterKey(kt, kf, model.ErrSourceParity, false, "")
	if err != nil {
		return model.Response{}, err
	}
	udk, err := digitsKey(mk, method, pan+psn)
	if err != nil {
		return model.Response{}, err
	}
	if track != nil {
		if iv, err = crypto.CVC3IV(udk, track); err != nil {
			return model.Response{}, internal(err)
		}
	}
	calc, err := crypto.CVC3(udk, iv, un, atc)
	if err != nil {
		return model.Response{}, internal(err)
	}
	if !matchCVC3(cvc3, calc) {
		return model.Response{ErrorCode: model.ErrVerification, Warning: true}, nil
	}
	return ok()
}

// dcvvFields reads the expiry 4N, service code 3N and ATC 6N.
func dcvvFields(r *fieldReader) (exp, svc, atc string, err error) {
	if exp, err = r.readDigits(4); err != nil {
		return
	}
	if svc, err = r.readDigits(3); err != nil {
		return
	}
	atc, err = r.readDigits(6)
	return
}

// dcvv computes a Visa dCVV with the card key derived from PAN || 00.
func (h *HSM) dcvv(kf keyField, method byte, pan, exp, svc, atc string) (string, error) {
	mk, err := h.masterKey(model.KeyMKAC, kf, model.ErrSourceParity, false, "")
	if err != nil {
		return "", err
	}
	dk, err := digitsKey(mk, method, pan+"00")
	if err != nil {
		return "", err
	}
	v, err := crypto.VisaDCVV(dk, pan, exp, svc, atc)
	if err != nil {
		return "", internal(err)
	}
	return v, nil
}

func (h *HSM) verifyDCVV(r *fieldReader, kf keyField, method byte, pan string) (model.Response, error) {
	exp, svc, atc, err := dcvvFields(r)
	if err != nil {
		return model.Response{}, err
	}
	got, err := r.readDigits(3)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	want, err := h.dcvv(kf, method, pan, exp, svc, atc)
	if err != nil {
		return model.Response{}, err
	}
	if subtle.ConstantTimeCompare([]byte(want), []byte(got)) != 1 {
		return model.Response{ErrorCode: model.ErrVerification, Warning: true}, nil
	}
	return ok()
}

// generateDynamicCVV: QY. Fields: scheme ID 1N, master key, derivation
// method 1A, PAN and ';', then for scheme 0 (Visa dCVV) expiry 4N, service
// code 3N ('998', else 07) and ATC 6N, or for scheme 1 (Visa authentication
// value) transaction data length 2H, data and ';'. Scheme 5 returns 68.
// Response: dCVV 3N, or AV 8B.
func (h *HSM) generateDynamicCVV(_ context.Context, r *fieldReader) (model.Response, error) {
	sid, err := r.readDigits(1)
	if err != nil {
		return model.Response{}, err
	}
	switch sid {
	case "0", "1":
	case "5":
		return model.Response{}, model.Errorf(model.ErrCommandDisabled, "scheme 5 is not supported")
	default:
		return model.Response{}, model.Errorf(emvUnknownScheme, "unrecognised scheme ID %s", sid)
	}
	kf, err := r.readKey(32)
	if err != nil {
		return model.Response{}, err
	}
	method, err := readDerivation(r)
	if err != nil {
		return model.Response{}, err
	}
	pan, err := readPAN(r, 19)
	if err != nil {
		return model.Response{}, err
	}
	if sid == "0" {
		exp, svc, atc, err := dcvvFields(r)
		if err != nil {
			return model.Response{}, err
		}
		if err := r.finish(); err != nil {
			return model.Response{}, err
		}
		if svc != "998" {
			return model.Response{}, model.Errorf(emvBadServiceCode, "service code must be 998")
		}
		v, err := h.dcvv(kf, method, pan, exp, svc, atc)
		if err != nil {
			return model.Response{}, err
		}
		return ok(v)
	}
	data, err := readTxnData(r)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	mk, err := h.masterKey(model.KeyMKAC, kf, model.ErrSourceParity, false, "")
	if err != nil {
		return model.Response{}, err
	}
	dk, err := digitsKey(mk, method, pan+"00")
	if err != nil {
		return model.Response{}, err
	}
	av, err := crypto.EMVApplicationCryptogram(dk, data)
	if err != nil {
		return model.Response{}, internal(err)
	}
	return model.Response{ErrorCode: model.ErrNone, Data: av}, nil
}
