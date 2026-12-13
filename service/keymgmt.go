package service

import (
	"context"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// registerKeyManagement registers the key management commands plus
// A0/A6. Most commands differ only in the key type they handle, so they share
// a few parameterised handler builders.
func (h *HSM) registerKeyManagement() {
	// TMK, TPK and PVK all use key type 002 (LMK 14-15) in the non-PCI key
	// type table, so the "TMK" commands use KeyTPK.
	tmk := model.KeyTPK
	// Generation.
	h.handlers["HC"] = h.genUnderTMK(tmk)
	h.handlers["HA"] = h.genUnderTMK(model.KeyTAK)
	h.handlers["IA"] = h.genUnderZMK(model.KeyZPK, false)
	h.handlers["FI"] = h.genUnderZMK(model.KeyZEK, true)
	h.handlers["FO"] = h.genLMKOnly(model.KeyWWK)
	h.handlers["AS"] = h.generateCVKPair
	h.handlers["FG"] = h.generatePVKPair
	// Translation to a TMK.
	h.handlers["AE"] = h.translateToTMK(tmk)
	h.handlers["AG"] = h.translateToTMK(model.KeyTAK)
	// Export LMK -> ZMK.
	h.handlers["FE"] = h.exportToZMK(tmk, false)
	h.handlers["GC"] = h.exportToZMK(model.KeyZPK, false)
	h.handlers["MG"] = h.exportToZMK(model.KeyTAK, false)
	h.handlers["FQ"] = h.exportToZMK(model.KeyWWK, false)
	h.handlers["FM"] = h.exportToZMK(model.KeyZEK, true)
	h.handlers["AU"] = h.exportCVK
	// Import ZMK -> LMK.
	h.handlers["FC"] = h.importFromZMK(tmk, false, false)
	h.handlers["FA"] = h.importFromZMK(model.KeyZPK, false, true)
	h.handlers["MI"] = h.importFromZMK(model.KeyTAK, false, true)
	h.handlers["FS"] = h.importFromZMK(model.KeyWWK, false, true)
	h.handlers["FK"] = h.importFromZMK(model.KeyZEK, true, true)
	h.handlers["AW"] = h.importCVK
	// Old LMK -> new LMK.
	h.handlers["AA"] = h.translateOldLMK(tmk, 16)
	h.handlers["AC"] = h.translateOldLMK(model.KeyTAK, 16)
	h.handlers["KC"] = h.translateOldLMK(model.KeyZPK, 16)
	h.handlers["GE"] = h.translateOldLMK(model.KeyZMK, h.zmkChars())
	h.handlers["AY"] = h.translateCVKOldLMK
	// Components and check values.
	h.handlers["GG"] = h.formZMK(3)
	h.handlers["GY"] = h.formZMK(0)
	h.handlers["KA"] = h.keyCheckValue
	// Transaction commands (public layout).
	h.handlers["A0"] = h.generateKey
	h.handlers["A6"] = h.importKey
	// Print commands: no printer is attached to the simulator. They are
	// registered (rather than left to return 68) so a host sees the same
	// "printer not ready" error 16 a real HSM without a printer gives.
	for _, c := range []string{"OC", "OE"} {
		h.handlers[c] = h.noPrinter
	}
	h.handlers["TA"] = h.printTMK
	// Everything above except A0 and A6 produces keys under the Variant
	// LMK only, so selecting a key block LMK with '%' is an error.
	for code, fn := range h.handlers {
		if code != "A0" && code != "A6" && code != "NC" {
			h.handlers[code] = variantLMKOnly(fn)
		}
	}
}

// variantLMKOnly marks a handler as working only with the Variant LMK.
func variantLMKOnly(fn handler) handler {
	return func(ctx context.Context, r *fieldReader) (model.Response, error) {
		r.variantOnly = true
		return fn(ctx, r)
	}
}

// noPrinter serves OC/OE and always returns 16.
func (h *HSM) noPrinter(context.Context, *fieldReader) (model.Response, error) {
	return model.Response{}, model.Errorf(model.ErrPrinterNotReady, "no printer attached")
}

// printTMK serves TA. Fields: TMK, then free-form print fields. The TMK is
// checked first (10 on a parity error, as the HSM reports before printing);
// a valid request then fails with 16, the printer error a real HSM reports
// after trying to print. The print fields are not interpreted.
func (h *HSM) printTMK(_ context.Context, r *fieldReader) (model.Response, error) {
	kf, err := r.readKey(16)
	if err != nil {
		return model.Response{}, err
	}
	if _, err := h.lmkKey(model.KeyTPK, kf, model.ErrSourceParity); err != nil {
		return model.Response{}, err
	}
	return model.Response{}, model.Errorf(model.ErrPrinterNotReady, "no printer attached")
}

// zekZakType reads the 1N ZEK/ZAK flag that FI, FM and FK carry before the
// ZMK: '0' = ZEK (00A), '1' = ZAK (008). Anything else is 15.
func zekZakType(r *fieldReader) (model.KeyType, error) {
	f, err := r.readDigits(1)
	if err != nil {
		return model.KeyType{}, err
	}
	switch f {
	case "0":
		return model.KeyZEK, nil
	case "1":
		return model.KeyZAK, nil
	}
	return model.KeyType{}, inputErr("invalid ZEK/ZAK flag %q", f)
}

// genUnderTMK: HC (generate a TMK/TPK/PVK) / HA (generate a TAK).
// Fields: TMK (16H or tagged), [';' scheme(TMK) scheme(LMK) reserved].
// Returns the new key under the TMK, then under the LMK. The LMK scheme
// option sets the key length (single length by default). Errors: 10 TMK
// parity, 26 key scheme.
func (h *HSM) genUnderTMK(kt model.KeyType) handler {
	return func(_ context.Context, r *fieldReader) (model.Response, error) {
		kf, err := r.readKey(16)
		if err != nil {
			return model.Response{}, err
		}
		opts, err := r.readOptions(3)
		if err != nil {
			return model.Response{}, err
		}
		if err := r.finish(); err != nil {
			return model.Response{}, err
		}
		tmk, err := h.lmkKey(model.KeyTPK, kf, model.ErrSourceParity)
		if err != nil {
			return model.Response{}, err
		}
		n, err := schemeKeyLen(opts[1], 8)
		if err != nil {
			return model.Response{}, err
		}
		key, err := newKey(n)
		if err != nil {
			return model.Response{}, err
		}
		underTMK, err := encodeKEK(tmk, key, opts[0])
		if err != nil {
			return model.Response{}, err
		}
		underLMK, err := h.encodeLMK(kt, key, opts[1])
		if err != nil {
			return model.Response{}, err
		}
		return ok(underTMK, underLMK)
	}
}

// genUnderZMK: IA (generate a ZPK) / FI (generate a ZEK or ZAK, chosen by flag).
// Fields: [flag], ZMK, [Atalla], [';' scheme(ZMK) scheme(LMK) KCV type].
// Returns the new key under the ZMK, under the LMK, and its KCV. Errors: 10
// ZMK parity, 15 bad flag/KCV type, 26 key scheme.
func (h *HSM) genUnderZMK(kt model.KeyType, withFlag bool) handler {
	return func(_ context.Context, r *fieldReader) (model.Response, error) {
		// Handlers are shared by every connection, so the ZEK/ZAK flag must
		// land in a per-request copy, never in the captured parameter.
		kt := kt
		var err error
		if withFlag {
			if kt, err = zekZakType(r); err != nil {
				return model.Response{}, err
			}
		}
		zf, err := r.readKey(h.zmkChars())
		if err != nil {
			return model.Response{}, err
		}
		atalla := r.readAtalla()
		opts, err := r.readOptions(3)
		if err != nil {
			return model.Response{}, err
		}
		if err := r.finish(); err != nil {
			return model.Response{}, err
		}
		digits, err := kcvDigits(opts[2])
		if err != nil {
			return model.Response{}, err
		}
		zmk, err := h.zmkKey(zf, atalla)
		if err != nil {
			return model.Response{}, err
		}
		n, err := schemeKeyLen(opts[1], 8)
		if err != nil {
			return model.Response{}, err
		}
		key, err := newKey(n)
		if err != nil {
			return model.Response{}, err
		}
		underZMK, err := encodeKEK(zmk, key, opts[0])
		if err != nil {
			return model.Response{}, err
		}
		underLMK, err := h.encodeLMK(kt, key, opts[1])
		if err != nil {
			return model.Response{}, err
		}
		return ok(underZMK, underLMK, kcv(key, digits))
	}
}

// genLMKOnly: FO (generate a watchword key, WWK, under the LMK only).
// Fields: [';' reserved scheme(LMK) KCV type]. Returns the key under the LMK
// and its KCV.
func (h *HSM) genLMKOnly(kt model.KeyType) handler {
	return func(_ context.Context, r *fieldReader) (model.Response, error) {
		opts, err := r.readOptions(3)
		if err != nil {
			return model.Response{}, err
		}
		if err := r.finish(); err != nil {
			return model.Response{}, err
		}
		digits, err := kcvDigits(opts[2])
		if err != nil {
			return model.Response{}, err
		}
		n, err := schemeKeyLen(opts[1], 8)
		if err != nil {
			return model.Response{}, err
		}
		key, err := newKey(n)
		if err != nil {
			return model.Response{}, err
		}
		underLMK, err := h.encodeLMK(kt, key, opts[1])
		if err != nil {
			return model.Response{}, err
		}
		return ok(underLMK, kcv(key, digits))
	}
}

// generateCVKPair: AS (generate a CVK pair, key type 402).
// Fields: [';' reserved scheme(LMK) KCV type]. A CVK pair is always double
// length (CVK A and CVK B), so only '0' (untagged 32H) or 'U' is accepted for
// the LMK scheme (26 otherwise). Returns the pair under the LMK and either two
// 16H KCVs, one per half (type '0'), or one 6H KCV of the pair (type '1').
func (h *HSM) generateCVKPair(_ context.Context, r *fieldReader) (model.Response, error) {
	opts, err := r.readOptions(3)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if opts[1] != '0' && opts[1] != 'U' {
		return model.Response{}, model.Errorf(model.ErrKeyScheme, "CVK key scheme must be '0' or 'U'")
	}
	key, err := newKey(16)
	if err != nil {
		return model.Response{}, err
	}
	enc, err := h.encodeLMK(model.KeyCVK, key, opts[1])
	if err != nil {
		return model.Response{}, err
	}
	switch opts[2] {
	case '0':
		return ok(enc, kcv(key[:8], 16), kcv(key[8:], 16))
	case '1':
		return ok(enc, kcv(key, 6))
	}
	return model.Response{}, inputErr("invalid key check value type %q", opts[2])
}

// generatePVKPair: FG (generate a PVK pair, key type 002, under ZMK and LMK).
// Fields: ZMK, [Atalla], [';' scheme(ZMK) scheme(LMK) KCV type].
// KCV type: '0' = 16H, '1' = 8H, '2' = 6H.
func (h *HSM) generatePVKPair(_ context.Context, r *fieldReader) (model.Response, error) {
	zf, err := r.readKey(h.zmkChars())
	if err != nil {
		return model.Response{}, err
	}
	atalla := r.readAtalla()
	opts, err := r.readOptions(3)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	digits := map[byte]int{'0': 16, '1': 8, '2': 6}[opts[2]]
	if digits == 0 {
		return model.Response{}, inputErr("invalid KCV type %q", opts[2])
	}
	zmk, err := h.zmkKey(zf, atalla)
	if err != nil {
		return model.Response{}, err
	}
	key, err := newKey(16)
	if err != nil {
		return model.Response{}, err
	}
	// Untagged format (LMK scheme '0'): each half of the pair is encrypted
	// separately as a single-length key, giving PVK A and PVK B under the LMK,
	// then under the ZMK, then one KCV per half. The ZMK scheme option is not
	// used in this form.
	if opts[1] == '0' {
		var lmkParts, zmkParts []string
		for _, half := range [][]byte{key[:8], key[8:]} {
			l, err := h.encodeLMK(model.KeyTPK, half, '0')
			if err != nil {
				return model.Response{}, err
			}
			z, err := encodeKEK(zmk, half, '0')
			if err != nil {
				return model.Response{}, err
			}
			lmkParts, zmkParts = append(lmkParts, l), append(zmkParts, z)
		}
		return ok(lmkParts[0], lmkParts[1], zmkParts[0], zmkParts[1], kcv(key[:8], digits), kcv(key[8:], digits))
	}
	// Tagged format: the pair is one double-length key under each KEK.
	l, err := h.encodeLMK(model.KeyTPK, key, opts[1])
	if err != nil {
		return model.Response{}, err
	}
	z, err := encodeKEK(zmk, key, opts[0])
	if err != nil {
		return model.Response{}, err
	}
	return ok(l, z, kcv(key, digits))
}

// translateToTMK: AE (TMK/TPK/PVK) / AG (TAK) from LMK to TMK encryption.
// Fields: TMK, key under LMK, [';' scheme(TMK) reserved reserved].
// Returns the key under the TMK. Errors: 10 TMK parity, 11 key parity.
func (h *HSM) translateToTMK(kt model.KeyType) handler {
	return func(_ context.Context, r *fieldReader) (model.Response, error) {
		tf, err := r.readKey(16)
		if err != nil {
			return model.Response{}, err
		}
		kf, err := r.readKey(16)
		if err != nil {
			return model.Response{}, err
		}
		opts, err := r.readOptions(3)
		if err != nil {
			return model.Response{}, err
		}
		if err := r.finish(); err != nil {
			return model.Response{}, err
		}
		tmk, err := h.lmkKey(model.KeyTPK, tf, model.ErrSourceParity)
		if err != nil {
			return model.Response{}, err
		}
		key, err := h.lmkKey(kt, kf, model.ErrDestParity)
		if err != nil {
			return model.Response{}, err
		}
		out, err := encodeKEK(tmk, key, opts[0])
		if err != nil {
			return model.Response{}, err
		}
		return ok(out)
	}
}

// exportToZMK: translate a key from LMK to ZMK encryption for FE (TMK/PVK),
// GC (ZPK), MG (TAK), FQ (WWK) and FM (ZEK/ZAK, chosen by flag).
// Fields: [flag], ZMK, key under LMK, [Atalla], [';' scheme(ZMK) reserved KCV type].
// Returns the key under the ZMK and its KCV. Errors: 10 ZMK parity, 11 key
// parity, 26 key scheme.
func (h *HSM) exportToZMK(kt model.KeyType, withFlag bool) handler {
	return func(_ context.Context, r *fieldReader) (model.Response, error) {
		// Handlers are shared by every connection, so the ZEK/ZAK flag must
		// land in a per-request copy, never in the captured parameter.
		kt := kt
		var err error
		if withFlag {
			if kt, err = zekZakType(r); err != nil {
				return model.Response{}, err
			}
		}
		zf, err := r.readKey(h.zmkChars())
		if err != nil {
			return model.Response{}, err
		}
		kf, err := r.readKey(16)
		if err != nil {
			return model.Response{}, err
		}
		atalla := r.readAtalla()
		opts, err := r.readOptions(3)
		if err != nil {
			return model.Response{}, err
		}
		if err := r.finish(); err != nil {
			return model.Response{}, err
		}
		digits, err := kcvDigits(opts[2])
		if err != nil {
			return model.Response{}, err
		}
		zmk, err := h.zmkKey(zf, atalla)
		if err != nil {
			return model.Response{}, err
		}
		key, err := h.lmkKey(kt, kf, model.ErrDestParity)
		if err != nil {
			return model.Response{}, err
		}
		out, err := encodeKEK(zmk, key, defaultTag(opts[0], kf))
		if err != nil {
			return model.Response{}, err
		}
		return ok(out, kcv(key, digits))
	}
}

// defaultTag keeps the input key's scheme when the option is '0'.
// A host that sends a U/T key without the ';' block gets the same scheme back
// rather than a downgrade to the untagged X9.17 form. X/Y inputs are not
// carried over because untagged output already uses X/Y encryption.
func defaultTag(opt byte, kf keyField) byte {
	if opt == '0' && (kf.Tag == 'U' || kf.Tag == 'T') {
		return kf.Tag
	}
	return opt
}

// importFromZMK: translate a key from ZMK to LMK encryption for FC (TMK/PVK),
// FA (ZPK), MI (TAK), FS (WWK) and FK (ZEK/ZAK, chosen by flag).
// Fields: [flag], ZMK, key under ZMK, [Atalla], [';' reserved scheme(LMK) KCV type].
// Returns the key under the LMK and its KCV.
// forceParity (FA, MI, FS, FK) forces odd parity and reports error 01 as
// advice only. FC rejects a bad-parity key with 11. An all-zero key is always
// 11.
func (h *HSM) importFromZMK(kt model.KeyType, withFlag, forceParity bool) handler {
	return func(_ context.Context, r *fieldReader) (model.Response, error) {
		// Handlers are shared by every connection, so the ZEK/ZAK flag must
		// land in a per-request copy, never in the captured parameter.
		kt := kt
		var err error
		if withFlag {
			if kt, err = zekZakType(r); err != nil {
				return model.Response{}, err
			}
		}
		zf, err := r.readKey(h.zmkChars())
		if err != nil {
			return model.Response{}, err
		}
		kf, err := r.readKey(16)
		if err != nil {
			return model.Response{}, err
		}
		atalla := r.readAtalla()
		opts, err := r.readOptions(3)
		if err != nil {
			return model.Response{}, err
		}
		if err := r.finish(); err != nil {
			return model.Response{}, err
		}
		digits, err := kcvDigits(opts[2])
		if err != nil {
			return model.Response{}, err
		}
		zmk, err := h.zmkKey(zf, atalla)
		if err != nil {
			return model.Response{}, err
		}
		key, err := decryptKEK(zmk, kf)
		if err != nil {
			return model.Response{}, err
		}
		if isZero(key) {
			return model.Response{}, model.Errorf(model.ErrDestParity, "imported key is all zeros")
		}
		code := model.ErrNone
		if !crypto.IsOddParity(key) {
			if !forceParity {
				return model.Response{}, model.Errorf(model.ErrDestParity, "imported key parity error")
			}
			// These commands tolerate keys from peers that ignore DES
			// parity: the key is fixed and still returned, with 01
			// telling the host that the KCV is of the corrected key.
			key, code = crypto.FixParity(key), model.ErrVerification
		}
		out, err := h.encodeLMK(kt, key, defaultTag(opts[1], kf))
		if err != nil {
			return model.Response{}, err
		}
		// ForceData: data normally goes back only with 00; the 01 is
		// advisory, so the translated key must still be sent.
		return model.Response{ErrorCode: code, Data: []byte(out + kcv(key, digits)), ForceData: true}, nil
	}
}

// exportCVK: AU (translate a CVK pair from LMK to ZMK encryption).
// Fields: ZMK, CVK pair (32H untagged or tagged), [Atalla],
// [';' scheme(ZMK) reserved KCV type]. Returns the pair under the ZMK and its
// KCV(s) as built by cvkResponse.
func (h *HSM) exportCVK(_ context.Context, r *fieldReader) (model.Response, error) {
	zf, err := r.readKey(h.zmkChars())
	if err != nil {
		return model.Response{}, err
	}
	kf, err := r.readKey(32)
	if err != nil {
		return model.Response{}, err
	}
	atalla := r.readAtalla()
	opts, err := r.readOptions(3)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	zmk, err := h.zmkKey(zf, atalla)
	if err != nil {
		return model.Response{}, err
	}
	cvk, err := h.lmkKey(model.KeyCVK, kf, model.ErrDestParity)
	if err != nil {
		return model.Response{}, err
	}
	out, err := encodeKEK(zmk, cvk, defaultTag(opts[0], kf))
	if err != nil {
		return model.Response{}, err
	}
	return cvkResponse(out, cvk, opts[2])
}

// importCVK: AW (translate a CVK pair from ZMK to LMK encryption).
// Fields: ZMK, CVK pair under ZMK, [Atalla], [';' reserved scheme(LMK) KCV type].
// Unlike FA, a parity error is fatal (11): parity is not corrected.
func (h *HSM) importCVK(_ context.Context, r *fieldReader) (model.Response, error) {
	zf, err := r.readKey(h.zmkChars())
	if err != nil {
		return model.Response{}, err
	}
	kf, err := r.readKey(32)
	if err != nil {
		return model.Response{}, err
	}
	atalla := r.readAtalla()
	opts, err := r.readOptions(3)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	zmk, err := h.zmkKey(zf, atalla)
	if err != nil {
		return model.Response{}, err
	}
	cvk, err := decryptKEK(zmk, kf)
	if err != nil {
		return model.Response{}, err
	}
	if !crypto.IsOddParity(cvk) {
		return model.Response{}, model.Errorf(model.ErrDestParity, "CVK parity error")
	}
	out, err := h.encodeLMK(model.KeyCVK, cvk, defaultTag(opts[1], kf))
	if err != nil {
		return model.Response{}, err
	}
	return cvkResponse(out, cvk, opts[2])
}

// cvkResponse appends the CVK check values for AU/AW: type '0' gives a 6H KCV
// for each half (CVK A, CVK B), type '1' a single 6H KCV of the pair.
func cvkResponse(out string, cvk []byte, kcvType byte) (model.Response, error) {
	switch kcvType {
	case '0':
		return ok(out, kcv(cvk[:8], 6), kcv(cvk[8:], 6))
	case '1':
		return ok(out, kcv(cvk, 6))
	}
	return model.Response{}, inputErr("invalid KCV type %q", kcvType)
}

// translateOldLMK: re-encrypt a key from the old LMK (key change storage) to
// the current LMK, for AA (TMK/TPK/PVK), AC (TAK), KC (ZPK) and GE (ZMK).
// Fields: key under old LMK, [';' reserved scheme(LMK) reserved].
// Returns the key under the current LMK. Errors: 33 no old LMK loaded,
// 10 parity under the old LMK.
func (h *HSM) translateOldLMK(kt model.KeyType, plainChars int) handler {
	return func(_ context.Context, r *fieldReader) (model.Response, error) {
		kf, err := r.readKey(plainChars)
		if err != nil {
			return model.Response{}, err
		}
		opts, err := r.readOptions(3)
		if err != nil {
			return model.Response{}, err
		}
		if err := r.finish(); err != nil {
			return model.Response{}, err
		}
		old, err := h.oldLMK()
		if err != nil {
			return model.Response{}, err
		}
		key, err := decryptLMK(old, kt, kf, model.ErrSourceParity)
		if err != nil {
			return model.Response{}, err
		}
		out, err := h.encodeLMK(kt, key, defaultTag(opts[1], kf))
		if err != nil {
			return model.Response{}, err
		}
		return ok(out)
	}
}

// translateCVKOldLMK: AY (CVK pair from old LMK to current LMK).
// Fields: CVK pair, [';' reserved scheme(LMK) KCV type]. The KCV type is
// parsed for layout compatibility but no KCV is returned.
func (h *HSM) translateCVKOldLMK(_ context.Context, r *fieldReader) (model.Response, error) {
	kf, err := r.readKey(32)
	if err != nil {
		return model.Response{}, err
	}
	opts, err := r.readOptions(3)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	old, err := h.oldLMK()
	if err != nil {
		return model.Response{}, err
	}
	cvk, err := decryptLMK(old, model.KeyCVK, kf, model.ErrSourceParity)
	if err != nil {
		return model.Response{}, err
	}
	out, err := h.encodeLMK(model.KeyCVK, cvk, defaultTag(opts[1], kf))
	if err != nil {
		return model.Response{}, err
	}
	return ok(out)
}

// formZMK: GG (fixed 3 components) / GY (count 2..9 given in the command).
// Components are encrypted under LMK 04-05 variant 1 (key type 100).
// Fields: [count 1N, GY only], components, [';' reserved scheme(LMK) KCV type].
// The ZMK is the XOR of the components. Returns the ZMK under the LMK and its
// KCV. Errors: 10 first component parity, 11 any later component, 27
// components of different lengths.
func (h *HSM) formZMK(fixed int) handler {
	return func(_ context.Context, r *fieldReader) (model.Response, error) {
		count := fixed
		// fixed == 0 marks GY, whose component count is in the command.
		if count == 0 {
			d, err := r.readDigits(1)
			if err != nil {
				return model.Response{}, err
			}
			count = int(d[0] - '0')
			if count < 2 {
				return model.Response{}, inputErr("number of components must be 2..9")
			}
		}
		var zmk []byte
		for i := 0; i < count; i++ {
			kf, err := r.readKey(h.zmkChars())
			if err != nil {
				return model.Response{}, err
			}
			parity := model.ErrDestParity
			if i == 0 {
				parity = model.ErrSourceParity
			}
			c, err := h.lmkKey(model.KeyZMKComponent, kf, parity)
			if err != nil {
				return model.Response{}, err
			}
			if zmk == nil {
				zmk = c
				continue
			}
			if len(c) != len(zmk) {
				return model.Response{}, model.Errorf(model.ErrIncompatibleLength, "components have different lengths")
			}
			zmk = crypto.XOR(zmk, c)
		}
		opts, err := r.readOptions(3)
		if err != nil {
			return model.Response{}, err
		}
		if err := r.finish(); err != nil {
			return model.Response{}, err
		}
		digits, err := kcvDigits(opts[2])
		if err != nil {
			return model.Response{}, err
		}
		// Each component has odd parity, but the XOR of an even number of
		// odd-parity bytes has even parity, so the result is corrected.
		zmk = crypto.FixParity(zmk)
		out, err := h.encodeLMK(model.KeyZMK, zmk, opts[1])
		if err != nil {
			return model.Response{}, err
		}
		return ok(out, kcv(zmk, digits))
	}
}

// keyCheckValue: KA (generate a key check value for a key under the LMK).
// Fields: key, key type code 2N, [';' reserved reserved KCV type].
// Only the 2-digit codes 00 (ZMK), 01 (ZPK), 02 (TMK/TPK/PVK) and
// 03 (TAK) are recognised; others return 04. Returns the KCV only.
func (h *HSM) keyCheckValue(_ context.Context, r *fieldReader) (model.Response, error) {
	kf, err := r.readKey(16)
	if err != nil {
		return model.Response{}, err
	}
	code, err := r.readDigits(2)
	if err != nil {
		return model.Response{}, err
	}
	kt, found := map[string]model.KeyType{
		"00": model.KeyZMK, "01": model.KeyZPK, "02": model.KeyTPK, "03": model.KeyTAK,
	}[code]
	if !found {
		return model.Response{}, model.Errorf(model.ErrKeyTypeCode, "invalid key type code %q", code)
	}
	opts, err := r.readOptions(3)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	digits, err := kcvDigits(opts[2])
	if err != nil {
		return model.Response{}, err
	}
	key, err := h.lmkKey(kt, kf, model.ErrSourceParity)
	if err != nil {
		return model.Response{}, err
	}
	return ok(kcv(key, digits))
}

// generateKey: A0 (public layout).
// Fields: mode 1H ('0' generate, '1' generate and export), key type 3H, key scheme (LMK) 1A,
// [mode 1: [';' ZMK/TMK flag 1N] ZMK/TMK, key scheme (ZMK) 1A, [Atalla]],
// ['%' LMK ID], [key scheme (ZMK) 'R': '&' TR-31 header fields, ['!' version]].
// Returns the key under the LMK, [under the ZMK/TMK], and a 6H KCV.
// Key scheme (LMK) 'S' generates a key block instead (see generateKeyBlock).
// Errors: 04 unknown key type, 29 key function not permitted, 26 key scheme,
// 10 ZMK/TMK parity, 15 bad mode or ZMK/TMK flag.
func (h *HSM) generateKey(_ context.Context, r *fieldReader) (model.Response, error) {
	mode, err := r.readString(1)
	if err != nil {
		return model.Response{}, err
	}
	if mode != "0" && mode != "1" {
		return model.Response{}, inputErr("unsupported A0 mode %q", mode)
	}
	ktCode, err := r.readHex(3)
	if err != nil {
		return model.Response{}, err
	}
	lmkScheme, err := r.readN(1)
	if err != nil {
		return model.Response{}, err
	}
	if lmkScheme[0] == 'S' {
		// Under a key block LMK the key type field is ignored.
		return h.generateKeyBlock(r, mode)
	}
	kt, err := model.ParseKeyType(ktCode)
	if err != nil {
		return model.Response{}, err
	}
	// The key type table (model.keyPermissions) says which key types may be
	// generated, exported and imported. Mode 1 exports the new key, so it
	// needs both rights; e.g. a ZMK (000) may be generated but not exported.
	perm, found := model.PermissionFor(kt.Code)
	if !found {
		return model.Response{}, model.Errorf(model.ErrKeyTypeCode, "key type %s not supported", kt)
	}
	if !perm.Generate || (mode == "1" && !perm.Export) {
		return model.Response{}, model.Errorf(model.ErrKeyFunction, "key function not permitted for %s", kt)
	}
	n, err := schemeKeyLen(lmkScheme[0], 8)
	if err != nil {
		return model.Response{}, err
	}
	var (
		kekType   model.KeyType
		kf        keyField
		kekScheme byte
		atalla    int
		tr31      tr31Export
	)
	if mode == "1" {
		if kekType, kf, err = h.readKEKField(r); err != nil {
			return model.Response{}, err
		}
		s, err := r.readN(1)
		if err != nil {
			return model.Response{}, err
		}
		kekScheme = s[0]
		// The Atalla variant only applies to ZMKs shared with Atalla HSMs.
		if kekType == model.KeyZMK {
			atalla = r.readAtalla()
		}
	}
	if err := r.readLMKID(); err != nil {
		return model.Response{}, err
	}
	if kekScheme == 'R' {
		if tr31, err = readTR31Export(r, 99, "ABC"); err != nil {
			return model.Response{}, err
		}
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	var kek []byte
	var kekAlg byte
	if mode == "1" {
		if kek, kekAlg, err = h.kekKey(kf, kekType, "BEN", atalla); err != nil {
			return model.Response{}, err
		}
	}
	key, err := newKey(n)
	if err != nil {
		return model.Response{}, err
	}
	underLMK, err := h.encodeLMK(kt, key, lmkScheme[0])
	if err != nil {
		return model.Response{}, err
	}
	if kek == nil {
		return ok(underLMK, kcv(key, 6))
	}
	var underKEK string
	switch {
	case kekScheme == 'R':
		underKEK, err = tr31.export(kek, kekAlg, key, kt)
	case kekAlg == 'A':
		err = model.Errorf(model.ErrKeyScheme, "key scheme %q needs a DES KEK", kekScheme)
	default:
		underKEK, err = encodeKEK(kek, key, kekScheme)
	}
	if err != nil {
		return model.Response{}, err
	}
	return ok(underLMK, underKEK, kcv(key, 6))
}

// importKey: A6 (public layout).
// Fields: key type 3H, ZMK, key under ZMK, key scheme (LMK) 1A, [Atalla],
// ['%' LMK ID], ['#' key block fields]. The key under the ZMK may be in a
// variant/X9.17 scheme or a key block ('R' TR-31, 'S'); key scheme (LMK) 'S'
// stores it in a key block under a key block LMK. For a key received in a key
// block the '#' fields are a modified key usage and extra optional blocks;
// otherwise they are the header fields of the new key block.
// An imported key with bad parity is corrected and returned with advisory error 01.
// Returns the key under the LMK and a 6H KCV. Errors: 04 unknown key type,
// 29 import not permitted, 10 ZMK parity, 11 all-zero key, 26 key scheme
// (including an untagged scheme for a double or triple-length key, and the
// CBC/AES key schemes M, O, P and W), and the key block codes.
func (h *HSM) importKey(_ context.Context, r *fieldReader) (model.Response, error) {
	ktCode, err := r.readHex(3)
	if err != nil {
		return model.Response{}, err
	}
	zf, err := r.readKey(h.zmkChars())
	if err != nil {
		return model.Response{}, err
	}
	kf, err := r.readKey(16)
	if err != nil {
		return model.Response{}, err
	}
	scheme, err := r.readN(1)
	if err != nil {
		return model.Response{}, err
	}
	atalla := r.readAtalla()
	if err := r.readLMKID(); err != nil {
		return model.Response{}, err
	}
	in, err := readImportFields(r, kf.isKeyBlock())
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	var kt model.KeyType
	if scheme[0] != 'S' {
		if kt, err = model.ParseKeyType(ktCode); err != nil {
			return model.Response{}, err
		}
		perm, found := model.PermissionFor(kt.Code)
		if !found {
			return model.Response{}, model.Errorf(model.ErrKeyTypeCode, "key type %s not supported", kt)
		}
		if !perm.Import {
			return model.Response{}, model.Errorf(model.ErrKeyFunction, "import not permitted for %s", kt)
		}
	}
	return h.finishImport(kt, scheme[0], zf, kf, atalla, in, r.lmkID)
}

// finishImport decrypts a key received under a ZMK (A6, BY) and stores it
// under the LMK: as a key block for key scheme 'S', otherwise under the
// Variant LMK as key type kt.
func (h *HSM) finishImport(kt model.KeyType, scheme byte, zf, kf keyField, atalla int, in importFields, lmkID string) (model.Response, error) {
	zmk, zmkAlg, err := h.kekKey(zf, model.KeyZMK, "BDN", atalla)
	if err != nil {
		return model.Response{}, err
	}
	hdr, key, err := importKeyAny(zmk, zmkAlg, kf, in)
	if err != nil {
		return model.Response{}, err
	}
	if isZero(key) {
		return model.Response{}, model.Errorf(model.ErrDestParity, "imported key is all zeros")
	}
	if scheme == 0 {
		// No key scheme given (BY): tag the key by its length.
		scheme = "0?UT"[min(len(key)/8, 3)]
	}
	if scheme == 'S' {
		return h.importToKeyBlock(lmkID, kf, in, hdr, key)
	}
	if kf.isKeyBlock() {
		if hdr.Algorithm == 'A' {
			return model.Response{}, model.Errorf(model.ErrAlgorithm, "an AES key cannot be stored under the Variant LMK")
		}
		if !model.UsageMatchesKeyType(hdr.Usage, kt) {
			return model.Response{}, model.Errorf(model.ErrKeyUsage, "key usage %s does not suit key type %s", hdr.Usage, kt)
		}
	}
	// Untagged output ('0' or 'Z') is single length only; a double or
	// triple-length key needs U/T/X/Y.
	if (scheme == '0' || scheme == 'Z') && len(key) != 8 {
		return model.Response{}, model.Errorf(model.ErrKeyScheme, "key scheme %q needs a single-length key", scheme)
	}
	// Same policy as FA: correct parity, store the key and report 01 with the
	// data (ForceData) so the host still receives it.
	code := model.ErrNone
	if !crypto.IsOddParity(key) {
		key, code = crypto.FixParity(key), model.ErrVerification
	}
	out, err := h.encodeLMK(kt, key, scheme)
	if err != nil {
		return model.Response{}, err
	}
	return model.Response{ErrorCode: code, Data: []byte(out + kcv(key, 6)), ForceData: true}, nil
}
