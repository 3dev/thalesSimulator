package service

import (
	"context"
	"strings"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// Commands that move PINs into and out of LMK encryption (see mailer.go for
// the LMK-encrypted PIN format): BA encrypts a clear PIN, NG decrypts one
// (both only with Settings.ClearPINs), JE translates a PIN block under a ZPK
// to LMK encryption and JG the reverse.

// registerLMKPIN installs the LMK-encrypted PIN handlers.
func (h *HSM) registerLMKPIN() {
	h.handlers["BA"] = h.encryptClearPIN
	h.handlers["NG"] = h.decryptLMKPINCmd
	h.handlers["JE"] = h.pinToLMK(model.KeyZPK)
	h.handlers["JC"] = h.pinToLMK(model.KeyTPK)
	h.handlers["JG"] = h.pinFromLMK
}

// requireClearPINs returns 68 unless the clear PIN commands are enabled.
func (h *HSM) requireClearPINs() error {
	if !h.settings.ClearPINs {
		return model.Errorf(model.ErrCommandDisabled, "clear PIN commands are disabled (hsm.clear_pins)")
	}
	return nil
}

// checkLMKPINLength returns 24 for a PIN the LMK-encrypted format cannot
// hold: fewer than 4 digits or more than the configured PIN length.
func (h *HSM) checkLMKPINLength(pin string) error {
	if len(pin) < 4 || len(pin) > h.maxPINLength() {
		return model.Errorf(model.ErrPinLength, "PIN length %d outside 4..%d", len(pin), h.maxPINLength())
	}
	return nil
}

// noFormat48 returns 68 for format 48, whose account field and LMK form
// belong to the AES key block LMK, which these commands do not support.
func noFormat48(format string) error {
	if format == crypto.PinFormatISO4 {
		return model.Errorf(model.ErrCommandDisabled, "PIN block format 48 needs the AES key block LMK, which is not supported here")
	}
	return nil
}

// encryptClearPIN: BA. Fields: the clear PIN left-justified and padded with
// 'F' to the LMK-encrypted PIN length, account 12N.
// Response: the PIN encrypted under the LMK.
func (h *HSM) encryptClearPIN(_ context.Context, r *fieldReader) (model.Response, error) {
	if err := h.requireClearPINs(); err != nil {
		return model.Response{}, err
	}
	field, err := r.readString(h.lmkPINDigits())
	if err != nil {
		return model.Response{}, err
	}
	pin := strings.TrimRight(strings.ToUpper(field), "F")
	if !isDigitString(pin) {
		return model.Response{}, inputErr("clear PIN field %q is not digits padded with F", field)
	}
	acct, err := readMailerAccount(r, false)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if err := checkPINLMK(r); err != nil {
		return model.Response{}, err
	}
	if err := h.checkLMKPINLength(pin); err != nil {
		return model.Response{}, err
	}
	enc, err := h.encryptLMKPIN(pin, acct)
	if err != nil {
		return model.Response{}, err
	}
	return ok(enc)
}

// decryptLMKPINCmd: NG. Fields: account 12N, PIN under the LMK.
// Response: the clear PIN padded with 'F' to the LMK-encrypted PIN length,
// and the 12-digit reference number.
func (h *HSM) decryptLMKPINCmd(_ context.Context, r *fieldReader) (model.Response, error) {
	if err := h.requireClearPINs(); err != nil {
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
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if err := checkPINLMK(r); err != nil {
		return model.Response{}, err
	}
	pin, err := h.decryptLMKPIN(enc, acct)
	if err != nil {
		return model.Response{}, err
	}
	ref, err := h.referenceNumber(acct)
	if err != nil {
		return model.Response{}, err
	}
	return ok(pin+strings.Repeat("F", h.lmkPINDigits()-len(pin)), ref)
}

// pinToLMK: JE (ZPK) and JC (TPK). Fields: PIN key, PIN block (16H, 32H under an AES key), format
// 2N, account (12N, or 18 characters for format 04).
// Response: the PIN encrypted under the LMK.
// Errors: 10 PIN key parity, 20/23/24 PIN block, format or length.
func (h *HSM) pinToLMK(kt model.KeyType) handler {
	return func(_ context.Context, r *fieldReader) (model.Response, error) {
		kf, err := r.readKey(16)
		if err != nil {
			return model.Response{}, err
		}
		pk, err := h.pinKeyFor(kt, kf, model.ErrSourceParity)
		if err != nil {
			return model.Response{}, err
		}
		block, err := readPinBlock(r, pk.isAES)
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
		if err := r.finish(); err != nil {
			return model.Response{}, err
		}
		if err := checkPINLMK(r); err != nil {
			return model.Response{}, err
		}
		pin, err := decryptPIN(pk, block, format, acct)
		if err != nil {
			return model.Response{}, err
		}
		if err := h.checkLMKPINLength(pin); err != nil {
			return model.Response{}, err
		}
		enc, err := h.encryptLMKPIN(pin, acct.iso12())
		if err != nil {
			return model.Response{}, err
		}
		return ok(enc)
	}
}

// pinFromLMK: JG. Fields: ZPK, format 2N, account (12N, or 18 characters for
// format 04), PIN under the LMK.
// Response: the PIN block under the ZPK (16H).
// Errors: 11 ZPK parity, 20 the LMK-encrypted PIN does not decrypt, 23
// format.
func (h *HSM) pinFromLMK(_ context.Context, r *fieldReader) (model.Response, error) {
	kf, err := r.readKey(16)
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
	enc, err := r.readDigits(h.lmkPINDigits())
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if err := checkPINLMK(r); err != nil {
		return model.Response{}, err
	}
	pk, err := h.pinKeyFor(model.KeyZPK, kf, model.ErrDestParity)
	if err != nil {
		return model.Response{}, err
	}
	pin, err := h.decryptLMKPIN(enc, acct.iso12())
	if err != nil {
		return model.Response{}, err
	}
	out, err := encryptPIN(pk, pin, format, acct)
	if err != nil {
		return model.Response{}, err
	}
	return ok(out)
}
