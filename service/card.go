package service

import (
	"context"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// CW / CY layouts follow publicly available host command formats.

// registerCard installs the Visa CVV generate (CW) and verify (CY) handlers.
func (h *HSM) registerCard() {
	h.handlers["CW"] = h.cvv(false)
	h.handlers["CY"] = h.cvv(true)
}

// cvv: CW (generate) / CY (verify).
// Fields: CVK pair 32H/U, [CY: CVV 3N], PAN up to 19N, ';', expiry 4N, service code 3N.
//
// The PAN is variable length, so it is terminated by ';' rather than sized.
// The expiry is used in the order the host sends it (normally YYMM). The
// same algorithm also gives CVV2 (service code 000) and iCVV (999); the
// command doesn't distinguish them.
// Response: CW returns the CVV 3N; CY returns no data, 01 on mismatch.
// Errors: 22 missing or malformed PAN, 27 CVK not double length.
func (h *HSM) cvv(verify bool) handler {
	return func(_ context.Context, r *fieldReader) (model.Response, error) {
		kf, err := r.readKey(32)
		if err != nil {
			return model.Response{}, err
		}
		var want string
		if verify {
			if want, err = r.readDigits(3); err != nil {
				return model.Response{}, err
			}
		}
		pan := string(r.readUntil(";"))
		if !r.accept(';') || len(pan) < 1 || len(pan) > 19 || !isDigitString(pan) {
			return model.Response{}, model.Errorf(model.ErrAccount, "invalid PAN %q", pan)
		}
		expiry, err := r.readDigits(4)
		if err != nil {
			return model.Response{}, err
		}
		svc, err := r.readDigits(3)
		if err != nil {
			return model.Response{}, err
		}
		if err := r.finish(); err != nil {
			return model.Response{}, err
		}
		cvk, err := h.lmkKey(model.KeyCVK, kf, model.ErrSourceParity)
		if err != nil {
			return model.Response{}, err
		}
		if len(cvk) != 16 {
			return model.Response{}, model.Errorf(model.ErrIncompatibleLength, "CVK pair must be double length")
		}
		// pinErr maps the crypto account error to 22, as for the PIN commands.
		got, err := crypto.VisaCVV(cvk, pan, expiry, svc)
		if err != nil {
			return model.Response{}, pinErr(err)
		}
		if !verify {
			return ok(got)
		}
		if got != want {
			return model.Response{ErrorCode: model.ErrVerification}, nil
		}
		return ok()
	}
}
