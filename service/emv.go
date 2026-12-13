package service

import (
	"context"
	"crypto/subtle"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// KQ verifies an ARQC (or TC/AAC) and optionally generates an ARPC. The card
// key (UDK) is derived from the MK-AC with EMV Option A; the scheme ID then
// selects the AC key:
//   - '0' Visa VIS and '2' Amex AEIPS use the UDK directly;
//   - '1' Mastercard M/Chip derives the proprietary session key from the UDK,
//     ATC and unpredictable number.
// The cryptogram is ISO 9797-1 MAC algorithm 3 over the transaction data. The
// host appends any scheme padding (such as X'80'); the HSM only adds zeros to
// complete the last block. The ARPC is EMV method 1 under the same AC key.

// KQ-specific error codes.
const (
	kqModeNeedsScheme0 = "03" // mode 3/4 with a scheme ID other than '0'
	kqInvalidMode      = "04"
	kqUnknownScheme    = "05"
)

// registerEMV installs the KQ (ARQC verification / ARPC generation) handler.
func (h *HSM) registerEMV() {
	h.handlers["KQ"] = h.arqc
}

// arqc: KQ. Fields: mode 1N, scheme ID 1N, MK-AC 32H/U+32H, PAN/PSN 8B,
// ATC 2B, unpredictable number 4B, then for modes 0 and 1 the transaction
// data length 2H, transaction data nB and ';', then ARQC 8B and, for modes 1
// and 2, ARC 2B.
// Modes: '0' verify the ARQC, '1' verify and generate an ARPC, '2' generate
// an ARPC only. Modes '3' and '4' add a discretionary data MAC check, which
// the simulator does not support (68); with a scheme other than '0' they
// return 03.
// Response: [ARPC 8B for modes 1 and 2].
//
// Fields marked B are raw binary bytes, not hex characters, so they are read
// with readN and no hex check is applied. The data length (2H) is the number
// of those bytes (1 to X'FF').
// Errors: 01 ARQC mismatch, 04 invalid mode, 05 unknown scheme ID, 10 MK-AC
// parity, 27 MK-AC not double length, 80 data shorter than its length,
// 81 zero-length data, 15 a missing ';'.
func (h *HSM) arqc(_ context.Context, r *fieldReader) (model.Response, error) {
	m, err := r.readN(1)
	if err != nil {
		return model.Response{}, err
	}
	mode := m[0]
	if mode < '0' || mode > '4' {
		return model.Response{}, model.Errorf(kqInvalidMode, "invalid KQ mode %q", mode)
	}
	sid, err := r.readN(1)
	if err != nil {
		return model.Response{}, err
	}
	scheme, found := crypto.EMVSchemes[sid[0]]
	if !found {
		return model.Response{}, model.Errorf(kqUnknownScheme, "unrecognised scheme ID %q", sid)
	}
	if mode >= '3' {
		if sid[0] != crypto.EMVSchemeVisa {
			return model.Response{}, model.Errorf(kqModeNeedsScheme0, "mode %c requires scheme ID 0", mode)
		}
		return model.Response{}, model.Errorf(model.ErrCommandDisabled, "discretionary data MAC modes are not supported")
	}
	kf, err := r.readKey(32)
	if err != nil {
		return model.Response{}, err
	}
	panPSN, err := r.readN(8)
	if err != nil {
		return model.Response{}, err
	}
	atc, err := r.readN(2)
	if err != nil {
		return model.Response{}, err
	}
	un, err := r.readN(4)
	if err != nil {
		return model.Response{}, err
	}
	var data []byte
	if mode != '2' {
		n, err := r.readHexInt(2)
		if err != nil {
			return model.Response{}, err
		}
		if n == 0 {
			return model.Response{}, model.Errorf(model.ErrZeroLengthData, "zero-length transaction data")
		}
		if data, err = r.readN(n); err != nil {
			return model.Response{}, model.Wrap(model.ErrDataLength, err)
		}
		if !r.accept(';') {
			return model.Response{}, inputErr("missing ';' before ARQC")
		}
	}
	arqc, err := r.readN(8)
	if err != nil {
		return model.Response{}, err
	}
	var arc []byte
	if mode != '0' {
		if arc, err = r.readN(2); err != nil {
			return model.Response{}, err
		}
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	mk, err := h.lmkKey(model.KeyMKAC, kf, model.ErrSourceParity)
	if err != nil {
		return model.Response{}, err
	}
	if len(mk) != 16 {
		return model.Response{}, model.Errorf(model.ErrIncompatibleLength, "MK-AC must be double length")
	}
	udk, err := crypto.EMVDeriveUDK(mk, panPSN)
	if err != nil {
		return model.Response{}, model.Wrap(model.ErrInternal, err)
	}
	sk, err := scheme.SessionKey(udk, atc, un)
	if err != nil {
		return model.Response{}, model.Wrap(model.ErrInternal, err)
	}
	if mode != '2' {
		want, err := crypto.EMVApplicationCryptogram(sk, data)
		if err != nil {
			return model.Response{}, model.Wrap(model.ErrInternal, err)
		}
		// Constant time, so a failed verify reveals nothing about the
		// expected cryptogram.
		if subtle.ConstantTimeCompare(want, arqc) != 1 {
			return model.Response{ErrorCode: model.ErrVerification, Warning: true}, nil
		}
	}
	if mode == '0' {
		return ok()
	}
	arpc, err := crypto.EMVARPCMethod1(sk, arqc, arc)
	if err != nil {
		return model.Response{}, model.Wrap(model.ErrInternal, err)
	}
	// The ARPC is binary, so the response is built directly instead of
	// through ok(), which takes strings.
	return model.Response{ErrorCode: model.ErrNone, Data: arpc}, nil
}
