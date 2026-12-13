package service

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

func TestKQAllSchemes(t *testing.T) {
	h := newTestHSM(t)
	mk := lmkEnc(t, h, model.KeyMKAC, clearZMK, 'U')
	panPSN := hx(t, "5413330089600010")
	atc := []byte{0x00, 0x2A}
	un := []byte{1, 2, 3, 4}
	data := hx(t, "000000001000000000000000082600000000000826090101000102030458000000")
	arc := []byte("00")

	for id, s := range crypto.EMVSchemes {
		t.Run(s.Name, func(t *testing.T) {
			udk, err := crypto.EMVDeriveUDK(hx(t, clearZMK), panPSN)
			require.NoError(t, err)
			sk, err := s.SessionKey(udk, atc, un)
			require.NoError(t, err)
			arqc, err := crypto.EMVApplicationCryptogram(sk, data)
			require.NoError(t, err)
			want, err := crypto.EMVARPCMethod1(sk, arqc, arc)
			require.NoError(t, err)

			body := func(mode string, cryptogram []byte, withARC bool) string {
				b := mode + string(id) + mk + string(panPSN) + string(atc) + string(un)
				if mode != "2" {
					b += lenHex(len(data), 2) + string(data) + ";"
				}
				b += string(cryptogram)
				if withARC {
					b += string(arc)
				}
				return b
			}
			resp := run(h, "KQ", body("0", arqc, false))
			assert.Equal(t, model.ErrNone, resp.ErrorCode)
			assert.Empty(t, resp.Data)

			resp = run(h, "KQ", body("1", arqc, true))
			require.Equal(t, model.ErrNone, resp.ErrorCode)
			assert.Equal(t, want, resp.Data)

			// Mode 2 has no transaction data and returns the same ARPC.
			resp = run(h, "KQ", body("2", arqc, true))
			require.Equal(t, model.ErrNone, resp.ErrorCode)
			assert.Equal(t, want, resp.Data)

			bad := append([]byte(nil), arqc...)
			bad[0] ^= 1
			assert.Equal(t, model.ErrVerification, run(h, "KQ", body("1", bad, true)).ErrorCode)
		})
	}

	tests := []struct {
		name, body, want string
	}{
		{"bad mode", "5", "04"},
		{"bad scheme", "09", "05"},
		{"no scheme 3", "03", "05"},
		{"mode 3 needs scheme 0", "31", "03"},
		{"mode 4 not supported", "40", model.ErrCommandDisabled},
		{"zero length data", "00" + mk + string(panPSN) + string(atc) + string(un) + "00;", model.ErrZeroLengthData},
		{"missing delimiter", "00" + mk + string(panPSN) + string(atc) + string(un) + "01" + "x" + "!", model.ErrInvalidInput},
		{"short data", "00" + mk + string(panPSN) + string(atc) + string(un) + "FF", model.ErrDataLength},
		{"single MK", "00" + "Z" + lmkEnc(t, h, model.KeyMKAC, clearKey8, 'Z') + string(panPSN) + string(atc) + string(un) + "01" + "x;" + "12345678", model.ErrIncompatibleLength},
		{"short", "00" + mk, model.ErrInvalidInput},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, run(h, "KQ", tc.body).ErrorCode)
		})
	}
}
