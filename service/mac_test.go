package service

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

const fipsText = "7654321 Now is the time for "

func TestMAFIPS113Vector(t *testing.T) {
	h := newTestHSM(t)
	tak := lmkEnc(t, h, model.KeyTAK, clearKey8, '0')
	resp := run(h, "MA", tak+fipsText)
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Equal(t, "F1D30F68", string(resp.Data))
	resp = run(h, "MA", tak+fipsText+"~%00")
	assert.Equal(t, "F1D30F68", string(resp.Data))
}

func TestTextMACCommands(t *testing.T) {
	h := newTestHSM(t)
	tak := lmkEnc(t, h, model.KeyTAK, clearKey8, '0')
	tak2 := lmkEnc(t, h, model.KeyTAK, clearKey, 'U')
	m2, err := crypto.X99MAC(hx(t, clearKey), []byte(fipsText))
	require.NoError(t, err)
	tests := []struct {
		name, code, body, want, data string
	}{
		{"MC ok", "MC", tak + "F1D30F68" + fipsText, model.ErrNone, ""},
		{"MC fail", "MC", tak + "F1D30F69" + fipsText, model.ErrVerification, ""},
		{"ME translate", "ME", tak + tak2 + "F1D30F68" + fipsText, model.ErrNone, upperHex(m2)[:8]},
		{"ME fail", "ME", tak + tak2 + "00000000" + fipsText, model.ErrVerification, ""},
		{"MA double TAK", "MA", tak2 + fipsText, model.ErrNone, upperHex(m2)[:8]},
		{"MC bad mac", "MC", tak + "ZZZZZZZZ", model.ErrInvalidInput, ""},
		{"MA bad tak", "MA", "K001", model.ErrUserStorage, ""},
		{"ME bad dst", "ME", tak + "K001", model.ErrUserStorage, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp := run(h, tc.code, tc.body)
			assert.Equal(t, tc.want, resp.ErrorCode)
			if tc.data != "" {
				assert.Equal(t, tc.data, string(resp.Data))
			}
		})
	}
	bad, err := h.encodeLMK(model.KeyTAK, make([]byte, 8), '0')
	require.NoError(t, err)
	assert.Equal(t, model.ErrSourceParity, run(h, "MA", bad+"x").ErrorCode)
	assert.Equal(t, model.ErrDestParity, run(h, "ME", tak+bad+"F1D30F68"+fipsText).ErrorCode)
}

func lenHex(n, digits int) string { return fmt.Sprintf("%0*X", digits, n) }

func TestBinaryMACCommands(t *testing.T) {
	h := newTestHSM(t)
	tak := lmkEnc(t, h, model.KeyTAK, clearKey8, '0')
	tak2 := lmkEnc(t, h, model.KeyTAK, clearKey, 'U')
	data := fipsText
	l := lenHex(len(data), 3)

	resp := run(h, "MK", tak+l+data)
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Equal(t, "F1D30F68", string(resp.Data))
	assert.Equal(t, model.ErrNone, run(h, "MM", tak+"F1D30F68"+l+data).ErrorCode)
	assert.Equal(t, model.ErrVerification, run(h, "MM", tak+"F1D30F00"+l+data).ErrorCode)
	resp = run(h, "MO", tak+tak2+"F1D30F68"+l+data)
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Len(t, resp.Data, 8)

	assert.Equal(t, model.ErrDataLength, run(h, "MK", tak+"000").ErrorCode)
	assert.Equal(t, model.ErrDataLength, run(h, "MK", tak+"321"+data).ErrorCode)
	assert.Equal(t, model.ErrDataLength, run(h, "MK", tak+"010abc").ErrorCode)
	assert.Equal(t, model.ErrInvalidInput, run(h, "MK", tak+"0G1").ErrorCode)
	assert.Equal(t, model.ErrInvalidInput, run(h, "MM", tak+"ZZ").ErrorCode)
	assert.Equal(t, model.ErrUserStorage, run(h, "MO", tak+"K001").ErrorCode)
	assert.Equal(t, model.ErrInvalidInput, run(h, "MK", tak+l+data+"extra").ErrorCode)
}

func TestMQMultiBlockMatchesSingle(t *testing.T) {
	h := newTestHSM(t)
	zak := lmkEnc(t, h, model.KeyZAK, clearKey8, '0')
	msg := strings.Repeat("ABCDEFGH", 6) + "tail"
	single := run(h, "MQ", "0"+zak+lenHex(len(msg), 3)+msg)
	require.Equal(t, model.ErrNone, single.ErrorCode)

	first := run(h, "MQ", "1"+zak+lenHex(24, 3)+msg[:24])
	require.Equal(t, model.ErrNone, first.ErrorCode)
	last := run(h, "MQ", "3"+zak+string(first.Data)+lenHex(len(msg)-24, 3)+msg[24:])
	require.Equal(t, model.ErrNone, last.ErrorCode)
	assert.Equal(t, single.Data, last.Data)

	tests := []struct {
		name, body, code string
	}{
		{"bad block", "9" + zak, model.ErrKeyLengthFlag},
		{"double ZAK", "0" + lmkEnc(t, h, model.KeyZAK, clearKey, 'U') + "001A", model.ErrKeyLength},
		{"unaligned middle", "1" + zak + "019" + strings.Repeat("A", 25), model.ErrDataLength},
		{"multi-block too small", "1" + zak + "010" + strings.Repeat("A", 16), model.ErrDataLength},
		{"bad iv", "2" + zak + "ZZ", model.ErrInvalidInput},
		{"missing", "", model.ErrInvalidInput},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(h, "MQ", tc.body).ErrorCode)
		})
	}
}

func TestMSX919(t *testing.T) {
	h := newTestHSM(t)
	tak := lmkEnc(t, h, model.KeyTAK, clearKey, 'U')
	zak := lmkEnc(t, h, model.KeyZAK, clearKey8, '0')
	msg := strings.Repeat("12345678", 6) + "end"
	want, err := crypto.X99MAC(hx(t, clearKey), []byte(msg))
	require.NoError(t, err)

	resp := run(h, "MS", "0010"+tak+lenHex(len(msg), 4)+msg)
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Equal(t, upperHex(want), string(resp.Data))

	hexMsg := strings.ToUpper(hex.EncodeToString([]byte(msg)))
	resp = run(h, "MS", "0011"+tak+lenHex(len(msg), 4)+hexMsg)
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Equal(t, upperHex(want), string(resp.Data))

	first := run(h, "MS", "1010"+tak+lenHex(24, 4)+msg[:24])
	require.Equal(t, model.ErrNone, first.ErrorCode)
	last := run(h, "MS", "3010"+tak+string(first.Data)+lenHex(len(msg)-24, 4)+msg[24:])
	require.Equal(t, model.ErrNone, last.ErrorCode)
	assert.Equal(t, upperHex(want), string(last.Data))

	resp = run(h, "MS", "0100"+zak+"0003abc")
	assert.Equal(t, model.ErrNone, resp.ErrorCode)
	// An empty message block is a length error, in binary and hex mode.
	assert.Equal(t, model.ErrDataLength, run(h, "MS", "0010"+tak+"0000").ErrorCode)
	assert.Equal(t, model.ErrDataLength, run(h, "MS", "0011"+tak+"0000").ErrorCode)

	tests := []struct {
		name, body, code string
	}{
		{"bad key type", "0210" + tak, model.ErrKeyTypeCode},
		{"bad key length", "0020" + tak, "06"},
		{"bad msg type", "0012" + tak, "03"},
		{"length flag mismatch", "0000" + tak + "0003abc", model.ErrIncompatibleLength},
		{"bad hex", "0011" + tak + "0001ZZ", model.ErrInvalidInput},
		{"short", "0010" + tak + "0010abc", model.ErrDataLength},
		{"bad block", "8", model.ErrKeyLengthFlag},
		{"no flags", "0", model.ErrInvalidInput},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(h, "MS", tc.body).ErrorCode)
		})
	}
}

func TestMUMWChained(t *testing.T) {
	h := newTestHSM(t)
	tak := lmkEnc(t, h, model.KeyTAK, clearKey8, '0')
	msg := strings.Repeat("A", 16) + "remainder"

	single := run(h, "MU", "0"+tak+lenHex(len(msg), 3)+msg)
	require.Equal(t, model.ErrNone, single.ErrorCode)
	require.Len(t, single.Data, 8)

	first := run(h, "MU", "1"+tak+lenHex(16, 3)+msg[:16])
	require.Equal(t, model.ErrNone, first.ErrorCode)
	require.Len(t, first.Data, 16)
	last := run(h, "MU", "3"+tak+string(first.Data)+lenHex(len(msg)-16, 3)+msg[16:])
	require.Equal(t, model.ErrNone, last.ErrorCode)
	assert.Equal(t, single.Data, last.Data)

	mac := string(single.Data)
	assert.Equal(t, model.ErrNone, run(h, "MW", "0"+tak+mac+lenHex(len(msg), 3)+msg).ErrorCode)
	assert.Equal(t, model.ErrVerification, run(h, "MW", "0"+tak+"00000000"+lenHex(len(msg), 3)+msg).ErrorCode)
	mid := run(h, "MW", "1"+tak+lenHex(16, 3)+msg[:16])
	require.Equal(t, model.ErrNone, mid.ErrorCode)
	assert.Equal(t, model.ErrNone, run(h, "MW", "3"+tak+string(mid.Data)+mac+lenHex(len(msg)-16, 3)+msg[16:]).ErrorCode)

	assert.Equal(t, model.ErrInvalidInput, run(h, "MU", "7").ErrorCode)
	assert.Equal(t, model.ErrInvalidInput, run(h, "MW", "0"+tak+"ZZ").ErrorCode)
	assert.Equal(t, model.ErrDataLength, run(h, "MU", "1"+tak+"003abc").ErrorCode)
}

func TestM6M8(t *testing.T) {
	h := newTestHSM(t)
	tak := lmkEnc(t, h, model.KeyTAK, clearKey, 'U')
	zak := lmkEnc(t, h, model.KeyZAK, clearKey8, '0')
	msg := "The quick brown fox jumps over"

	pad2, err := crypto.Pad([]byte(msg), crypto.PadMethod2)
	require.NoError(t, err)
	alg3, err := crypto.MACAlg3(hx(t, clearKey), nil, pad2)
	require.NoError(t, err)
	pad1, err := crypto.Pad([]byte(msg), crypto.PadMethod1)
	require.NoError(t, err)
	alg1, err := crypto.MACAlg1(hx(t, clearKey8), nil, pad1)
	require.NoError(t, err)
	pad3, err := crypto.Pad([]byte(msg), crypto.PadMethod3)
	require.NoError(t, err)
	alg1pad3, err := crypto.MACAlg1(hx(t, clearKey8), nil, pad3)
	require.NoError(t, err)

	tests := []struct {
		name, body, code, data string
	}{
		{"alg3 pad2 16H", "0" + "2132" + "003" + tak + lenHex(len(msg), 4) + msg, model.ErrNone, upperHex(alg3)},
		{"alg3 8H", "0" + "2032" + "003" + tak + lenHex(len(msg), 4) + msg, model.ErrNone, upperHex(alg3)[:8]},
		{"alg1 ZAK", "0" + "2011" + "008" + zak + lenHex(len(msg), 4) + msg, model.ErrNone, upperHex(alg1)[:8]},
		{"hex input", "0" + "1032" + "003" + tak + lenHex(2*len(msg), 4) + strings.ToUpper(hex.EncodeToString([]byte(msg))), model.ErrNone, upperHex(alg3)[:8]},
		{"alg1 pad3", "0" + "2013" + "008" + zak + lenHex(len(msg), 4) + msg, model.ErrNone, upperHex(alg1pad3)[:8]},
		{"bad mode", "4" + "2032", "02", ""},
		{"bad format", "0" + "9032", "03", ""},
		{"bad MAC size", "0" + "2232", model.ErrInvalidInput, ""},
		{"bad algorithm", "0" + "2022", "04", ""},
		{"bad padding", "0" + "2034", "09", ""},
		{"pad3 multi-block", "1" + "2033", "09", ""},
		{"bad key type", "0" + "2032" + "001" + tak, "05", ""},
		{"alg3 single key", "0" + "2032" + "008" + zak + "0001A", model.ErrKeyLength, ""},
		{"bad hex message", "0" + "1032" + "003" + tak + "0002ZZ", "06", ""},
		{"short message", "0" + "2032" + "003" + tak + "0010AB", "06", ""},
		{"too long", "0" + "2032" + "003" + tak + "7D01", "06", ""},
		{"no padding misaligned", "0" + "2030" + "003" + tak + "0003ABC", "06", ""},
		{"multi-block too small", "1" + "2032" + "003" + tak + lenHex(16, 4) + msg[:16], "06", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp := run(h, "M6", tc.body)
			assert.Equal(t, tc.code, resp.ErrorCode)
			if tc.data != "" {
				assert.Equal(t, tc.data, string(resp.Data))
			}
		})
	}

	// Chained: first block (24 bytes) then last block reproduces the single MAC.
	long := msg + " the lazy dog, twice over"
	padL, err := crypto.Pad([]byte(long), crypto.PadMethod2)
	require.NoError(t, err)
	alg3L, err := crypto.MACAlg3(hx(t, clearKey), nil, padL)
	require.NoError(t, err)
	first := run(h, "M6", "1"+"2032"+"003"+tak+lenHex(24, 4)+long[:24])
	require.Equal(t, model.ErrNone, first.ErrorCode)
	last := run(h, "M6", "3"+"2032"+"003"+tak+string(first.Data)+lenHex(len(long)-24, 4)+long[24:])
	require.Equal(t, model.ErrNone, last.ErrorCode)
	assert.Equal(t, upperHex(alg3L)[:8], string(last.Data))

	// M8 verify.
	assert.Equal(t, model.ErrNone, run(h, "M8", "0"+"2032"+"003"+tak+lenHex(len(msg), 4)+msg+upperHex(alg3)[:8]).ErrorCode)
	assert.Equal(t, model.ErrVerification, run(h, "M8", "0"+"2032"+"003"+tak+lenHex(len(msg), 4)+msg+"00000000").ErrorCode)
	assert.Equal(t, model.ErrInvalidInput, run(h, "M8", "0"+"2032"+"003"+tak+lenHex(len(msg), 4)+msg+"ZZ").ErrorCode)
}

func TestDataBlock(t *testing.T) {
	h := newTestHSM(t)
	tak := lmkEnc(t, h, model.KeyTAK, clearKey8, '0')
	enc := run(h, "HE", tak+"4E6F772069732074")
	require.Equal(t, model.ErrNone, enc.ErrorCode)
	assert.Equal(t, "3FA40E8A984D4815", string(enc.Data))
	dec := run(h, "HG", tak+string(enc.Data))
	require.Equal(t, model.ErrNone, dec.ErrorCode)
	assert.Equal(t, "4E6F772069732074", string(dec.Data))
	assert.Equal(t, model.ErrInvalidInput, run(h, "HE", tak+"XYZ").ErrorCode)
	assert.Equal(t, model.ErrInvalidInput, run(h, "HE", tak+"4E6F77206973207400").ErrorCode)
	assert.Equal(t, model.ErrUserStorage, run(h, "HE", "K000").ErrorCode)
	bad, err := h.encodeLMK(model.KeyTAK, make([]byte, 8), '0')
	require.NoError(t, err)
	assert.Equal(t, model.ErrSourceParity, run(h, "HG", bad+"4E6F772069732074").ErrorCode)
}
