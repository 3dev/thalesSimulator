package service

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/3dev/thalesSimulator/model"
)

// Published worked examples that use the standard test LMK. Keys in these
// commands are encrypted under that LMK, so the expected responses are exact.

func TestVectorLMKVariantEncryption(t *testing.T) {
	h := newTestHSM(t)
	// Key type 209 (LMK 28-29 variant 2), scheme U.
	got := lmkEnc(t, h, model.MustKeyType("209"), "F1F1F1F1F1F1F1F1C1C1C1C1C1C1C1C1", 'U')
	assert.Equal(t, "U5178C9D3D1052B15BF6AEC458B4A4564", got)
	assert.Equal(t, "8357D9", kcv(hx(t, "F1F1F1F1F1F1F1F1C1C1C1C1C1C1C1C1"), 6))
}

func TestVectorCA(t *testing.T) {
	h := newTestHSM(t)
	resp := run(h, "CA", "U1750CDFB0757D3B3994430636DBB281B"+"UA787EF2F6595A8158EECE42B11702289"+
		"12"+"BFB87728013AD761"+"01"+"01"+"234567812345")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Equal(t, "0447125015E32C3FA301", string(resp.Data))
}

// CA with a TPK and ZPK in 3DES key blocks under the test key block LMK.
// The key blocks carry LMK ID 02; LMKs are matched by key block version.
func TestVectorCAKeyBlock(t *testing.T) {
	h := newTestHSM(t)
	resp := run(h, "CA", "S0005671DN00N00026C2A641FEA15E950310D601D7E274B4C74032139"+
		"S0005672DN00N00022BA44D32EE85E5BCEF74AA3C376D8C18EF702A70"+
		"12"+"3C8FFAD1C74C12AB"+"01"+"02"+"123456789012")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Equal(t, "04B9392CE3ABBA5BE702", string(resp.Data))
}

func TestVectorG0(t *testing.T) {
	h := newTestHSM(t)
	resp := run(h, "G0", "~U000595797DB29310FDF463ABB8396F45"+"U16FAD09093F342EC35AE6049B4F80834"+
		"609"+"FFFF01016E3658200007"+"080C2A27DF4D6A4F"+"01"+"01"+"345678912345")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Equal(t, "04BE09A161870F9E8F01", string(resp.Data))

	// The same ZPK and output block decode to PIN 1234 through CC, in PLUS
	// format with the 18-character testAccount field.
	zpk := "U16FAD09093F342EC35AE6049B4F80834"
	resp = run(h, "CC", zpk+zpk+"12"+"BE09A161870F9E8F"+"01"+"04"+"FFFFFF"+"345678912345")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Equal(t, "04", string(resp.Data[:2]))
}

func TestVectorM8(t *testing.T) {
	h := newTestHSM(t)
	data, err := hex.DecodeString("E8C3C44FF5BA508FBA491E938CC1E2C9AE605D47BDD50908")
	require.NoError(t, err)
	body := "0001000" + "8" + "UBEFAD634C0F5B85EDCF338F8B640F48F" + "0018" + string(data) + "2E311B62"
	resp := run(h, "M8", body)
	assert.Equal(t, model.ErrNone, resp.ErrorCode)
}

func TestVectorM6(t *testing.T) {
	h := newTestHSM(t)
	body := "0101200" + "8" + "U050743F67FBFD7D56562194469B344D9" + "0030" +
		"74212B3C32BBFAE5B21D21ABF3A47209FDA657F0D3A90C3A"
	resp := run(h, "M6", body)
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	// The example prints two MACs; this one matches its field table.
	assert.Equal(t, "4B72B3CB", string(resp.Data))
}
