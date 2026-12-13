package service

import (
	"fmt"
	"math/big"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

const (
	transportDES = "0123456789ABCDEFFEDCBA9876543210"
	transportAES = "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F"
	zpkPPVV      = "0600" // LMK pair 06-07, variant 0: key type 001 (ZPK)
)

// exportableKB wraps a clear key in an exportable key block under the
// loaded LMK of the key's kind.
func exportableKB(t *testing.T, h *HSM, usage string, alg byte, clear string) string {
	t.Helper()
	lmk, err := h.outputKBLMK(KeyBlockAESID)
	require.NoError(t, err)
	b, err := lmk.wrap(crypto.KeyBlockHeader{Usage: usage, Algorithm: alg, ModeOfUse: 'N', KeyVersion: "00", Exportability: 'S'}, hx(t, clear))
	require.NoError(t, err)
	return b
}

// gkResult splits a GK response into the IV hex and the encrypted key.
func gkResult(t *testing.T, resp model.Response, ivHex int) (string, string) {
	t.Helper()
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d := string(resp.Data)
	n, err := strconv.Atoi(d[ivHex : ivHex+4])
	require.NoError(t, err)
	require.Len(t, d, ivHex+4+n)
	return d[:ivHex], d[ivHex+4:]
}

func TestRSAKeyTransportVariant(t *testing.T) {
	h := newTestHSM(t)
	der, priv := genRSA(t, h, "2"+"1024"+"02")
	pub := macPub(t, h, "02", der)
	zpk := lmkEnc(t, h, model.KeyZPK, transportDES, 'U')
	check := kcv(hx(t, transportDES), 16)
	oaep := "02" + "01" + "06" + "05label;"

	for _, c := range []struct {
		name, pad, kdbOut, kdbIn string
		ivHex                    int
	}{
		{"legacy", "01", "", "", 16},
		{"legacy explicit", "01", ";01", "=01", 16},
		{"unformatted", "01", ";03", "=03", 0},
		{"8-byte IV", "01", ";05", "", 16},
		{"OAEP", oaep, "", "", 16},
	} {
		t.Run(c.name, func(t *testing.T) {
			resp := run(h, "GK", "01"+c.pad+zpkPPVV+"1"+zpk+check+pub+c.kdbOut)
			iv, enc := gkResult(t, resp, c.ivHex)
			body := fmt.Sprintf("01%s%s%04d%s;99%s;0U0%s", c.pad, zpkPPVV, len(enc), enc, priv, c.kdbIn)
			resp = run(h, "GI", body)
			require.Equal(t, model.ErrNone, resp.ErrorCode)
			d := string(resp.Data)
			assert.Equal(t, iv, d[:c.ivHex])
			assert.Equal(t, transportDES, upperHex(decodeLMKField(t, h, model.KeyZPK, d[c.ivHex:c.ivHex+33])))
			assert.Equal(t, check, d[c.ivHex+33:])
		})
	}

	// A 6-digit check value, an untagged key and the '~' and '%' suffix.
	resp := run(h, "GK", "0101"+zpkPPVV+"1"+zpk+check+pub+"~;03%00")
	_, enc := gkResult(t, resp, 0)
	resp = run(h, "GI", fmt.Sprintf("0101%s%04d%s;99%s;001=03%%00", zpkPPVV, len(enc), enc, priv))
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Len(t, resp.Data, 32+6)
	assert.Equal(t, check[:6], string(resp.Data[32:]))

	// A single-length key with flag '0'.
	single := lmkEnc(t, h, model.KeyZPK, transportDES[:16], 0)
	resp = run(h, "GK", "0101"+zpkPPVV+"0"+single+kcv(hx(t, transportDES[:16]), 16)+pub)
	gkResult(t, resp, 16)
}

func TestRSAKeyTransportKeyBlock(t *testing.T) {
	h := newTestHSM(t)
	der, priv := genRSA(t, h, "1"+"1024"+"02"+"#0000")
	pub := blockPub(t, h, "02", der, "#E00N00")
	kb := exportableKB(t, h, "D0", 'A', transportAES)
	check := checkOf(hx(t, transportAES), true, 6)

	resp := run(h, "GK", "0101FFFFF"+kb+check+pub)
	iv, enc := gkResult(t, resp, 32)
	resp = run(h, "GI", fmt.Sprintf("0101FFFF%04d%s;99%s;1S1#D0B00S00", len(enc), enc, priv))
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d := string(resp.Data)
	assert.Equal(t, iv, d[:32])
	assert.Equal(t, check, d[len(d)-6:])
	hdr, key, _, err := h.unwrapLMK(keyField{Tag: 'S', Block: d[33 : len(d)-6]})
	require.NoError(t, err)
	assert.Equal(t, transportAES, upperHex(key))
	assert.Equal(t, "D0A", hdr.Usage+string(hdr.Algorithm))

	// A DES key exported from a key block, imported as a variant key.
	desKB := exportableKB(t, h, "P0", 'T', transportDES)
	resp = run(h, "GK", "0101FFFFF"+desKB+kcv(hx(t, transportDES), 16)+pub+";05")
	_, enc = gkResult(t, resp, 16)
	resp = run(h, "GI", fmt.Sprintf("0101%s%04d%s;99%s;0U", zpkPPVV, len(enc), enc, priv))
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Equal(t, transportDES, upperHex(decodeLMKField(t, h, model.KeyZPK, string(resp.Data[16:49]))))

	// A non-exportable key block cannot leave.
	locked := lmkKB(t, h, "D0", 'A', transportAES)
	assert.Equal(t, model.ErrExportability, run(h, "GK", "0101FFFFF"+locked+check+pub).ErrorCode)
	// An AES key needs a key block LMK on import.
	assert.Equal(t, errHashID, run(h, "GI", fmt.Sprintf("0101%s%04d%s;99%s;1U", zpkPPVV, len(enc), enc, priv)).ErrorCode)
}

func TestRSADataImport(t *testing.T) {
	h := newTestHSM(t)
	der, priv := genRSA(t, h, "4"+"1024"+"02")
	k, err := crypto.ParseRSAPublicKey(der, true)
	require.NoError(t, err)
	enc, err := crypto.RSAEncrypt(k, crypto.RSAEncPKCS1, crypto.OAEPParams{}, []byte("pre-master secret"))
	require.NoError(t, err)
	resp := run(h, "GI", fmt.Sprintf("0101%s%04d%s;99%s", zpkPPVV, len(enc), enc, priv))
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Equal(t, "0017pre-master secret", string(resp.Data))
}

func TestRSAKeyTransportErrors(t *testing.T) {
	h := newTestHSM(t)
	der, priv := genRSA(t, h, "2"+"1024"+"02")
	_, signOnly := genRSA(t, h, "0"+"0512"+"02")
	pub := macPub(t, h, "02", der)
	zpk := lmkEnc(t, h, model.KeyZPK, transportDES, 'U')
	check := kcv(hx(t, transportDES), 16)
	gk := func(s string) string { return run(h, "GK", s).ErrorCode }
	gi := func(s string) string { return run(h, "GI", s).ErrorCode }

	_, enc := gkResult(t, run(h, "GK", "0101"+zpkPPVV+"1"+zpk+check+pub), 16)
	data := fmt.Sprintf("%04d%s;", len(enc), enc)
	for body, code := range map[string]string{
		"02":                                errSignatureID,
		"0103":                              errPadMode,
		"010202":                            errOAEPMGF,
		"01020109":                          errOAEPHash,
		"0102010600":                        errOAEPParam,
		"010201060x":                        errOAEPParam,
		"0101" + "0700":                     errHashID,
		"0101" + "06A0":                     errHashID,
		"0101" + zpkPPVV + "=":              model.ErrInvalidInput,
		"0101" + zpkPPVV + "3" + zpk:        errDESKeyFlag,
		"0101" + zpkPPVV + "0" + zpk:        errDESKeyFlag,
		"0101" + zpkPPVV + "1" + zpk + "00": model.ErrInvalidInput,
		"0101" + zpkPPVV + "1" + zpk + "0000000000000000" + pub:     errSignature,
		"0101" + zpkPPVV + "1" + zpk + check + "|":                  model.ErrInvalidInput, // public key field too short
		"0101" + zpkPPVV + "1" + zpk + check + pub + "X":            model.ErrVerification,
		"0101" + zpkPPVV + "1" + zpk + check + pub + ";02":          errKeyDataBlock,
		"0101" + zpkPPVV + "1" + zpk + check + pub[:4] + "\x30\x05": errPublicKeyRules,
		"0101FFFFX":       errDESKeyFlag,
		"0101FFFFF" + zpk: errDESKeyFlag,
	} {
		assert.Equal(t, code, gk(body), "GK %q", body)
	}
	for body, code := range map[string]string{
		"0101" + zpkPPVV + "=":                            model.ErrInvalidInput,
		"0101" + zpkPPVV + "0000;":                        model.ErrDataLength,
		"0101" + zpkPPVV + data + "99" + signOnly:         errPrivateKeyType,
		"0101" + zpkPPVV + data + "99" + priv + ";2U":     errHashID,
		"0101" + zpkPPVV + data + "99" + priv + "|":       model.ErrInvalidInput,
		"0101" + zpkPPVV + data + "99" + priv + "=04":     errKeyDataBlock,
		"0101" + zpkPPVV + data + "99" + priv + "=03":     errClearBlock,
		"0101" + zpkPPVV + data + "99" + priv + ";1U=03":  errHashID,
		"0101" + zpkPPVV + data + "99" + priv + ";0Q":     model.ErrKeyScheme,
		"0101FFFF" + data + "99" + priv:                   model.ErrInvalidInput,
		"0101FFFF" + data + "99" + priv + "#D0B00Q00":     model.ErrExportability,
		"0101FFFF" + data + "99" + priv + "%01#P0Z00S00":  model.ErrModeOfUse,
		"0102010600;" + zpkPPVV + data + "99" + priv:      errOAEP,
		"0101" + zpkPPVV + "0004abcd;99" + priv:           errClearBlock,
		"0101" + zpkPPVV + data + "99" + priv + "%00junk": model.ErrInvalidInput,
	} {
		assert.Equal(t, code, gi(body), "GI %q", body)
	}
}

func TestVerifySignatureErrors(t *testing.T) {
	h := newTestHSM(t)
	pub := bin(t, "60973C58"+examplePub320) + exampleAuth
	sig := bin(t, exampleSig320)
	for body, code := range map[string]string{
		"090101":      errHashID,
		"030301":      errSignatureID,
		"030102":      errPadMode,
		"03022":       errSigFormat,
		"0301010000;": errLength76,
		"0301010039" + sig[:39] + ";0003abc;" + pub:                        errLength76,
		"0301010040" + sig + ";0000;":                                      model.ErrDataLength,
		"0301010040" + sig + ";0003abc;" + bin(t, "60973C58") + "\x30\x05": errPrivateKeyFlag,
		"0301010040" + sig + ";0003abc;" + pub + "~%01x":                   model.ErrInvalidInput,
		"0301040040" + sig + ";0003abc;" + pub:                             errHashID, // PSS needs a standard hash
		"0401010040" + sig + ";0003abc;" + pub:                             errDigestInfo,
	} {
		assert.Equal(t, code, run(h, "EY", body).ErrorCode, "%q", body)
	}
	// A public key block that is not usage 02, or of the wrong algorithm.
	notPub := exportableKB(t, h, "D0", 'A', transportAES)
	assert.Equal(t, model.ErrKeyUsage, run(h, "EY", "0301010040"+sig+";0003abc;"+notPub).ErrorCode)
	der, _ := genRSA(t, h, "0"+"0512"+"02")
	rsaBlock := blockPub(t, h, "02", der, "#V00N00")
	assert.Equal(t, model.ErrAlgorithm, run(h, "EY", "060200040"+sig+";0003abc;"+rsaBlock).ErrorCode)
}

func TestReadExponentErrors(t *testing.T) {
	h := newTestHSM(t)
	for body, code := range map[string]string{
		"6" + "0512" + "02":                      errHashID,
		"0" + "0256" + "02":                      errPrivateKeyFlag,
		"0" + "05x2" + "02":                      errPrivateKeyFlag,
		"0" + "0512" + "03":                      errPrivateKeyType,
		"0" + "0512" + "02" + "0001\x01":         errSignatureID,
		"0" + "0512" + "02" + "0040":             errSignatureID,
		"0" + "0512" + "02" + "0017\x01\x00\x00": errEvenExponent,
		"0" + "0512" + "02" + "0017\x00\x00\x01": errSignatureID,
		"0" + "0512" + "02" + "0017\x01":         model.ErrInvalidInput,
		"0" + "0512" + "02" + "#x":               model.ErrKeyVersionNumber,
		"0" + "0512" + "02" + "&Q":               model.ErrExportability,
		"0" + "0512" + "02" + "&":                model.ErrInvalidInput,
		"0" + "0512" + "02" + "%09":              model.ErrLMKIdentifier,
		"0" + "0512" + "02" + "junk":             model.ErrInvalidInput,
	} {
		assert.Equal(t, code, run(h, "EI", body).ErrorCode, "%q", body)
	}
	// A key block LMK must be loaded for key block output.
	assert.Equal(t, model.ErrKeyScheme, run(newTestHSMWith(t), "EI", "0"+"0512"+"02#0000").ErrorCode)
}

func TestVariantPrivateKeyChecks(t *testing.T) {
	h := newTestHSM(t)
	// A key that decrypts to an unknown key type indicator.
	clear := make([]byte, 16)
	clear[0] = '9'
	enc, err := h.lmk.EncryptData(model.KeyRSAPrivate, clear)
	require.NoError(t, err)
	_, err = h.decryptVariantPrivate(enc)
	assert.Equal(t, errPrivateKeyLen, model.CodeOf(err), "an empty DER does not parse")

	k, err := crypto.GenerateRSAKey(512, bigE())
	require.NoError(t, err)
	field, err := h.variantPrivate('9', k)
	require.NoError(t, err)
	_, err = h.decryptVariantPrivate([]byte(field[4:]))
	assert.Equal(t, errPrivateKeyType, model.CodeOf(err))

	// A key block that is not a private key.
	_, err = h.blockPrivate(keyField{Tag: 'S', Block: exportableKB(t, h, "D0", 'A', transportAES)[1:]})
	assert.Equal(t, model.ErrKeyUsage, model.CodeOf(err))
}

func bigE() *big.Int { return big.NewInt(65537) }
