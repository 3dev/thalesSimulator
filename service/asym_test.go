package service

import (
	"fmt"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// Published example public keys and MACs under the variant test LMK.
const (
	examplePub512 = "30470240AE213EBDFE272616058114CA5D6E8DDD2F976EF0C6D6F6ADE0204E916CE0B5C704A1A9" +
		"F1F631F578D7B87D1981951BB99A572400AC43BB3AF8C2A4068A0052250203010001"
	examplePub320 = "302F0228B4FA9DC06844F408116C0B8EF7D1046593F73FB44F432E3732891C4E75F5C0EA07D968D2FFB5E6250203010001"
	exampleSig320 = "6F3291898D0488CB52478A84628596617CE7F92BB22724771072F0885F823C5210AEDA2CAE0A6848"
	exampleAuth   = "AUTHEN-DATA"
)

func bin(t *testing.T, s string) string { return string(hx(t, s)) }

func TestImportPublicKeyExample(t *testing.T) {
	h := newTestHSM(t)
	resp := run(h, "EO", "01"+bin(t, examplePub512)+exampleAuth)
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Equal(t, "9C350891"+examplePub512, upperHex(resp.Data))

	resp = run(h, "EO", "01"+bin(t, examplePub320)+exampleAuth+"~%00")
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Equal(t, "60973C58", upperHex(resp.Data[:4]))
}

func TestVerifySignatureExample(t *testing.T) {
	h := newTestHSM(t)
	tail := ";0003abc;" + bin(t, "60973C58"+examplePub320) + exampleAuth
	resp := run(h, "EY", "0301010040"+bin(t, exampleSig320)+tail)
	assert.Equal(t, model.ErrNone, resp.ErrorCode)
	assert.Empty(t, resp.Data)

	bad := []byte(bin(t, exampleSig320))
	bad[5] ^= 1
	assert.Equal(t, errClearBlock, run(h, "EY", "0301010040"+string(bad)+tail).ErrorCode)
	assert.Equal(t, errSignature, run(h, "EY", "0301010040"+bin(t, exampleSig320)+";0003abd;"+bin(t, "60973C58"+examplePub320)+exampleAuth).ErrorCode)
	assert.Equal(t, errHashOID, run(h, "EY", "0101010040"+bin(t, exampleSig320)+tail).ErrorCode)
	assert.Equal(t, model.ErrVerification, run(h, "EY", "0301010040"+bin(t, exampleSig320)+tail+"X").ErrorCode)
}

// genRSA runs EI and returns the public key DER and the private key field
// as EW expects it after the '99' flag.
func genRSA(t *testing.T, h *HSM, body string) ([]byte, string) {
	t.Helper()
	resp := run(h, "EI", body)
	require.Equal(t, model.ErrNone, resp.ErrorCode, body)
	n, err := crypto.DERLength(resp.Data)
	require.NoError(t, err)
	return resp.Data[:n], string(resp.Data[n:])
}

// macPub runs EO and returns the variant public key field (MAC + DER).
func macPub(t *testing.T, h *HSM, enc string, der []byte) string {
	t.Helper()
	resp := run(h, "EO", enc+string(der))
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	return string(resp.Data)
}

// blockPub runs EO and returns the public key as a key block.
func blockPub(t *testing.T, h *HSM, enc string, der []byte, tail string) string {
	t.Helper()
	resp := run(h, "EO", enc+string(der)+tail)
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	return string(resp.Data)
}

func signBody(p, data, priv string) string {
	return fmt.Sprintf("%s%04d%s;99%s", p, len(data), data, priv)
}

func verifyBody(p string, sig []byte, data, pub string) string {
	return fmt.Sprintf("%s%04d%s;%04d%s;%s", p, len(sig), sig, len(data), data, pub)
}

// signOK runs EW and returns the signature.
func signOK(t *testing.T, h *HSM, p, data, priv string) []byte {
	t.Helper()
	resp := run(h, "EW", signBody(p, data, priv))
	require.Equal(t, model.ErrNone, resp.ErrorCode, p)
	n, err := strconv.Atoi(string(resp.Data[:4]))
	require.NoError(t, err)
	require.Len(t, resp.Data, 4+n)
	return resp.Data[4:]
}

func TestRSAVariantSignVerify(t *testing.T) {
	h := newTestHSM(t)
	der, priv := genRSA(t, h, "0"+"1024"+"02")
	pub, err := crypto.ParseRSAPublicKey(der, true)
	require.NoError(t, err)
	assert.Equal(t, 1024, pub.N.BitLen())
	assert.Equal(t, 65537, pub.E)
	l, err := strconv.Atoi(priv[:4])
	require.NoError(t, err)
	assert.Len(t, priv, 4+l)

	mac := macPub(t, h, "02", der)
	for _, p := range []string{"010101", "020101", "030101", "050101", "060101", "070101", "080101", "060104", "010104"} {
		sig := signOK(t, h, p, "message", priv)
		assert.Len(t, sig, 128)
		assert.Equal(t, model.ErrNone, run(h, "EY", verifyBody(p, sig, "message", mac)).ErrorCode, p)
		assert.Equal(t, errSignature, run(h, "EY", verifyBody(p, sig, "massage", mac)).ErrorCode, p)
	}

	// No-hash mode signs a DigestInfo supplied by the host.
	di := bin(t, "3021300906052B0E03021A05000414") + string(crypto.MDC2([]byte("x"))[:16]) + "1234"
	sig := signOK(t, h, "040101", di, priv)
	assert.Equal(t, model.ErrNone, run(h, "EY", verifyBody("040101", sig, di, mac)).ErrorCode)
	assert.Equal(t, errDigestInfo, run(h, "EW", signBody("040101", "not der", priv)).ErrorCode)

	// A custom exponent and the unsigned encoding.
	der3, _ := genRSA(t, h, "2"+"0512"+"01"+"0002"+"\x03")
	pub3, err := crypto.ParseRSAPublicKey(der3, false)
	require.NoError(t, err)
	assert.Equal(t, 3, pub3.E)
	assert.Equal(t, 512, pub3.N.BitLen())
	der17, _ := genRSA(t, h, "1"+"0512"+"02"+"0017"+"\x01\x00\x01%00")
	pub17, err := crypto.ParseRSAPublicKey(der17, true)
	require.NoError(t, err)
	assert.Equal(t, 65537, pub17.E)

	// A key management only key cannot sign.
	_, kmPriv := genRSA(t, h, "1"+"0512"+"02")
	assert.Equal(t, errPrivateKeyType, run(h, "EW", signBody("060101", "m", kmPriv)).ErrorCode)
	// An RSA key cannot make an ECDSA signature.
	assert.Equal(t, errPrivateKeyType, run(h, "EW", signBody("06020", "m", priv)).ErrorCode)
}

func TestRSAKeyBlockSignVerify(t *testing.T) {
	h := newTestHSM(t)
	for _, lmk := range []string{"%01", "%02"} {
		der, priv := genRSA(t, h, "0"+"1024"+"02"+lmk+"#0000&N")
		require.Equal(t, "FFFF", priv[:4])
		kb := priv[4:]
		require.Equal(t, byte('S'), kb[0])
		hdr, _, err := crypto.ParseKeyBlockHeader(kb[1:])
		require.NoError(t, err)
		assert.Equal(t, "03", hdr.Usage)
		assert.Equal(t, byte('R'), hdr.Algorithm)
		assert.Equal(t, byte('S'), hdr.ModeOfUse)
		assert.Equal(t, lmk[1:], hdr.Reserved)

		pub := blockPub(t, h, "02", der, lmk+"#V00N00")
		require.Equal(t, byte('S'), pub[0])
		sig := signOK(t, h, "060101", "data", priv)
		assert.Equal(t, model.ErrNone, run(h, "EY", verifyBody("060101", sig, "data", pub)).ErrorCode, lmk)
		assert.Equal(t, errSignature, run(h, "EY", verifyBody("060101", sig, "dat4", pub)).ErrorCode)

		// A tampered public key block fails its MAC.
		bad := flipHex(pub, len(pub)-20)
		assert.Equal(t, model.ErrKeyBlockAuth, run(h, "EY", verifyBody("060101", sig, "data", bad)).ErrorCode)
		// A public key block whose mode of use forbids verification.
		encOnly := blockPub(t, h, "02", der, lmk+"#E00N00")
		assert.Equal(t, model.ErrModeOfUse, run(h, "EY", verifyBody("060101", sig, "data", encOnly)).ErrorCode)
	}

	// Key type indicators map to usage and mode of use.
	for kti, want := range map[string]string{"1": "03D", "2": "03N", "3": "04S", "4": "06N", "5": "05D"} {
		_, priv := genRSA(t, h, kti+"0512"+"02"+"#00"+"00")
		hdr, _, err := crypto.ParseKeyBlockHeader(priv[5:])
		require.NoError(t, err)
		assert.Equal(t, want, hdr.Usage+string(hdr.ModeOfUse), kti)
	}
	// Over 2048 bits needs the AES key block LMK.
	assert.Equal(t, model.ErrAESUnderDESLMK, run(h, "EI", "0"+"3072"+"02").ErrorCode)
	assert.Equal(t, model.ErrAESUnderDESLMK, run(h, "EI", "0"+"3072"+"02%01#0000").ErrorCode)
}

func TestECCSignVerify(t *testing.T) {
	h := newTestHSM(t)
	for _, c := range []struct{ ref, sigLen string }{{"00", "64"}, {"01", "96"}, {"02", "132"}} {
		resp := run(h, "FY", "01"+c.ref+";0"+"03"+"#N00N00")
		require.Equal(t, model.ErrNone, resp.ErrorCode, c.ref)
		n, err := strconv.Atoi(string(resp.Data[:4]))
		require.NoError(t, err)
		der := resp.Data[4 : 4+n]
		priv := "FFFF" + string(resp.Data[4+n:])
		hdr, _, err := crypto.ParseKeyBlockHeader(priv[5:])
		require.NoError(t, err)
		assert.Equal(t, "03E", hdr.Usage+string(hdr.Algorithm))
		assert.Equal(t, byte('1'), hdr.Version, "AES key block LMK")

		pub := blockPub(t, h, "03", der, "#V00N00")
		sig := signOK(t, h, "06020", "data", priv)
		assert.Equal(t, c.sigLen, strconv.Itoa(len(sig)))
		assert.Equal(t, model.ErrNone, run(h, "EY", verifyBody("06020", sig, "data", pub)).ErrorCode)
		der1 := signOK(t, h, "08021", "data", priv)
		assert.Equal(t, model.ErrNone, run(h, "EY", verifyBody("08021", der1, "data", pub)).ErrorCode)
		assert.Equal(t, errSignature, run(h, "EY", verifyBody("06020", sig, "dat4", pub)).ErrorCode)
		// The variant MAC form works for ECC public keys too.
		mac := macPub(t, h, "03", der)
		assert.Equal(t, model.ErrNone, run(h, "EY", verifyBody("06020", sig, "data", mac)).ErrorCode)
		// An ECC key cannot make an RSA signature.
		assert.Equal(t, errPrivateKeyType, run(h, "EW", signBody("060101", "m", priv)).ErrorCode)
	}

	for body, code := range map[string]string{
		"02" + "00" + "03#N00N00":     errCommandVersion,
		"01" + "03" + "03#N00N00":     errCurve,
		"01" + "0G" + "03#N00N00":     errCurve,
		"01" + "00;2" + "03#N00N00":   errKeyGenMethod,
		"01" + "00" + "01#N00N00":     errKeyEncoding,
		"01" + "00" + "03":            model.ErrInvalidInput,
		"01" + "00" + "03%01#N00N00":  model.ErrLMKScheme,
		"01" + "00" + "03#N00Q00":     model.ErrExportability,
		"01" + "00" + "03#N00N00junk": model.ErrInvalidInput,
	} {
		assert.Equal(t, code, run(h, "FY", body).ErrorCode, body)
	}
	assert.Equal(t, model.ErrLMKScheme, run(newTestHSMWith(t, testKBLMKDES), "FY", "010003#N00N00").ErrorCode)
}

func TestImportPublicKeyErrors(t *testing.T) {
	h := newTestHSM(t)
	pub := bin(t, examplePub512)
	k, err := crypto.ParseRSAPublicKey(hx(t, examplePub512), false)
	require.NoError(t, err)
	twos := string(crypto.MarshalRSAPublicKey(k, true))
	for body, code := range map[string]string{
		"04" + pub:                 errPrivateKeyType,
		"02" + pub:                 errPrivateKeyFlag, // unsigned key, two's complement claimed
		"01" + twos:                errPrivateKeyFlag,
		"01" + "\x30\x05":          errPrivateKeyFlag,
		"03" + pub:                 errECCPublicKey,
		"03" + "\x30\x05":          errECCPublicKey,
		"01" + pub + "~%01":        model.ErrInvalidInput, // a key block LMK needs the '#' fields
		"01" + pub + "#V00N00":     model.ErrNone,
		"01" + pub + "#V00Q00":     model.ErrExportability,
		"01" + pub + "#Z00N00":     model.ErrModeOfUse,
		"01" + pub + "%01#V00N00x": model.ErrInvalidInput,
		"01" + pub + "%07":         model.ErrLMKIdentifier,
	} {
		assert.Equal(t, code, run(h, "EO", body).ErrorCode, "%q", body)
	}
	// ECC public keys need the AES key block LMK.
	c, _ := crypto.ECCCurve("00")
	ek, err := crypto.GenerateECCKey(c)
	require.NoError(t, err)
	eder, err := crypto.MarshalECCPublicKey(&ek.PublicKey)
	require.NoError(t, err)
	assert.Equal(t, model.ErrLMKScheme, run(h, "EO", "03"+string(eder)+"%01#V00N00").ErrorCode)
}

func TestSignatureErrors(t *testing.T) {
	h := newTestHSM(t)
	_, priv := genRSA(t, h, "0"+"0512"+"02")
	for body, code := range map[string]string{
		signBody("090101", "m", priv):          errHashID,
		signBody("060301", "m", priv):          errSignatureID,
		signBody("060102", "m", priv):          errPadMode,
		signBody("06022", "m", priv):           errSigFormat,
		"0601010000;99" + priv:                 model.ErrDataLength,
		"0601019999m;99" + priv:                model.ErrDataLength,
		"0601010001mX99" + priv:                model.ErrInvalidInput,
		"0601010001m;00" + priv:                errPrivateKeyFlag,
		"0601010001m;99" + "00x":               errPrivateKeyLen,
		"0601010001m;99" + "0016abc":           errPrivateKeyLen,
		"0601010001m;99" + "0003abc":           errPrivateKeyLen,
		"0601010001m;99" + "0008abcdefgh":      errPrivateKeyLen,
		"0601010001m;99FFFX":                   errPrivateKeyLen,
		"0601010001m;99FFFFX":                  model.ErrKeyScheme,
		signBody("080104", "m", priv):          model.ErrDataLength, // PSS SHA-512 does not fit 512 bits
		signBody("060101", "m", priv) + "junk": model.ErrInvalidInput,
	} {
		assert.Equal(t, code, run(h, "EW", body).ErrorCode, "%q", body)
	}
}
