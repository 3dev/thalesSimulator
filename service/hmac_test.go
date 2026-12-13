package service

import (
	gocrypto "crypto"
	"crypto/hmac"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// sealVariant returns an HMAC key field (length + key) under the Variant LMK.
func sealVariant(t *testing.T, h *HSM, hashID string, use byte, key []byte) string {
	t.Helper()
	hh, err := hashByID(hashID)
	require.NoError(t, err)
	s, err := h.sealHMAC(hmacVariant, "", hmacKey{hash: hh, use: use, key: key}, crypto.KeyBlockHeader{})
	require.NoError(t, err)
	return s
}

// sealOld returns an HMAC key field under the old LMK.
func sealOld(t *testing.T, h *HSM, hashID string, use byte, key []byte) string {
	t.Helper()
	hh, err := hashByID(hashID)
	require.NoError(t, err)
	enc, err := h.old.EncryptData(model.KeyHMAC, hmacKey{hash: hh, use: use, key: key}.pack())
	require.NoError(t, err)
	return fmt.Sprintf("%04d", len(enc)) + string(enc)
}

// sealKB returns an HMAC key field ('FFFF' + key block) under a key block LMK.
func sealKB(t *testing.T, h *HSM, usage string, mode, export byte, key []byte) string {
	t.Helper()
	hdr := crypto.KeyBlockHeader{Usage: usage, Algorithm: 'H', ModeOfUse: mode, KeyVersion: "00", Exportability: export}
	k, err := fromHeader(hdr, key)
	require.NoError(t, err)
	s, err := h.sealHMAC(hmacKeyBlock, "", k, hdr)
	require.NoError(t, err)
	return s
}

// openField decrypts an HMAC key field returned by a command.
func openField(t *testing.T, h *HSM, format, field string) hmacKey {
	t.Helper()
	r := &fieldReader{b: []byte(field), storage: h.storage}
	f, err := readHMACField(r, format)
	require.NoError(t, err)
	require.Zero(t, r.remaining())
	k, err := h.openHMAC(f, h.lmk)
	require.NoError(t, err)
	return k
}

func dataField(s string) string { return fmt.Sprintf(";%05d%s", len(s), s) }

// RFC 2202 and RFC 4231 test case 2: key "Jefe".
func TestVectorLQRFC(t *testing.T) {
	h := newTestHSM(t)
	data := "what do ya want for nothing?"
	for _, tc := range []struct{ id, usage, mac string }{
		{"01", "61", "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"},
		{"05", "62", "a30e01098bc6dbbf45690f3a7e9e6d0f8bbea2a39e6148008fd05e44"},
		{"06", "63", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"},
		{"07", "64", "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"},
		{"08", "65", "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			mac, _ := hex.DecodeString(tc.mac)
			n := fmt.Sprintf("%04d", len(mac))
			res := run(h, "LQ", tc.id+n+"00"+sealVariant(t, h, tc.id, '3', []byte("Jefe"))+dataField(data))
			require.Equal(t, model.ErrNone, res.ErrorCode)
			assert.Equal(t, n+string(mac), string(res.Data))

			kb := sealKB(t, h, tc.usage, 'C', 'S', []byte("Jefe"))
			res = run(h, "LQ", "FF"+n+"04"+kb+dataField(data))
			require.Equal(t, model.ErrNone, res.ErrorCode)
			assert.Equal(t, n+string(mac), string(res.Data))
			// Truncated to half the hash length.
			half := fmt.Sprintf("%04d", len(mac)/2)
			res = run(h, "LQ", "FF"+half+"04"+kb+dataField(data))
			require.Equal(t, model.ErrNone, res.ErrorCode)
			assert.Equal(t, half+string(mac[:len(mac)/2]), string(res.Data))

			assert.Equal(t, model.ErrNone, run(h, "LS", tc.id+n+string(mac)+"00"+sealVariant(t, h, tc.id, '2', []byte("Jefe"))+dataField(data)).ErrorCode)
			assert.Equal(t, model.ErrNone, run(h, "LS", "FF"+n+string(mac)+"04"+kb[:4]+"S"+kb[4:]+dataField(data)).ErrorCode)
		})
	}
}

func TestHMACCommandErrors(t *testing.T) {
	h := newTestHSM(t)
	key := []byte(strings.Repeat("k", 32))
	both := sealVariant(t, h, "06", '3', key)
	gen := sealVariant(t, h, "06", '1', key)
	ver := sealVariant(t, h, "06", '2', key)
	kbGen := sealKB(t, h, "63", 'G', 'S', key)
	kbVer := sealKB(t, h, "63", 'V', 'S', key)
	mac := hmac.New(gocrypto.SHA256.New, key)
	mac.Write([]byte("data"))
	sum := string(mac.Sum(nil))
	flipped := []byte(sum)
	flipped[31] ^= 1
	other := string(flipped)
	d := dataField("data")
	broken := "0008" + "ABCDEFGH"
	for name, tc := range map[string]struct{ cmd, body, code string }{
		"LQ gen key":         {"LQ", "06" + "0032" + "00" + gen + d, model.ErrNone},
		"LQ verify key":      {"LQ", "06" + "0032" + "00" + ver + d, errHMACUsage},
		"LQ KB verify key":   {"LQ", "FF" + "0032" + "04" + kbVer + d, errHMACUsage},
		"LQ hash":            {"LQ", "09" + "0032" + "00" + both + d, errHashID},
		"LQ other hash":      {"LQ", "01" + "0020" + "00" + both + d, errHashID},
		"LQ too long":        {"LQ", "06" + "0033" + "00" + both + d, errHMACLength},
		"LQ too short":       {"LQ", "06" + "0015" + "00" + both + d, errHMACLength},
		"LQ format":          {"LQ", "06" + "0032" + "09" + both + d, errHMACFormat},
		"LQ format LMK":      {"LQ", "06" + "0032" + "00" + both + d + "%01", errHMACFormat},
		"LQ KB format LMK":   {"LQ", "FF" + "0032" + "04" + kbGen + d + "%00", errHMACFormat},
		"LQ broken key":      {"LQ", "06" + "0032" + "00" + broken + d, errHMACKey},
		"LQ odd key":         {"LQ", "06" + "0032" + "00" + "0003" + "ABC" + d, errHMACKey},
		"LQ KB length":       {"LQ", "FF" + "0032" + "04" + "0000" + kbGen[4:] + d, model.ErrInvalidInput},
		"LQ KB short":        {"LQ", "FF" + "0032" + "04" + "FFFF" + "12", model.ErrInvalidInput},
		"LQ KB bad length":   {"LQ", "FF" + "0032" + "04" + "FFFF" + "1XXXX", model.ErrKeyBlockFormat},
		"LQ not HMAC block":  {"LQ", "FF" + "0032" + "04" + "FFFF" + lmkKB(t, h, "M1", 'T', clearKey)[1:] + d, errHMACUsage},
		"LQ no data":         {"LQ", "06" + "0032" + "00" + both + ";", model.ErrInvalidInput},
		"LQ short data":      {"LQ", "06" + "0032" + "00" + both + ";00009abc", model.ErrInvalidInput},
		"LQ trailing":        {"LQ", "06" + "0032" + "00" + both + d + "x", model.ErrInvalidInput},
		"LQ no length":       {"LQ", "06" + "00", model.ErrInvalidInput},
		"LQ no hash":         {"LQ", "0", model.ErrInvalidInput},
		"LQ no format":       {"LQ", "06" + "0032", model.ErrInvalidInput},
		"LQ key length":      {"LQ", "06" + "0032" + "00" + "00x", model.ErrInvalidInput},
		"LS match":           {"LS", "06" + "0032" + sum + "00" + both + d, model.ErrNone},
		"LS mismatch":        {"LS", "06" + "0032" + other + "00" + both + d, model.ErrVerification},
		"LS truncated":       {"LS", "06" + "0016" + sum[:16] + "00" + both + d, model.ErrNone},
		"LS gen key":         {"LS", "06" + "0032" + sum + "00" + gen + d, errHMACUsage},
		"LS KB gen key":      {"LS", "FF" + "0032" + sum + "04" + kbGen + d, errHMACUsage},
		"LS KB verify key":   {"LS", "FF" + "0032" + sum + "04" + kbVer + d, model.ErrNone},
		"LS short HMAC":      {"LS", "06" + "0032" + "abc", model.ErrInvalidInput},
		"LS no HMAC length":  {"LS", "06", model.ErrInvalidInput},
		"LS hash":            {"LS", "02" + "0032" + sum + "00" + both + d, errHashID},
		"LS length":          {"LS", "06" + "0010" + sum[:10] + "00" + both + d, errHMACLength},
		"LS AES key block":   {"LS", "FF" + "0032" + sum + "04" + "FFFF" + lmkKB(t, h, "M7", 'A', clearKey)[1:] + d, errHMACUsage},
		"LS unknown version": {"LS", "FF" + "0032" + sum + "04" + "FFFF" + "90016" + strings.Repeat("0", 11) + d, model.ErrKeyBlockHeaderID},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(h, tc.cmd, tc.body).ErrorCode)
		})
	}
}

func TestL0GenerateHMACKey(t *testing.T) {
	h := newTestHSM(t)
	res := run(h, "L0", "06"+"03"+"0032"+"00")
	require.Equal(t, model.ErrNone, res.ErrorCode)
	k := openField(t, h, hmacVariant, string(res.Data))
	assert.Len(t, k.key, 32)
	assert.Equal(t, "06", k.hash.id)
	assert.Equal(t, byte('3'), k.use)
	res2 := run(h, "LQ", "06"+"0032"+"00"+string(res.Data)+dataField("abc"))
	require.Equal(t, model.ErrNone, res2.ErrorCode)
	m := hmac.New(gocrypto.SHA256.New, k.key)
	m.Write([]byte("abc"))
	assert.Equal(t, "0032"+string(m.Sum(nil)), string(res2.Data))

	res = run(h, "L0", "FF"+"FF"+"0064"+"04"+"%02"+"#"+"65"+"H0"+"G"+"03"+"S"+"00")
	require.Equal(t, model.ErrNone, res.ErrorCode)
	require.True(t, strings.HasPrefix(string(res.Data), "FFFF1"))
	k = openField(t, h, hmacKeyBlock, string(res.Data))
	assert.Len(t, k.key, 64)
	assert.Equal(t, "08", k.hash.id)
	assert.Equal(t, byte('1'), k.use)
	assert.Equal(t, "03", k.hdr.KeyVersion)

	res = run(h, "L0", "FF"+"FF"+"0020"+"04"+"%01"+"#"+"61"+"H0"+"V"+"00"+"N"+"00")
	require.Equal(t, model.ErrNone, res.ErrorCode)
	require.True(t, strings.HasPrefix(string(res.Data), "FFFF0"), "3DES key block LMK")

	for name, tc := range map[string]struct{ body, code string }{
		"hash":          {"02" + "03" + "0032" + "00", errHashID},
		"use":           {"06" + "04" + "0032" + "00", errHMACUsage},
		"short key":     {"06" + "03" + "0015" + "00", errHMACLength},
		"long key":      {"06" + "03" + "0257" + "00", errHMACLength},
		"format":        {"06" + "03" + "0032" + "01", errHMACFormat},
		"format LMK":    {"06" + "03" + "0032" + "00" + "%02", errHMACFormat},
		"KB on variant": {"FF" + "FF" + "0032" + "04" + "%00" + "#63H0C00N00", errHMACFormat},
		"fields on 00":  {"06" + "03" + "0032" + "00" + "#63H0C00N00", model.ErrInvalidInput},
		"no fields":     {"FF" + "FF" + "0032" + "04", model.ErrInvalidInput},
		"KB usage":      {"FF" + "FF" + "0032" + "04" + "#M1H0C00N00", errHMACUsage},
		"KB algorithm":  {"FF" + "FF" + "0032" + "04" + "#63A0C00N00", model.ErrAlgorithm},
		"KB mode":       {"FF" + "FF" + "0032" + "04" + "#63H0E00N00", model.ErrModeOfUse},
		"KB export":     {"FF" + "FF" + "0032" + "04" + "#63H0C00X00", model.ErrExportability},
		"KB KVN":        {"FF" + "FF" + "0032" + "04" + "#63H0C", model.ErrInvalidInput},
		"KB short":      {"FF" + "FF" + "0032" + "04" + "#63H", model.ErrInvalidInput},
		"KB no usage":   {"FF" + "FF" + "0032" + "04" + "#6", model.ErrInvalidInput},
		"KB opt":        {"FF" + "FF" + "0032" + "04" + "#63H0C00N", model.ErrInvalidInput},
		"KB export len": {"FF" + "FF" + "0032" + "04" + "#63H0C00", model.ErrInvalidInput},
		"KB mode len":   {"FF" + "FF" + "0032" + "04" + "#63H0", model.ErrInvalidInput},
		"no format":     {"06" + "03" + "0032", model.ErrInvalidInput},
		"no length":     {"06" + "03", model.ErrInvalidInput},
		"no use":        {"06", model.ErrInvalidInput},
		"no hash":       {"", model.ErrInvalidInput},
		"trailing":      {"06" + "03" + "0032" + "00" + "x", model.ErrInvalidInput},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(h, "L0", tc.body).ErrorCode)
		})
	}
}

func TestLULWRoundTrips(t *testing.T) {
	h := newTestHSM(t)
	key := []byte(strings.Repeat("\x5a", 21))
	zmk := lmkEnc(t, h, model.KeyZMK, clearKey, 'U')
	lmkKey := sealVariant(t, h, "01", '1', key)

	// Variant transports: LW's output goes straight back into LU.
	for _, tr := range []string{"00", "01", "02", "03"} {
		t.Run("variant "+tr, func(t *testing.T) {
			res := run(h, "LW", zmk+"00"+tr+lmkKey)
			require.Equal(t, model.ErrNone, res.ErrorCode)
			d := string(res.Data)
			n := 4 + int(d[0]-'0')*1000 + int(d[1]-'0')*100 + int(d[2]-'0')*10 + int(d[3]-'0')
			body := zmk + d[:n] + ";" + tr + "00" + d[n:]
			res = run(h, "LU", body)
			require.Equal(t, model.ErrNone, res.ErrorCode)
			k := openField(t, h, hmacVariant, string(res.Data))
			assert.Equal(t, key, k.key)
			assert.Equal(t, "01", k.hash.id)
			assert.Equal(t, byte('1'), k.use)
			if tr != "00" {
				assert.Equal(t, "010"+"1"+"0021", d[n:])
			}
			// The same into a key block.
			res = run(h, "LU", zmk+d[:n]+";"+tr+"04"+d[n:]+"#61G00S00")
			require.Equal(t, model.ErrNone, res.ErrorCode)
			k = openField(t, h, hmacKeyBlock, string(res.Data))
			assert.Equal(t, key, k.key)
		})
	}

	// Key block transports.
	kbZMK := lmkKB(t, h, "K0", 'T', clearKey)
	aesZMK := lmkKB(t, h, "K0", 'A', clearKey+clearKey)
	kbKey := sealKB(t, h, "63", 'C', 'E', []byte(strings.Repeat("\x33", 32)))
	for name, z := range map[string]string{"04": kbZMK, "05": kbZMK, "05 AES": aesZMK, "04 AES": aesZMK} {
		tr := name[:2]
		t.Run("key block "+name, func(t *testing.T) {
			res := run(h, "LW", z+"04"+tr+kbKey)
			require.Equal(t, model.ErrNone, res.ErrorCode)
			d := string(res.Data)
			if tr == "05" {
				require.Equal(t, byte('R'), d[4])
			}
			res = run(h, "LU", z+"FFFF"+d[4:]+tr+"04")
			require.Equal(t, model.ErrNone, res.ErrorCode)
			k := openField(t, h, hmacKeyBlock, string(res.Data))
			assert.Equal(t, strings.Repeat("\x33", 32), string(k.key))
			assert.Equal(t, "63", k.hdr.Usage)
			_, hasHM := k.hdr.Block("HM")
			assert.False(t, hasHM)
		})
	}
	res := run(h, "LW", kbZMK+"04"+"04"+kbKey)
	require.Equal(t, model.ErrNone, res.ErrorCode)
	underZMK := string(res.Data[4:])
	res = run(h, "LW", kbZMK+"04"+"04"+kbKey+"&N")
	require.Equal(t, model.ErrNone, res.ErrorCode)
	res = run(h, "LU", kbZMK+"FFFF"+string(res.Data[4:])+"04"+"04")
	require.Equal(t, model.ErrNone, res.ErrorCode)
	assert.Equal(t, byte('N'), openField(t, h, hmacKeyBlock, string(res.Data)).hdr.Exportability)

	// A TR-31 block that is not an HMAC key.
	notHMAC := kekBlock(t, 'R', clearKey, crypto.KeyBlockHeader{Version: 'B', Reserved: "00", Usage: "M7", Algorithm: 'H', ModeOfUse: 'C', KeyVersion: "00", Exportability: 'E'}, clearKey)
	exportable := sealKB(t, h, "63", 'C', 'S', key)
	noExport := sealKB(t, h, "63", 'C', 'N', key)
	encOnly := sealKB(t, h, "63", 'C', 'E', key)
	short := lmkEnc(t, h, model.KeyZMK, clearKey8, '0')
	for name, tc := range map[string]struct{ cmd, body, code string }{
		"LW S to 01":         {"LW", kbZMK + "04" + "01" + exportable, model.ErrNone},
		"LW not exportable":  {"LW", kbZMK + "04" + "04" + noExport, model.ErrExportability},
		"LW E to 00":         {"LW", kbZMK + "04" + "00" + encOnly, model.ErrExportability},
		"LW variant to KB":   {"LW", zmk + "00" + "04" + lmkKey, errTransportFormat},
		"LW transport":       {"LW", zmk + "00" + "06" + lmkKey, errTransportFormat},
		"LW format":          {"LW", zmk + "02" + "00" + lmkKey, errHMACFormat},
		"LW format LMK":      {"LW", zmk + "00" + "00" + lmkKey + "%01", errHMACFormat},
		"LW AES ZMK":         {"LW", aesZMK + "04" + "00" + exportable, model.ErrKeyScheme},
		"LW single ZMK":      {"LW", "Z" + short + "04" + "05" + exportable, model.ErrWrappingKey},
		"LW modified export": {"LW", zmk + "00" + "00" + lmkKey + "&E", model.ErrExportability},
		"LW no export value": {"LW", zmk + "00" + "00" + lmkKey + "&", model.ErrInvalidInput},
		"LW trailing":        {"LW", zmk + "00" + "00" + lmkKey + "x", model.ErrInvalidInput},
		"LW bad key":         {"LW", zmk + "00" + "00" + "0008ABCDEFGH", errHMACKey},
		"LW no key":          {"LW", zmk + "00" + "00", model.ErrInvalidInput},
		"LW no transport":    {"LW", zmk + "00", model.ErrInvalidInput},
		"LW no format":       {"LW", zmk, model.ErrInvalidInput},
		"LW no ZMK":          {"LW", "", model.ErrInvalidInput},
		"LW wrong ZMK":       {"LW", lmkEnc(t, h, model.KeyZPK, clearKey, 'U') + "00" + "00" + lmkKey, model.ErrSourceParity},
		"LU transport":       {"LU", zmk + "0008" + "ABCDEFGH" + ";" + "07" + "00", errTransportFormat},
		"LU KB as 00":        {"LU", kbZMK + "FFFF" + kbKey[4:] + "00" + "04", errTransportFormat},
		"LU 04 to variant":   {"LU", kbZMK + "FFFF" + kbKey[4:] + "04" + "00", errTransportFormat},
		"LU no ';'":          {"LU", zmk + "0008" + "ABCDEFGH" + "00" + "00", model.ErrInvalidInput},
		"LU bad data":        {"LU", zmk + "0008" + "ABCDEFGH" + ";" + "00" + "00", errHMACKey},
		"LU odd data":        {"LU", zmk + "0003" + "ABC" + ";" + "00" + "00", errHMACKey},
		"LU 01 hash":         {"LU", zmk + "0008" + "ABCDEFGH" + ";" + "01" + "00" + "02" + "01" + "0008", errHashID},
		"LU 01 use":          {"LU", zmk + "0016" + "ABCDEFGHABCDEFGH" + ";" + "01" + "00" + "01" + "05" + "0010", errHMACUsage},
		"LU 01 length":       {"LU", zmk + "0016" + "ABCDEFGHABCDEFGH" + ";" + "01" + "00" + "01" + "01" + "0009", errHMACLength},
		"LU 01 mismatch":     {"LU", zmk + "0016" + "ABCDEFGHABCDEFGH" + ";" + "01" + "00" + "01" + "01" + "0017", errHMACKey},
		"LU 01 fields":       {"LU", zmk + "0016" + "ABCDEFGHABCDEFGH" + ";" + "01" + "00" + "01", model.ErrInvalidInput},
		"LU 01 use field":    {"LU", zmk + "0016" + "ABCDEFGHABCDEFGH" + ";" + "01" + "00" + "0", model.ErrInvalidInput},
		"LU 01 hash field":   {"LU", zmk + "0016" + "ABCDEFGHABCDEFGH" + ";" + "01" + "00", model.ErrInvalidInput},
		"LU AES ZMK":         {"LU", aesZMK + "0008" + "ABCDEFGH" + ";" + "00" + "04", model.ErrKeyScheme},
		"LU not HMAC TR-31":  {"LU", kbZMK + "FFFF" + notHMAC + "05" + "04", errHMACUsage},
		"LU format":          {"LU", zmk + "0008" + "ABCDEFGH" + ";" + "00" + "09", errHMACFormat},
		"LU no format":       {"LU", zmk + "0008" + "ABCDEFGH" + ";" + "00", model.ErrInvalidInput},
		"LU no transport":    {"LU", zmk + "0008" + "ABCDEFGH" + ";", model.ErrInvalidInput},
		"LU short key":       {"LU", zmk + "0008" + "AB", model.ErrInvalidInput},
		"LU no length":       {"LU", zmk + "00", model.ErrInvalidInput},
		"LU no ZMK":          {"LU", "", model.ErrInvalidInput},
		"LU KB fields":       {"LU", zmk + "0008" + "ABCDEFGH" + ";" + "00" + "04" + "#63", model.ErrInvalidInput},
		"LU export":          {"LU", kbZMK + "FFFF" + underZMK + "04" + "04" + "#63C00E00", model.ErrExportability},
		"LU trailing":        {"LU", zmk + "0008" + "ABCDEFGH" + ";" + "00" + "00" + "x", model.ErrInvalidInput},
		"LU KB no fields":    {"LU", zmk + "0008" + "ABCDEFGH" + ";" + "00" + "04", errHMACKey},
		"LU wrong ZMK":       {"LU", lmkEnc(t, h, model.KeyZPK, clearKey, 'U') + "0008" + "ABCDEFGH" + ";" + "00" + "00", model.ErrSourceParity},
		"LU bad KB":          {"LU", kbZMK + "FFFF" + "S9" + "0016" + strings.Repeat("0", 11) + "04" + "04", model.ErrKeyBlockHeaderID},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(h, tc.cmd, tc.body).ErrorCode)
		})
	}

	// From variant transport into a key block, the '#' usage must match
	// the hash and the mode the key's use.
	res = run(h, "LW", zmk+"00"+"00"+lmkKey)
	require.Equal(t, model.ErrNone, res.ErrorCode)
	body := zmk + string(res.Data) + ";" + "00" + "04"
	assert.Equal(t, model.ErrInvalidInput, run(h, "LU", body).ErrorCode, "# fields required")
	assert.Equal(t, errHMACUsage, run(h, "LU", body+"#63G00S00").ErrorCode)
	assert.Equal(t, model.ErrModeOfUse, run(h, "LU", body+"#61V00S00").ErrorCode)
}

func TestLYTranslateHMACKey(t *testing.T) {
	h := newTestHSM(t)
	key := []byte(strings.Repeat("\x11", 20))
	old := sealOld(t, h, "01", '2', key)

	res := run(h, "LY", "00"+"00"+old)
	require.Equal(t, model.ErrNone, res.ErrorCode)
	k := openField(t, h, hmacVariant, string(res.Data))
	assert.Equal(t, key, k.key)
	assert.Equal(t, byte('2'), k.use)

	res = run(h, "LY", "00"+"04"+old+"#61V01S00")
	require.Equal(t, model.ErrNone, res.ErrorCode)
	k = openField(t, h, hmacKeyBlock, string(res.Data))
	assert.Equal(t, key, k.key)
	assert.Equal(t, byte('V'), k.hdr.ModeOfUse)

	lmk, err := NewLMKStore(testLMKPairs, "2686047444912422")
	require.NoError(t, err)
	noOld := NewHSM(lmk, nil, Settings{})
	for name, tc := range map[string]struct {
		h          *HSM
		body, code string
	}{
		"no old LMK":     {noOld, "00" + "00" + old, model.ErrKeyChangeStorage},
		"old key block":  {h, "04" + "04" + sealKB(t, h, "61", 'C', 'S', key), model.ErrKeyChangeStorage},
		"output format":  {h, "00" + "05" + old, errTransportFormat},
		"output LMK":     {h, "00" + "00" + old + "%02", errTransportFormat},
		"input format":   {h, "02" + "00" + old, errHMACFormat},
		"mode for use":   {h, "00" + "04" + old + "#61G01S00", model.ErrModeOfUse},
		"usage for hash": {h, "00" + "04" + old + "#63V01S00", errHMACUsage},
		"no fields":      {h, "00" + "04" + old, model.ErrInvalidInput},
		"fields on 00":   {h, "00" + "00" + old + "#61V01S00", model.ErrInvalidInput},
		"bad fields":     {h, "00" + "04" + old + "#61", model.ErrInvalidInput},
		"wrong LMK":      {h, "00" + "00" + sealVariant(t, h, "01", '2', key), errHMACKey},
		"trailing":       {h, "00" + "00" + old + "x", model.ErrInvalidInput},
		"no key":         {h, "00" + "00", model.ErrInvalidInput},
		"no output":      {h, "00", model.ErrInvalidInput},
		"no input":       {h, "", model.ErrInvalidInput},
		"LMK ID":         {h, "00" + "00" + old + "%07", model.ErrLMKIdentifier},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.code, run(tc.h, "LY", tc.body).ErrorCode)
		})
	}
}

func TestUnpackHMAC(t *testing.T) {
	good := hmacKey{hash: hmacHashes[0], use: '3', key: []byte("abcdefgh")}.pack()
	_, err := unpackHMAC(good)
	require.NoError(t, err)
	for name, b := range map[string][]byte{
		"short":       good[:4],
		"hash":        append([]byte("99"), good[2:]...),
		"use":         append([]byte("010"+"9"), good[4:]...),
		"zero length": append([]byte("0103\x00\x00"), make([]byte, 2)...),
		"too long":    append([]byte("0103\x00\xff"), make([]byte, 2)...),
		"padding":     append(append([]byte(nil), good[:len(good)-1]...), 1),
		"extra block": append(append([]byte(nil), good...), make([]byte, 8)...),
	} {
		_, err := unpackHMAC(b)
		assert.Error(t, err, name)
	}
	k, err := fromHeader(crypto.KeyBlockHeader{Usage: "61", Algorithm: 'H', ModeOfUse: 'E'}, []byte("x"))
	require.NoError(t, err)
	assert.False(t, k.canGenerate() || k.canVerify(), "mode E allows neither")
	assert.Equal(t, "CGVN", k.modes())
}
