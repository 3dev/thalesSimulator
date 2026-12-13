package service

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

const (
	emvMKClear  = "0123456789ABCDEFFEDCBA9876543210"
	emvMK2Clear = "0E3D4F5B6D7C8A9B0E3D4F5B6D7C8A9B"
	emvAESClear = "000102030405060708090A0B0C0D0E0F"
	emvTKClear  = "1C1C1C1C1C1C1C1C2A2A2A2A2A2A2A2A"
	emvPAN8     = "\x12\x34\x56\x78\x90\x12\x34\x00" // pre-formatted PAN/PSN, binary
	emvATC      = "\x00\x1C"
)

func odd(t *testing.T, s string) []byte { return crypto.FixParity(hx(t, s)) }

func emvExpect(t *testing.T, res model.Response, code string, data []byte) {
	t.Helper()
	require.Equal(t, code, res.ErrorCode, "data %X", res.Data)
	if data != nil {
		assert.Equal(t, fmt.Sprintf("%X", data), fmt.Sprintf("%X", res.Data))
	}
}

// must returns v, panicking on err; test setup only.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// Published example: CVC3 verification with the IVCVC3 calculated from track
// data (scheme 1, version 2).
var pmExampleCVC3 = "12U42F5FBDFE936A8CCFC0F0CDBA7D80C03A5241060000000069;00019" +
	"\x52\x41\x06\x00\x00\x00\x00\x69\xD1\x30\x52\x02\x00\x00\x00\x00\x00\x00\x3F" // track data (19 bytes)

func TestVectorPMCVC3(t *testing.T) {
	h := newTestHSM(t)
	emvExpect(t, run(h, "PM", pmExampleCVC3+"000000083900032XX942"), model.ErrNone, nil)
	emvExpect(t, run(h, "PM", pmExampleCVC3+"000000083900032"+"46942"), model.ErrNone, nil)
	emvExpect(t, run(h, "PM", pmExampleCVC3+"0000034700032XX942"), model.ErrNone, nil) // 8D form
	emvExpect(t, run(h, "PM", pmExampleCVC3+"000000083900032XX943"), model.ErrVerification, nil)
	emvExpect(t, run(h, "PM", pmExampleCVC3+"000000083900033XX942"), model.ErrVerification, nil)
}

func TestPMCVC3GivenIV(t *testing.T) {
	h := newTestHSM(t)
	mk := odd(t, emvMKClear)
	enc := lmkEnc(t, h, keyMKCVC3, upperHex(mk), 'U')
	pan := "5413330089020011"
	udk := must(crypto.EMVOptionA(mk, hx(t, pan+"01")))
	iv := []byte{0x12, 0x34} // 4660
	calc := must(crypto.CVC3(udk, iv, []byte{0, 0, 3, 0x41}, []byte{0, 7}))
	body := "11" + enc + "A" + pan + ";01" + "04660" + "0000000833" + "00007"
	emvExpect(t, run(h, "PM", body+calc), model.ErrNone, nil)
	emvExpect(t, run(h, "PM", body+"XXX"+calc[3:]), model.ErrNone, nil)
	emvExpect(t, run(h, "PM", body+"XXXXX"), model.ErrInvalidInput, nil) // nothing left to compare

	// Version 0 assumes PSN 00.
	udk0 := must(crypto.EMVOptionA(mk, hx(t, pan+"00")))
	calc0 := must(crypto.CVC3(udk0, iv, []byte{0, 0, 3, 0x41}, []byte{0, 7}))
	emvExpect(t, run(h, "PM", "10"+enc+"A"+pan+";"+"04660"+"0000000833"+"00007"+calc0), model.ErrNone, nil)

	// Option B with a 19-digit PAN.
	long := "5413330089020011234"
	udkB := must(crypto.EMVOptionB(mk, hx(t, "0"+long+"01")))
	calcB := must(crypto.CVC3(udkB, iv, []byte{0, 0, 3, 0x41}, []byte{0, 7}))
	emvExpect(t, run(h, "PM", "11"+enc+"B"+long+";01"+"04660"+"0000000833"+"00007"+calcB+"%00"), model.ErrNone, nil)

	// A key block MK-CVC3 (usage E6) must still be double length.
	kb := lmkKB(t, h, "E6", 'T', upperHex(mk)+upperHex(mk[:8]))
	emvExpect(t, run(h, "PM", "11"+kb+"A"+pan+";01"+"04660"+"0000000833"+"00007"+calc), model.ErrIncompatibleLength, nil)
}

func TestDCVVRoundTrip(t *testing.T) {
	h := newTestHSM(t)
	mk := odd(t, emvMKClear)
	enc := lmkEnc(t, h, model.KeyMKAC, upperHex(mk), 'U')
	pan := "4123456789012345"
	res := run(h, "QY", "0"+enc+"A"+pan+";"+"2512"+"998"+"000123")
	require.Equal(t, model.ErrNone, res.ErrorCode)
	dk := must(crypto.EMVOptionA(mk, hx(t, pan+"00")))
	want := must(crypto.VisaDCVV(dk, pan, "2512", "998", "000123"))
	assert.Equal(t, want, string(res.Data))

	emvExpect(t, run(h, "PM", "00"+enc+"A"+pan+";"+"2512998000123"+want), model.ErrNone, nil)
	bad := []byte(want)
	bad[0] = '0' + (bad[0]-'0'+1)%10
	emvExpect(t, run(h, "PM", "00"+enc+"A"+pan+";"+"2512998000123"+string(bad)), model.ErrVerification, nil)
	// Option B: PAN || 00 is 18 digits, so the key comes from the hash path.
	resB := run(h, "QY", "0"+enc+"B"+pan+";"+"2512"+"998"+"000123")
	require.Equal(t, model.ErrNone, resB.ErrorCode)
	emvExpect(t, run(h, "PM", "00"+enc+"B"+pan+";"+"2512998000123"+string(resB.Data)), model.ErrNone, nil)
}

func TestQYAuthenticationValue(t *testing.T) {
	h := newTestHSM(t)
	mk := odd(t, emvMKClear)
	enc := lmkEnc(t, h, model.KeyMKAC, upperHex(mk), 'U')
	pan := "4123456789012345"
	data := "\x01\x02\x03\x04\x05\x06\x07\x08\x09"
	dk := must(crypto.EMVOptionA(mk, hx(t, pan+"00")))
	want := must(crypto.EMVApplicationCryptogram(dk, []byte(data)))
	emvExpect(t, run(h, "QY", "1"+enc+"A"+pan+";09"+data+";"), model.ErrNone, want)
}

func TestPMQYErrors(t *testing.T) {
	h := newTestHSM(t)
	mk := odd(t, emvMKClear)
	ac := lmkEnc(t, h, model.KeyMKAC, upperHex(mk), 'U')
	cvc := lmkEnc(t, h, keyMKCVC3, upperHex(mk), 'U')
	pan := "4123456789012345"
	for name, tc := range map[string]struct {
		cmd, body, code string
	}{
		"PM scheme 2":         {"PM", "20" + ac, model.ErrCommandDisabled},
		"PM Visa LUC":         {"PM", "01" + ac, model.ErrCommandDisabled},
		"PM PINCVC3":          {"PM", "13" + cvc, model.ErrCommandDisabled},
		"PM scheme 8":         {"PM", "80" + ac, emvUnknownScheme},
		"PM version 5":        {"PM", "15" + cvc, emvUnknownScheme},
		"PM non-digit":        {"PM", "X0", model.ErrInvalidInput},
		"PM method C":         {"PM", "00" + ac + "C" + pan + ";", emvUnknownScheme},
		"PM long Visa PAN":    {"PM", "00" + ac + "A" + pan + "1;2512998000123123", model.ErrInvalidInput},
		"PM no delimiter":     {"PM", "00" + ac + "A" + pan, model.ErrInvalidInput},
		"PM short dCVV":       {"PM", "00" + ac + "A" + pan + ";251299800012312", model.ErrInvalidInput},
		"PM wrong key type":   {"PM", "00" + cvc + "A" + pan + ";2512998000123123", model.ErrSourceParity},
		"PM IV too big":       {"PM", "11" + cvc + "A" + pan + ";01" + "65536" + "0000000833" + "00007" + "12345", model.ErrInvalidInput},
		"PM ATC too big":      {"PM", "11" + cvc + "A" + pan + ";01" + "04660" + "0000000833" + "65536" + "12345", model.ErrInvalidInput},
		"PM UN too big":       {"PM", "11" + cvc + "A" + pan + ";01" + "04660" + "4294967296" + "00007" + "12345", model.ErrInvalidInput},
		"PM UN bad length":    {"PM", "11" + cvc + "A" + pan + ";01" + "04660" + "000000833" + "00007" + "12345", model.ErrInvalidInput},
		"PM bad CVC3":         {"PM", "11" + cvc + "A" + pan + ";01" + "04660" + "0000000833" + "00007" + "1X345", model.ErrInvalidInput},
		"PM short track":      {"PM", "12" + cvc + "A" + pan + ";01" + "050" + "abc", model.ErrInvalidInput},
		"PM short PSN":        {"PM", "11" + cvc + "A" + pan + ";0", model.ErrInvalidInput},
		"PM trailing data":    {"PM", "00" + ac + "A" + pan + ";2512998000123123X", model.ErrInvalidInput},
		"QY scheme 5":         {"QY", "5" + ac, model.ErrCommandDisabled},
		"QY scheme 3":         {"QY", "3" + ac, emvUnknownScheme},
		"QY non-digit":        {"QY", "X", model.ErrInvalidInput},
		"QY service code":     {"QY", "0" + ac + "A" + pan + ";2512101000123", emvBadServiceCode},
		"QY bad key":          {"QY", "0" + cvc + "A" + pan + ";2512998000123", model.ErrSourceParity},
		"QY method":           {"QY", "0" + ac + "Z", emvUnknownScheme},
		"QY short":            {"QY", "0" + ac + "A" + pan + ";2512998", model.ErrInvalidInput},
		"QY zero data":        {"QY", "1" + ac + "A" + pan + ";00;", model.ErrZeroLengthData},
		"QY trailing data":    {"QY", "1" + ac + "A" + pan + ";01x;y", model.ErrInvalidInput},
		"QY bad key AV":       {"QY", "1" + cvc + "A" + pan + ";01x;", model.ErrSourceParity},
		"QY trailing dCVV":    {"QY", "0" + ac + "A" + pan + ";2512998000123x", model.ErrInvalidInput},
		"QY missing key":      {"QY", "0", model.ErrInvalidInput},
		"QY missing method":   {"QY", "0" + ac, model.ErrInvalidInput},
		"QY missing PAN":      {"QY", "0" + ac + "A;", model.ErrInvalidInput},
		"PM missing key":      {"PM", "00", model.ErrInvalidInput},
		"PM missing method":   {"PM", "00" + ac, model.ErrInvalidInput},
		"PM short svc":        {"PM", "00" + ac + "A" + pan + ";251", model.ErrInvalidInput},
		"PM short ATC":        {"PM", "00" + ac + "A" + pan + ";2512998", model.ErrInvalidInput},
		"PM short CVC3":       {"PM", "11" + cvc + "A" + pan + ";01" + "04660" + "0000000833" + "00007" + "12", model.ErrInvalidInput},
		"PM short IV":         {"PM", "11" + cvc + "A" + pan + ";01" + "046", model.ErrInvalidInput},
		"PM short track len":  {"PM", "12" + cvc + "A" + pan + ";01" + "0", model.ErrInvalidInput},
		"PM CVC3 trailer":     {"PM", "11" + cvc + "A" + pan + ";01" + "04660" + "0000000833" + "00007" + "12345x", model.ErrInvalidInput},
		"PM short ATC CVC3":   {"PM", "11" + cvc + "A" + pan + ";01" + "04660" + "0000000833" + "0000", model.ErrInvalidInput},
		"PM 8D non-digit UN":  {"PM", "11" + cvc + "A" + pan + ";01" + "04660" + "0000083A" + "00007" + "12345", model.ErrInvalidInput},
		"PM 10N non-digit UN": {"PM", "11" + cvc + "A" + pan + ";01" + "04660" + "000000083A" + "00007" + "12345", model.ErrInvalidInput},
	} {
		t.Run(name, func(t *testing.T) {
			emvExpect(t, run(h, tc.cmd, tc.body), tc.code, nil)
		})
	}
}

// ---------------------------------------------------------------- KW / K4

type kwCase struct {
	scheme byte
	mk     string // encrypted field
	clear  []byte
	isAES  bool
}

func (c kwCase) panField() string {
	if c.scheme == '1' || c.scheme == '3' || c.scheme == '9' || c.scheme == 'E' {
		return "08" + emvPAN8 + ";"
	}
	return emvPAN8
}

func (c kwCase) sessionKey(t *testing.T, iv []byte) []byte {
	t.Helper()
	var udk []byte
	switch c.scheme {
	case '0', '2':
		udk = must(crypto.EMVOptionA(c.clear, []byte(emvPAN8)))
	case '1', '3':
		udk = must(crypto.EMVOptionB(c.clear, []byte(emvPAN8)))
	default:
		udk = must(crypto.EMVOptionC(c.clear, []byte(emvPAN8)))
	}
	if c.scheme == '0' || c.scheme == '1' {
		return must(crypto.EMV2000SessionKey(udk, iv, 0x1C, 2, 16))
	}
	return must(crypto.EMVCSK(udk, c.isAES, crypto.ATCBlock([]byte(emvATC))))
}

func kwCases(t *testing.T, h *HSM) []kwCase {
	mk := odd(t, emvMKClear)
	enc := lmkEnc(t, h, model.KeyMKAC, upperHex(mk), 'U')
	aes := hx(t, emvAESClear)
	kb := lmkKB(t, h, "E0", 'A', emvAESClear)
	return []kwCase{
		{scheme: '0', mk: enc, clear: mk},
		{scheme: '1', mk: enc, clear: mk},
		{scheme: '2', mk: enc, clear: mk},
		{scheme: '3', mk: enc, clear: mk},
		{scheme: '9', mk: kb, clear: aes, isAES: true},
		{scheme: 'E', mk: kb, clear: aes, isAES: true},
	}
}

func TestKWModes(t *testing.T) {
	h := newTestHSM(t)
	iv := hx(t, "00112233445566778899AABBCCDDEEFF")
	data := "\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x08\x40\x00\x80\x00\x80\x80"
	for _, c := range kwCases(t, h) {
		t.Run(string(c.scheme), func(t *testing.T) {
			sk := c.sessionKey(t, iv)
			arqc := must(crypto.EMVCryptogram(sk, c.isAES, []byte(data)))
			head := func(mode byte) string {
				s := string(mode) + string(c.scheme) + c.mk
				if c.scheme == '0' || c.scheme == '1' {
					s += string(iv)
				}
				s += c.panField()
				if c.scheme == '0' || c.scheme == '1' {
					s += "0"
				}
				return s + emvATC
			}
			txn := fmt.Sprintf("%02X", len(data)) + data + ";"
			mask := ""
			if c.scheme == 'E' {
				mask = "\xFF\xFF\xFF\xFF\x00\x00\x00\x00"
			}
			// Generate with K4 where the scheme allows it.
			if c.scheme == '2' || c.scheme == '3' || c.scheme == '9' {
				body := "0" + string(c.scheme) + c.mk + c.panField() + emvATC + txn
				emvExpect(t, run(h, "K4", body), model.ErrNone, arqc)
			}
			emvExpect(t, run(h, "KW", head('0')+txn+mask+string(arqc)), model.ErrNone, nil)
			bad := append([]byte(nil), arqc...)
			bad[0] ^= 1
			emvExpect(t, run(h, "KW", head('0')+txn+mask+string(bad)), model.ErrVerification, nil)

			arc := "\x30\x30"
			arpc1 := must(crypto.EMVARPC1(sk, c.isAES, arqc, []byte(arc)))
			emvExpect(t, run(h, "KW", head('1')+txn+mask+string(arqc)+arc), model.ErrNone, arpc1)
			emvExpect(t, run(h, "KW", head('2')+mask+string(arqc)+arc), model.ErrNone, arpc1)

			csu := "\x00\x82\x00\x00"
			arpc2 := must(crypto.EMVARPC2(sk, c.isAES, arqc, []byte(csu), []byte("\x01\x02")))
			emvExpect(t, run(h, "KW", head('3')+txn+mask+string(arqc)+csu+"2\x01\x02"), model.ErrNone, append(arpc2, csu...))
			emvExpect(t, run(h, "KW", head('4')+mask+string(arqc)+csu+"2\x01\x02%00"), model.ErrNone, append(arpc2, csu...))
		})
	}
}

func TestKWMask(t *testing.T) {
	h := newTestHSM(t)
	c := kwCases(t, h)[5]
	sk := c.sessionKey(t, nil)
	data := "\x01\x02\x03"
	arqc := must(crypto.EMVCryptogram(sk, true, []byte(data)))
	partial := string(arqc[:4]) + "\x00\x00\x00\x00"
	body := "0E" + c.mk + c.panField() + emvATC + "03" + data + ";" + "\xFF\xFF\xFF\xFF\x00\x00\x00\x00" + partial
	emvExpect(t, run(h, "KW", body), model.ErrNone, nil)
}

func TestKWK4Errors(t *testing.T) {
	h := newTestHSM(t)
	mk := odd(t, emvMKClear)
	enc := lmkEnc(t, h, model.KeyMKAC, upperHex(mk), 'U')
	triple := lmkEnc(t, h, model.KeyMKAC, upperHex(mk)+upperHex(mk[:8]), 'T')
	aes := lmkKB(t, h, "E0", 'A', emvAESClear)
	desKB := lmkKB(t, h, "E0", 'T', upperHex(mk)+upperHex(mk[:8]))
	zpk := lmkEnc(t, h, model.KeyZPK, upperHex(mk), 'U')
	tail := emvPAN8 + emvATC + "01x;" + "12345678"
	for name, tc := range map[string]struct {
		cmd, body, code string
	}{
		"KW bad mode":          {"KW", "Z", emvInvalidMode},
		"KW unsupported mode":  {"KW", "52", model.ErrCommandDisabled},
		"KW unsupported":       {"KW", "0A", model.ErrCommandDisabled},
		"KW unknown":           {"KW", "0Z", emvUnknownScheme},
		"KW empty":             {"KW", "", model.ErrInvalidInput},
		"KW no scheme":         {"KW", "0", model.ErrInvalidInput},
		"KW no key":            {"KW", "02", model.ErrInvalidInput},
		"KW short IV":          {"KW", "00" + enc + "123", model.ErrInvalidInput},
		"KW short PAN":         {"KW", "02" + enc + "123", model.ErrInvalidInput},
		"KW PAN length":        {"KW", "03" + enc + "07" + "1234567;", model.ErrInvalidInput},
		"KW PAN delimiter":     {"KW", "03" + enc + "08" + "12345678", model.ErrInvalidInput},
		"KW PAN length digits": {"KW", "03" + enc + "0X", model.ErrInvalidInput},
		"KW PAN short":         {"KW", "03" + enc + "09" + "12345678", model.ErrInvalidInput},
		"KW branch":            {"KW", "00" + enc + strings.Repeat("\x00", 16) + emvPAN8 + "7", emvBranchHeight},
		"KW no branch":         {"KW", "00" + enc + strings.Repeat("\x00", 16) + emvPAN8, model.ErrInvalidInput},
		"KW no ATC":            {"KW", "02" + enc + emvPAN8 + "\x00", model.ErrInvalidInput},
		"KW zero data":         {"KW", "02" + enc + emvPAN8 + emvATC + "00;", model.ErrZeroLengthData},
		"KW short data":        {"KW", "02" + enc + emvPAN8 + emvATC + "05ab", model.ErrDataLength},
		"KW data delimiter":    {"KW", "02" + enc + emvPAN8 + emvATC + "01ab", model.ErrInvalidInput},
		"KW short ARQC":        {"KW", "02" + enc + emvPAN8 + emvATC + "01a;1234", model.ErrInvalidInput},
		"KW short mask":        {"KW", "0E" + aes + "08" + emvPAN8 + ";" + emvATC + "01a;1234", model.ErrInvalidInput},
		"KW short ARC":         {"KW", "12" + enc + tail + "1", model.ErrInvalidInput},
		"KW short CSU":         {"KW", "32" + enc + tail + "12", model.ErrInvalidInput},
		"KW prop length":       {"KW", "32" + enc + tail + "1234" + "9", model.ErrInvalidInput},
		"KW prop digit":        {"KW", "32" + enc + tail + "1234" + "X", model.ErrInvalidInput},
		"KW prop short":        {"KW", "32" + enc + tail + "1234" + "3ab", model.ErrInvalidInput},
		"KW trailing":          {"KW", "02" + enc + tail + "x", model.ErrInvalidInput},
		"KW wrong key type":    {"KW", "02" + zpk + tail, model.ErrSourceParity},
		"KW triple MK":         {"KW", "02" + triple + tail, model.ErrIncompatibleLength},
		"KW DES key block":     {"KW", "02" + desKB + tail, model.ErrIncompatibleLength},
		"KW AES for DES":       {"KW", "02" + aes + tail, model.ErrAlgorithm},
		"KW DES for AES":       {"KW", "09" + enc + "08" + emvPAN8 + ";" + emvATC + "01x;12345678", emvNotAES},
		"KW non-BCD PAN":       {"KW", "02" + enc + "\xAA\xBB\xCC\xDD\xEE\xFF\x00\x11" + emvATC + "01x;12345678", model.ErrInvalidInput},
		"K4 bad mode":          {"K4", "1", emvInvalidMode},
		"K4 scheme 0":          {"K4", "00", emvUnknownScheme},
		"K4 scheme E":          {"K4", "0E", emvUnknownScheme},
		"K4 empty":             {"K4", "", model.ErrInvalidInput},
		"K4 no scheme":         {"K4", "0", model.ErrInvalidInput},
		"K4 no key":            {"K4", "02", model.ErrInvalidInput},
		"K4 short PAN":         {"K4", "02" + enc + "12", model.ErrInvalidInput},
		"K4 no ATC":            {"K4", "02" + enc + emvPAN8, model.ErrInvalidInput},
		"K4 no data":           {"K4", "02" + enc + emvPAN8 + emvATC + "00;", model.ErrZeroLengthData},
		"K4 trailing":          {"K4", "02" + enc + emvPAN8 + emvATC + "01x;y", model.ErrInvalidInput},
		"K4 wrong key":         {"K4", "02" + zpk + emvPAN8 + emvATC + "01x;", model.ErrSourceParity},
		"K4 DES for AES":       {"K4", "09" + enc + "08" + emvPAN8 + ";" + emvATC + "01x;", emvNotAES},
		"K4 non-BCD PAN":       {"K4", "02" + enc + "\xAA\xBB\xCC\xDD\xEE\xFF\x00\x11" + emvATC + "01x;", model.ErrInvalidInput},
	} {
		t.Run(name, func(t *testing.T) {
			emvExpect(t, run(h, tc.cmd, tc.body), tc.code, nil)
		})
	}
}

// ---------------------------------------------------------------- KU / KY

func plainField(p string) string { return fmt.Sprintf("%04X", len(p)) + p + ";" }

func TestKUSecureMessaging(t *testing.T) {
	h := newTestHSM(t)
	smi, smc, tk := odd(t, emvMKClear), odd(t, emvMK2Clear), odd(t, emvTKClear)
	smiEnc := lmkEnc(t, h, keySMI, upperHex(smi), 'U')
	smcEnc := lmkEnc(t, h, keySMC, upperHex(smc), 'U')
	tkEnc := lmkEnc(t, h, model.KeyZEK, upperHex(tk), 'U')
	plain := "\x84\x24\x00\x00\x10"
	iData := "\x00\x00\x00\x00\x00\x00\x00\x2A"
	cData := "\x11\x22\x33\x44\x55\x66\x77\x88"
	msgClear := hx(t, "0123456789ABCDEF1122334455667788")
	ct := must(crypto.EncryptECB(tk, msgClear))

	for _, scheme := range []byte{'0', '1', '2'} {
		t.Run(string(scheme), func(t *testing.T) {
			session := func(mk []byte, d string) []byte {
				udk := must(crypto.EMVOptionA(mk, []byte(emvPAN8)))
				if scheme == '1' {
					return must(crypto.EMVRandomSessionKey(udk, []byte(d)))
				}
				return must(crypto.EMVXORSessionKey(udk, []byte(d)[6:]))
			}
			ski := session(smi, iData)
			head := string(scheme) + smiEnc + emvPAN8 + iData + plainField(plain)

			mac := must(crypto.EMVSecureMAC(ski, false, []byte(plain)))
			emvExpect(t, run(h, "KU", "0"+head), model.ErrNone, mac)

			for _, mode := range []byte{'1', '2'} {
				keys := tkEnc
				skc := session(smi, cData)
				if mode == '2' {
					keys = smcEnc + tkEnc
					skc = session(smc, cData)
				}
				newCT := must(crypto.EncryptECB(skc, msgClear))
				msg := plain[:2] + string(newCT) + plain[2:]
				mac := must(crypto.EMVSecureMAC(ski, false, []byte(msg)))
				body := string(mode) + head + keys + cData + "0002" + "0010" + string(ct) + ";"
				emvExpect(t, run(h, "KU", body), model.ErrNone, append(append(mac, "0010"...), newCT...))
			}
		})
	}
}

func TestKUPINChange(t *testing.T) {
	h := newTestHSM(t)
	smi, smc := odd(t, emvMKClear), odd(t, emvMK2Clear)
	zpkClear := odd(t, emvTKClear)
	smiEnc := lmkEnc(t, h, keySMI, upperHex(smi), 'U')
	smcEnc := lmkEnc(t, h, keySMC, upperHex(smc), 'U')
	zpk := lmkEnc(t, h, model.KeyZPK, upperHex(zpkClear), 'U')
	acct := "123456789012"
	block := must(encryptPIN(pinKey{key: zpkClear}, "4321", "01", account{field: acct}))
	plain := "\x84\x24\x00\x02\x10"
	iData := "\x00\x00\x00\x00\x00\x00\x00\x2A"
	cData := "\x00\x00\x00\x00\x00\x00\x00\x2B"
	for _, mode := range []byte{'3', '4'} {
		mkC, keys := smi, ""
		if mode == '4' {
			mkC, keys = smc, smcEnc
		}
		udkI := must(crypto.EMVOptionA(smi, []byte(emvPAN8)))
		udkC := must(crypto.EMVOptionA(mkC, []byte(emvPAN8)))
		ski := must(crypto.EMVXORSessionKey(udkI, []byte{0, 0x2A}))
		skc := must(crypto.EMVXORSessionKey(udkC, []byte{0, 0x2B}))
		newCT := must(crypto.EncryptECB(skc, hx(t, "244321FFFFFFFFFF")))
		mac := must(crypto.EMVSecureMAC(ski, false, []byte(plain+string(newCT))))
		body := string(mode) + "0" + smiEnc + emvPAN8 + iData + plainField(plain) + keys + cData +
			"0005" + "0008" + string(hx(t, block)) + ";" + "0" + zpk + "01" + "34" + acct
		emvExpect(t, run(h, "KU", body), model.ErrNone, append(append(mac, "0008"...), newCT...))
	}
}

func TestKUKYErrors(t *testing.T) {
	h := newTestHSM(t)
	smi, smc := odd(t, emvMKClear), odd(t, emvMK2Clear)
	smiEnc := lmkEnc(t, h, keySMI, upperHex(smi), 'U')
	smcEnc := lmkEnc(t, h, keySMC, upperHex(smc), 'U')
	tkEnc := lmkEnc(t, h, model.KeyZEK, emvTKClear, 'U')
	zpk := lmkEnc(t, h, model.KeyZPK, emvTKClear, 'U')
	smiAES := lmkKB(t, h, "E2", 'A', emvAESClear)
	ku := "0" + smiEnc + emvPAN8 + "12345678" + plainField("abc")
	ku2 := "1" + smiEnc + emvPAN8 + "12345678" + plainField("abc") + tkEnc + "12345678"
	ku3 := "30" + smiEnc + emvPAN8 + "12345678" + plainField("abc") + "12345678" + "0000" + "0008" + "12345678;"
	ky0 := smiEnc + strings.Repeat("\x00", 16) + emvPAN8 + "0" + emvATC
	ky2 := "6" + smiEnc + emvPAN8 + "ACACACAC" + plainField("abc") + smcEnc + tkEnc
	for name, tc := range map[string]struct {
		cmd, body, code string
	}{
		"KU bad mode":        {"KU", "5", emvInvalidMode},
		"KU empty":           {"KU", "", model.ErrInvalidInput},
		"KU no scheme":       {"KU", "0", model.ErrInvalidInput},
		"KU scheme 4":        {"KU", "04", model.ErrCommandDisabled},
		"KU scheme 9":        {"KU", "09", emvUnknownScheme},
		"KU no key":          {"KU", "00", model.ErrInvalidInput},
		"KU short PAN":       {"KU", "00" + smiEnc + "12", model.ErrInvalidInput},
		"KU short data":      {"KU", "00" + smiEnc + emvPAN8 + "12", model.ErrInvalidInput},
		"KU short plain":     {"KU", "00" + smiEnc + emvPAN8 + "12345678" + "0009abc", model.ErrDataLength},
		"KU plain delimiter": {"KU", "00" + smiEnc + emvPAN8 + "12345678" + "0003abc", model.ErrInvalidInput},
		"KU plain length":    {"KU", "00" + smiEnc + emvPAN8 + "12345678" + "00", model.ErrInvalidInput},
		"KU trailing":        {"KU", "0" + ku + "x", model.ErrInvalidInput},
		"KU wrong key":       {"KU", "0" + strings.Replace(ku, smiEnc, smcEnc, 1), model.ErrSourceParity},
		"KU no SMC":          {"KU", "20" + smiEnc + emvPAN8 + "12345678" + plainField("abc"), model.ErrInvalidInput},
		"KU no TK":           {"KU", "10" + smiEnc + emvPAN8 + "12345678" + plainField("abc"), model.ErrInvalidInput},
		"KU no conf data":    {"KU", "10" + smiEnc + emvPAN8 + "12345678" + plainField("abc") + tkEnc, model.ErrInvalidInput},
		"KU offset":          {"KU", "1" + ku2 + "0004" + "0008" + "12345678;", emvBadOffset},
		"KU cipher length":   {"KU", "1" + ku2 + "0000" + "0007" + "1234567;", emvCipherLenParam},
		"KU cipher big":      {"KU", "1" + ku2 + "0000" + "0028" + "1234567;", emvCipherLenParam},
		"KU cipher short":    {"KU", "1" + ku2 + "0000" + "0010" + "12345678;", emvCipherLen},
		"KU cipher delim":    {"KU", "1" + ku2 + "0000" + "0008" + "12345678", model.ErrInvalidInput},
		"KU offset hex":      {"KU", "1" + ku2 + "00G0", model.ErrInvalidInput},
		"KU length hex":      {"KU", "1" + ku2 + "0000" + "00G0", model.ErrInvalidInput},
		"KU TK parity":       {"KU", "1" + strings.Replace(ku2, tkEnc, smcEnc, 1) + "0000" + "0008" + "12345678;", emvTKParity},
		"KU SMC parity":      {"KU", "2" + strings.Replace(ku2, smiEnc+emvPAN8+"12345678"+plainField("abc"), smiEnc+emvPAN8+"12345678"+plainField("abc")+smiEnc, 1) + "0000" + "0008" + "12345678;", model.ErrDestParity},
		"KU PEK type":        {"KU", ku3 + "9", emvPEKType},
		"KU PEK type F":      {"KU", ku3 + "F" + zpk, emvPEKType},
		"KU no PEK type":     {"KU", ku3, model.ErrInvalidInput},
		"KU no PEK":          {"KU", ku3 + "0", model.ErrInvalidInput},
		"KU src format":      {"KU", ku3 + "0" + zpk + "99", model.ErrPinBlockFormat},
		"KU no dst format":   {"KU", ku3 + "0" + zpk + "01", model.ErrInvalidInput},
		"KU dst 41":          {"KU", ku3 + "0" + zpk + "0141", model.ErrPinFormatDisabled},
		"KU dst 05":          {"KU", ku3 + "0" + zpk + "0105", model.ErrPinBlockFormat},
		"KU dst 99":          {"KU", ku3 + "0" + zpk + "0199", model.ErrPinBlockFormat},
		"KU no account":      {"KU", ku3 + "0" + zpk + "0134", model.ErrInvalidInput},
		"KU PEK parity":      {"KU", ku3 + "0" + smiEnc + "0134" + "123456789012", emvTKParity},
		"KU PIN block":       {"KU", ku3 + "0" + zpk + "0134" + "123456789012", model.ErrPinBlock},
		"KY bad mode":        {"KY", "1", emvInvalidMode},
		"KY empty":           {"KY", "", model.ErrInvalidInput},
		"KY no scheme":       {"KY", "2", model.ErrInvalidInput},
		"KY scheme 2":        {"KY", "22", emvUnknownScheme},
		"KY scheme 8 mode 2": {"KY", "28", emvUnknownScheme},
		"KY scheme B mode 5": {"KY", "5B", emvUnknownScheme},
		"KY no key":          {"KY", "0", model.ErrInvalidInput},
		"KY short IV":        {"KY", "0" + smiEnc + "12", model.ErrInvalidInput},
		"KY short PAN":       {"KY", "0" + smiEnc + strings.Repeat("\x00", 16) + "12", model.ErrInvalidInput},
		"KY PAN length":      {"KY", "57" + smiEnc + "20", model.ErrInvalidInput},
		"KY branch":          {"KY", "0" + smiEnc + strings.Repeat("\x00", 16) + emvPAN8 + "3", emvBranchHeight},
		"KY no branch":       {"KY", "0" + smiEnc + strings.Repeat("\x00", 16) + emvPAN8, model.ErrInvalidInput},
		"KY no ATC":          {"KY", "0" + ky0[:len(ky0)-2], model.ErrInvalidInput},
		"KY no AC":           {"KY", "56" + smiEnc + emvPAN8 + "1234", model.ErrInvalidInput},
		"KY no plain":        {"KY", "0" + ky0, model.ErrInvalidInput},
		"KY trailing":        {"KY", "0" + ky0 + plainField("abc") + "x", model.ErrInvalidInput},
		"KY AES for DES":     {"KY", "0" + strings.Replace(ky0, smiEnc, smiAES, 1) + plainField("abc"), model.ErrAlgorithm},
		"KY DES for AES":     {"KY", "58" + smiEnc + "08" + emvPAN8 + ";" + "ACACACAC" + plainField("abc"), model.ErrAlgorithm},
		"KY no SMC":          {"KY", "26" + smiEnc + emvPAN8 + "ACACACAC" + plainField("abc"), model.ErrInvalidInput},
		"KY no IV-SMC":       {"KY", "20" + ky0 + plainField("abc") + smcEnc + "12", model.ErrInvalidInput},
		"KY no TK":           {"KY", "2" + ky2[:len(ky2)-len(tkEnc)], model.ErrInvalidInput},
		"KY no cipher":       {"KY", "2" + ky2, model.ErrInvalidInput},
		"KY offset":          {"KY", "2" + ky2 + "0009" + "0008" + "12345678;", emvBadOffset},
		"KY SMC parity":      {"KY", "2" + strings.Replace(ky2, smcEnc, smiEnc, 1) + "0000" + "0008" + "12345678;", model.ErrDestParity},
		"KY TK parity":       {"KY", "2" + strings.Replace(ky2, tkEnc, smcEnc, 1) + "0000" + "0008" + "12345678;", emvTKParity},
		"KY dst 48":          {"KY", "46" + smiEnc + emvPAN8 + "ACACACAC" + plainField("abc") + smcEnc + "0000" + "0008" + "12345678;" + "0" + zpk + "0148", model.ErrPinFormatDisabled},
		"KY no PIN fields":   {"KY", "46" + smiEnc + emvPAN8 + "ACACACAC" + plainField("abc") + smcEnc + "0000" + "0008" + "12345678;", model.ErrInvalidInput},
	} {
		t.Run(name, func(t *testing.T) {
			emvExpect(t, run(h, tc.cmd, tc.body), tc.code, nil)
		})
	}
}

func TestKYSecureMessaging(t *testing.T) {
	h := newTestHSM(t)
	smi, smc, tk := odd(t, emvMKClear), odd(t, emvMK2Clear), odd(t, emvTKClear)
	smiEnc := lmkEnc(t, h, keySMI, upperHex(smi), 'U')
	smcEnc := lmkEnc(t, h, keySMC, upperHex(smc), 'U')
	tkEnc := lmkEnc(t, h, model.KeyZEK, upperHex(tk), 'U')
	ivI := hx(t, "000102030405060708090A0B0C0D0E0F")
	ivC := hx(t, "F0E0D0C0B0A090807060504030201000")
	plain := "\x84\xDA\x9F\x58\x05\x01\x02\x03\x04\x05"
	ac := "\xA1\xA2\xA3\xA4\xA5\xA6\xA7\xA8"
	msgClear := hx(t, "0123456789ABCDEF")
	ct := must(crypto.EncryptECB(tk, msgClear))

	t.Run("mode 0", func(t *testing.T) {
		udk := must(crypto.EMVOptionA(smi, []byte(emvPAN8)))
		sk := must(crypto.EMV2000SessionKey(udk, ivI, 0x1C, 4, 8))
		mac := must(crypto.EMVSecureMAC(sk, false, []byte(plain)))
		body := "0" + smiEnc + string(ivI) + emvPAN8 + "1" + emvATC + plainField(plain)
		emvExpect(t, run(h, "KY", body), model.ErrNone, mac)
	})
	t.Run("mode 2 tree", func(t *testing.T) {
		sk := func(mk, iv []byte) []byte {
			udk := must(crypto.EMVOptionB(mk, []byte(emvPAN8)))
			return must(crypto.EMV2000SessionKey(udk, iv, 0x1C, 2, 16))
		}
		newCT := must(crypto.EncryptCBC(sk(smc, ivC), make([]byte, 8), msgClear))
		mac := must(crypto.EMVSecureMAC(sk(smi, ivI), false, []byte(string(newCT)+plain)))
		body := "24" + smiEnc + string(ivI) + "08" + emvPAN8 + ";" + "0" + emvATC + plainField(plain) +
			smcEnc + string(ivC) + tkEnc + "0000" + "0008" + string(ct) + ";"
		emvExpect(t, run(h, "KY", body), model.ErrNone, append(append(mac, "0008"...), newCT...))
	})
	for _, scheme := range []byte{'5', '6', '7', '9'} {
		t.Run("mode 2 CSK "+string(scheme), func(t *testing.T) {
			sk := func(mk []byte) []byte {
				var udk []byte
				if scheme == '7' || scheme == '9' {
					udk = must(crypto.EMVOptionB(mk, []byte(emvPAN8)))
				} else {
					udk = must(crypto.EMVOptionA(mk, []byte(emvPAN8)))
				}
				return must(crypto.EMVCSK(udk, false, []byte(ac)))
			}
			pan := emvPAN8
			if scheme == '7' || scheme == '9' {
				pan = "08" + emvPAN8 + ";"
			}
			newCT := must(crypto.EncryptCBC(sk(smc), make([]byte, 8), msgClear))
			mac := must(crypto.EMVSecureMAC(sk(smi), false, []byte(plain+string(newCT))))
			body := "2" + string(scheme) + smiEnc + pan + ac + plainField(plain) + smcEnc + tkEnc +
				fmt.Sprintf("%04X", len(plain)) + "0008" + string(ct) + ";"
			emvExpect(t, run(h, "KY", body), model.ErrNone, append(append(mac, "0008"...), newCT...))
		})
	}
	t.Run("mode 5 AES", func(t *testing.T) {
		kb := lmkKB(t, h, "E2", 'A', emvAESClear)
		udk := must(crypto.EMVOptionC(hx(t, emvAESClear), []byte(emvPAN8)))
		sk := must(crypto.EMVCSK(udk, true, []byte(ac)))
		mac := must(crypto.EMVSecureMAC(sk, true, []byte(plain)))
		emvExpect(t, run(h, "KY", "58"+kb+"08"+emvPAN8+";"+ac+plainField(plain)), model.ErrNone, mac)
	})
	t.Run("mode 4 XOR ISO 3", func(t *testing.T) {
		zpkClear := odd(t, "0123456789ABCDEF0123456789ABCDEF")
		zpk := lmkEnc(t, h, model.KeyZPK, upperHex(zpkClear), 'U')
		acct := "123456789012"
		block := must(encryptPIN(pinKey{key: zpkClear}, "98765", "01", account{field: acct}))
		body := "4A" + smiEnc + "08" + emvPAN8 + ";" + emvATC + plainField(plain) + smcEnc +
			"0000" + "0008" + string(hx(t, block)) + ";" + "0" + zpk + "01" + "47" + acct
		res := run(h, "KY", body)
		require.Equal(t, model.ErrNone, res.ErrorCode)
		require.Len(t, res.Data, 8+4+8)
		udkC := must(crypto.EMVOptionB(smc, []byte(emvPAN8)))
		skc := must(crypto.EMVXORSessionKey(udkC, []byte(emvATC)))
		clear := must(crypto.DecryptCBC(skc, make([]byte, 8), res.Data[12:]))
		pin := must(crypto.DecodePinBlock("47", clear, acct))
		assert.Equal(t, "98765", pin)
		udkI := must(crypto.EMVOptionB(smi, []byte(emvPAN8)))
		ski := must(crypto.EMVXORSessionKey(udkI, []byte(emvATC)))
		mac := must(crypto.EMVSecureMAC(ski, false, append(res.Data[12:], plain...)))
		assert.Equal(t, mac, res.Data[:8])
	})
	t.Run("mode 4 AES needs 16 bytes", func(t *testing.T) {
		smiKB := lmkKB(t, h, "E2", 'A', emvAESClear)
		smcKB := lmkKB(t, h, "E1", 'A', emvAESClear)
		zpkClear := odd(t, "0123456789ABCDEF0123456789ABCDEF")
		zpk := lmkEnc(t, h, model.KeyZPK, upperHex(zpkClear), 'U')
		acct := "123456789012"
		block := must(encryptPIN(pinKey{key: zpkClear}, "1234", "01", account{field: acct}))
		body := "4B" + smiKB + "08" + emvPAN8 + ";" + emvATC + ac + plainField(plain) + smcKB +
			"0000" + "0008" + string(hx(t, block)) + ";" + "0" + zpk + "01" + "05" + acct
		emvExpect(t, run(h, "KY", body), emvCipherLen, nil)
	})
}
