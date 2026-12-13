package service

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// tr34Party holds an RSA key pair made by EI for the TR-34 tests.
type tr34Party struct {
	der      []byte // public key DER
	priv     string // private key field after the '99' flag
	pubBlock string // public key block from EO
}

var (
	tr34Once     sync.Once
	tr34KDH      tr34Party
	tr34KRD      tr34Party
	tr34KDHVar   tr34Party
	tr34KRDSmall tr34Party
)

// tr34Parties generates the KDH and KRD key pairs once: a 2048-bit key is
// slow to make. Key blocks made under the test LMKs work in every test HSM.
func tr34Parties(t *testing.T) {
	t.Helper()
	tr34Once.Do(func() {
		h := newTestHSM(t)
		party := func(body string) tr34Party {
			der, priv := genRSA(t, h, body)
			return tr34Party{der: der, priv: priv, pubBlock: blockPub(t, h, "02", der, "#N00N00")}
		}
		tr34KDH = party("0" + "1024" + "02" + "#0000")
		tr34KRD = party("1" + "2048" + "02" + "#0000")
		tr34KRDSmall = party("1" + "1024" + "02" + "#0000")
		der, priv := genRSA(t, h, "2"+"1024"+"02")
		tr34KDHVar = tr34Party{der: der, priv: priv}
	})
}

func credentialDER(t *testing.T, cn string, serial int64) string {
	t.Helper()
	name, err := asn1.Marshal(pkix.Name{CommonName: cn}.ToRDNSequence())
	require.NoError(t, err)
	b, err := asn1.Marshal(struct {
		Issuer asn1.RawValue
		Serial *big.Int
	}{asn1.RawValue{FullBytes: name}, big.NewInt(serial)})
	require.NoError(t, err)
	return string(b)
}

// b8Body builds a B8 request.
func b8Body(t *testing.T, scheme, ktKey, encAlg, oaep, kdhPriv, timeOrNonce, tail string) string {
	return scheme + ktKey + credentialDER(t, "KDH", 1) + encAlg + "00" + "01" +
		credentialDER(t, "KRD", 2) + string(tr34KRD.der) + oaep + "99" + kdhPriv + "01" + "0" + timeOrNonce + tail
}

// b8Token splits a B8 response into the token parts and the check value.
func b8Token(t *testing.T, resp model.Response) (crypto.TR34Token, []byte) {
	t.Helper()
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d := resp.Data
	n, err := crypto.DERLength(d)
	require.NoError(t, err)
	tok := crypto.TR34Token{Attributes: d[:n]}
	check := d[n : n+3]
	d = d[n+3:]
	n, err = crypto.DERLength(d)
	require.NoError(t, err)
	tok.Envelope = d[:n]
	l, err := strconv.Atoi(string(d[n : n+4]))
	require.NoError(t, err)
	tok.Signature = d[n+4:]
	require.Len(t, tok.Signature, l)
	return tok, check
}

func b6Body(tok crypto.TR34Token, oaep, usage, tail string) string {
	return string(tok.Envelope) + string(tok.Attributes) + "0" + tr34KDH.pubBlock +
		fmt.Sprintf("%04d", len(tok.Signature)) + string(tok.Signature) + "01" + "0" + "99" +
		tr34KRD.priv[4:] + oaep + usage + tail
}

// b6Result splits a B6 response into the key block, the rest after it.
func b6Result(t *testing.T, resp model.Response) (string, string) {
	t.Helper()
	require.Equal(t, model.ErrNone, resp.ErrorCode)
	d := string(resp.Data)
	n, err := strconv.Atoi(d[2:6])
	require.NoError(t, err)
	return d[:1+n], d[1+n:]
}

func TestTR34KeyBlockRoundTrip(t *testing.T) {
	tr34Parties(t)
	h := newTestHSM(t)
	kb := exportableKB(t, h, "D0", 'A', transportAES)
	check := checkOf(hx(t, transportAES), true, 6)
	for _, c := range []struct{ scheme, enc, oaep, tn string }{
		{"0", "00", "00", "08ABCDEFGH"},
		{"1", "01", "05label;", ";261212093000Z"},
		{"2", "01", "00", "00"},
	} {
		t.Run("scheme "+c.scheme, func(t *testing.T) {
			resp := run(h, "B8", b8Body(t, c.scheme, "FFF"+kb, c.enc, c.oaep, tr34KDH.priv, c.tn, "&N!D"))
			tok, kcv := b8Token(t, resp)
			assert.Equal(t, check, upperHex(kcv))

			oaep := "00"
			if c.oaep != "00" {
				oaep = "05label;" // the EnvelopedData carries it too
			}
			block, rest := b6Result(t, run(h, "B6", b6Body(tok, oaep, "D0", "01KS081234%02")))
			hdr, key, _, err := h.unwrapLMK(keyField{Tag: 'S', Block: block[1:]})
			require.NoError(t, err)
			assert.Equal(t, transportAES, upperHex(key))
			assert.Equal(t, "D0A", hdr.Usage+string(hdr.Algorithm))
			assert.Equal(t, byte('N'), hdr.Exportability, "modified exportability")
			ks, _ := hdr.Block("KS")
			assert.Equal(t, "1234", ks)
			kdh := credentialDER(t, "KDH", 1)
			require.Equal(t, kdh, rest[:len(kdh)])
			rest = rest[len(kdh):]
			assert.Equal(t, check, rest[:6])
			// The time stamp (';' + 13A) or nonce (2N + nB) comes back as
			// sent; an empty nonce gives neither.
			want := c.tn
			if want == "00" {
				want = ""
			}
			assert.Equal(t, want, rest[6:])
		})
	}
}

func TestTR34VariantRoundTrip(t *testing.T) {
	tr34Parties(t)
	h := newTestHSM(t)
	zpk := lmkEnc(t, h, model.KeyZPK, transportDES, 'U')
	resp := run(h, "B8", b8Body(t, "2", "001"+zpk, "00", "00", tr34KDHVar.priv, "04nonc", "%00&P0E00S00!B"))
	tok, kcv := b8Token(t, resp)
	assert.Equal(t, kcv6(t, transportDES), upperHex(kcv))

	// The KDH key here is the variant one: import with its public key block.
	pubBlock := blockPub(t, h, "02", tr34KDHVar.der, "#V00N00")
	body := string(tok.Envelope) + string(tok.Attributes) + "0" + pubBlock +
		fmt.Sprintf("%04d", len(tok.Signature)) + string(tok.Signature) + "010" + "99" + tr34KRD.priv[4:] + "00" + "72" + "00"
	block, rest := b6Result(t, run(h, "B6", body))
	hdr, key, _, err := h.unwrapLMK(keyField{Tag: 'S', Block: block[1:]})
	require.NoError(t, err)
	assert.Equal(t, transportDES, upperHex(key))
	assert.Equal(t, "72TE", hdr.Usage+string(hdr.Algorithm)+string(hdr.ModeOfUse))
	assert.Equal(t, "04nonc", rest[len(rest)-6:])

	// A TMK exported with the K0/K1 usage override, and its usage
	// converted otherwise.
	tmk := exportableKB(t, h, "51", 'T', transportDES)
	tok, _ = b8Token(t, run(h, "B8", b8Body(t, "2", "FFF"+tmk, "00", "00", tr34KDH.priv, "00", "*K1")))
	_, rest = b6Result(t, run(h, "B6", b6Body(tok, "00", "51", "00")))
	assert.NotEmpty(t, rest)
	tok, _ = b8Token(t, run(h, "B8", b8Body(t, "2", "FFF"+tmk, "00", "00", tr34KDH.priv, "00", "")))
	b6Result(t, run(h, "B6", b6Body(tok, "00", "51", "00")))
}

func kcv6(t *testing.T, clear string) string { return kcv(hx(t, clear), 6) }

func TestTR34ExportErrors(t *testing.T) {
	tr34Parties(t)
	h := newTestHSM(t)
	kb := exportableKB(t, h, "D0", 'A', transportAES)
	zpk := lmkEnc(t, h, model.KeyZPK, transportDES, 'U')
	kdh, krd := credentialDER(t, "KDH", 1), credentialDER(t, "KRD", 2)
	head := "2FFF" + kb + kdh
	tail := "01" + "00" + "01" + krd + string(tr34KRD.der) + "00" + "99" + tr34KDH.priv + "01" + "0" + "00"
	for name, c := range map[string]struct{ body, want string }{
		"scheme":             {"3FFF" + kb, "D1"},
		"key type":           {"2XYZ", model.ErrInvalidInput},
		"unknown key type":   {"20F0" + zpk, model.ErrKeyTypeCode},
		"KDH credential":     {"2FFF" + kb + "\x04\x00", "D5"},
		"KDH not credential": {"2FFF" + kb + "\x30\x00", "D5"},
		"block algorithm":    {head + "02", "D6"},
		"ephemeral":          {head + "01" + "01", "D7"},
		"recipients":         {head + "01" + "00" + "02", "D4"},
		"KRD credential":     {head + "01" + "00" + "01" + "\x30\x00", "D8"},
		"KRD key":            {head + "01" + "00" + "01" + krd + "\x30\x00", "D9"},
		"KRD size":           {head + "01" + "00" + "01" + krd + string(tr34KRDSmall.der) + "00", "DA"},
		"OAEP length":        {head + "01" + "00" + "01" + krd + string(tr34KRD.der) + "x", "DB"},
		"OAEP parameters":    {head + "01" + "00" + "01" + krd + string(tr34KRD.der) + "03ab", "DB"},
		"pad mode":           {head + "01" + "00" + "01" + krd + string(tr34KRD.der) + "00" + "99" + tr34KDH.priv + "02", "DD"},
		"digest":             {head + "01" + "00" + "01" + krd + string(tr34KRD.der) + "00" + "99" + tr34KDH.priv + "01" + "1", "DE"},
		"nonce length":       {head + tail[:len(tail)-2] + "0x", "DF"},
		"short nonce":        {head + tail[:len(tail)-2] + "09abc", "DF"},
		"time stamp":         {head + tail[:len(tail)-2] + ";2612120930001", model.ErrInvalidInput},
		"exportability":      {head + tail + "&E", "E1"},
		"version":            {head + tail + "!E", "E0"},
		"optional usage":     {head + tail + "*K2", model.ErrKeyUsage},
		"variant fields":     {"2001" + zpk + kdh + tail, model.ErrInvalidInput},
		"trailing":           {head + tail + "junk", model.ErrInvalidInput},
		"locked key":         {"2FFF" + lmkKB(t, h, "D0", 'A', transportAES) + kdh + tail, model.ErrExportability},
	} {
		assert.Equal(t, c.want, run(h, "B8", c.body).ErrorCode, name)
	}
	// A private key error carries the key's own error code.
	resp := run(h, "B8", head+"01"+"00"+"01"+krd+string(tr34KRD.der)+"00"+"00")
	assert.Equal(t, "DC", resp.ErrorCode)
	assert.Equal(t, errPrivateKeyFlag, string(resp.Data))
	// An ECC private key cannot sign a TR-34 token.
	fy := run(h, "FY", "010003#N00N00")
	require.Equal(t, model.ErrNone, fy.ErrorCode)
	n, err := strconv.Atoi(string(fy.Data[:4]))
	require.NoError(t, err)
	ecc := "FFFF" + string(fy.Data[4+n:])
	assert.Equal(t, "DC", run(h, "B8", head+"01"+"00"+"01"+krd+string(tr34KRD.der)+"00"+"99"+ecc).ErrorCode)
	// A key with no X9.143 usage cannot be exported, nor an RSA key block.
	noANSI := exportableKB(t, h, "01", 'T', transportDES)
	assert.Equal(t, model.ErrKeyUsage, run(h, "B8", "2FFF"+noANSI+kdh+tail).ErrorCode)
}

func TestTR34ImportErrors(t *testing.T) {
	tr34Parties(t)
	h := newTestHSM(t)
	kb := exportableKB(t, h, "D0", 'A', transportAES)
	tok, _ := b8Token(t, run(h, "B8", b8Body(t, "2", "FFF"+kb, "01", "00", tr34KDH.priv, "00", "")))
	sig := fmt.Sprintf("%04d", len(tok.Signature)) + string(tok.Signature)
	pre := string(tok.Envelope) + string(tok.Attributes) + "0" + tr34KDH.pubBlock + sig
	krdPriv := tr34KRD.priv[4:]
	ok := pre + "01" + "0" + "99" + krdPriv + "00"
	for name, c := range map[string]struct{ body, want string }{
		"envelope":         {"\x30", "D2"},
		"attributes":       {string(tok.Envelope) + "\x31", "DB"},
		"sig algorithm":    {string(tok.Envelope) + string(tok.Attributes) + "1", "DD"},
		"KDH not block":    {string(tok.Envelope) + string(tok.Attributes) + "0X", "EF"},
		"pad mode":         {pre + "02", "DF"},
		"digest":           {pre + "01" + "1", "E0"},
		"flag":             {pre + "01" + "0" + "00", "49"},
		"KRD not block":    {pre + "01" + "0" + "99" + "X", "E1"},
		"OAEP length":      {pre + "01" + "0" + "99" + krdPriv + "x", model.ErrInvalidInput},
		"optional count":   {ok + "D0" + "07", "B3"},
		"usage":            {ok + "M0" + "00", "E2"},
		"mode":             {ok + "D1" + "00", "E2"},
		"trailing":         {ok + "D0" + "00" + "x", model.ErrInvalidInput},
		"variant LMK":      {ok + "D0" + "00" + "%00", model.ErrLMKScheme},
		"wrong label":      {pre + "01" + "0" + "99" + krdPriv + "03abc;" + "D0" + "00", "49"},
		"wrong signature":  {string(tok.Envelope) + string(tok.Attributes) + "0" + tr34KDH.pubBlock + fmt.Sprintf("%04d", len(tok.Signature)-1) + string(tok.Signature[1:]) + "010" + "99" + krdPriv + "00D000", "DE"},
		"KDH key is a KRD": {string(tok.Envelope) + string(tok.Attributes) + "0" + tr34KRDSmall.pubBlock + sig + "010" + "99" + krdPriv + "00D000", "E4"},
	} {
		assert.Equal(t, c.want, run(h, "B6", c.body).ErrorCode, name)
	}
	assert.Equal(t, model.ErrNone, run(h, "B6", ok+"D0"+"00").ErrorCode)

	// Key block errors carry their own code.
	resp := run(h, "B6", string(tok.Envelope)+string(tok.Attributes)+"0"+flipHex(tr34KDH.pubBlock, 30)+sig)
	assert.Equal(t, "EF", resp.ErrorCode)
	assert.Equal(t, model.ErrKeyBlockAuth, string(resp.Data))
	resp = run(h, "B6", pre+"010"+"99"+flipHex(krdPriv, 40))
	assert.Equal(t, "E1", resp.ErrorCode)
	// A signing-only private key cannot decrypt the ephemeral key.
	assert.Equal(t, "E1", run(h, "B6", pre+"010"+"99"+tr34KDH.priv[4:]+"00D000").ErrorCode)
}

func TestTR34ImportHeader(t *testing.T) {
	in := crypto.TR34Import{Header: "D0000P0AE00N0000", Key: hx(t, transportAES)}
	_, _, err := tr34ImportHeader(crypto.TR34Import{Header: "short"}, "D0", nil)
	assert.Equal(t, "E6", model.CodeOf(err))
	for name, c := range map[string]struct {
		hdr, key, usage, want string
	}{
		"algorithm":  {"D0000P0RE00N0000", transportAES, "D0", "EB"},
		"AES length": {"D0000P0AE00N0000", transportAES[:30], "D0", model.ErrIncompatibleLength},
		"TDES len":   {"D0000P0TE00N0000", transportAES, "D0", model.ErrIncompatibleLength},
		"DES len":    {"D0000P0DE00N0000", transportDES, "D0", model.ErrIncompatibleLength},
		"masquerade": {"D0000P0TE00N0000", transportDES[:16] + transportDES[:16], "72", model.ErrMasqueradedKey},
		"usage":      {"D0000P0AE00N0000", transportAES, "ZZ", "E2"},
		"mode":       {"D0000P0AX00N0000", transportAES, "D0", "EC"},
		"export":     {"D0000P0AE00Q0000", transportAES, "D0", model.ErrExportability},
	} {
		_, _, err := tr34ImportHeader(crypto.TR34Import{Header: c.hdr, Key: hx(t, c.key)}, c.usage, nil)
		assert.Equal(t, c.want, model.CodeOf(err), name)
	}
	hdr, key, err := tr34ImportHeader(in, "D0", nil)
	require.NoError(t, err)
	assert.Equal(t, byte('E'), hdr.ModeOfUse)
	assert.Equal(t, transportAES, upperHex(key))
}
