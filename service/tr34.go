package service

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// registerTR34 registers the TR-34 key transport commands.
func (h *HSM) registerTR34() {
	h.handlers["B6"] = h.importTR34
	h.handlers["B8"] = h.exportTR34
}

// tr34KRDBits is the only KRD modulus length B8 accepts.
const tr34KRDBits = 2048

// tr34ImportErrors maps the crypto errors of B6 to its error codes.
var tr34ImportErrors = []struct {
	err  error
	code string
}{
	{crypto.ErrTR34Envelope, "D2"},
	{crypto.ErrTR34Recipient, "D3"},
	{crypto.ErrTR34KeyAlg, "D4"},
	{crypto.ErrTR34EncKey, "D5"},
	{crypto.ErrTR34Content, "D6"},
	{crypto.ErrTR34ContentType, "D7"},
	{crypto.ErrTR34NotData, "D8"},
	{crypto.ErrTR34ContentAlg, "D9"},
	{crypto.ErrTR34EncContent, "DA"},
	{crypto.ErrTR34Attributes, "DB"},
	{crypto.ErrTR34SigLength, "DE"},
	{crypto.ErrTR34EnvHash, "E3"},
	{crypto.ErrTR34Signature, "E4"},
	{crypto.ErrTR34Decrypt, "49"},
	{crypto.ErrTR34Ephemeral, "E5"},
	{crypto.ErrTR34KeyBlock, "E6"},
	{crypto.ErrTR34Version, "E7"},
	{crypto.ErrTR34HeaderDiffer, "E8"},
}

// withDetail returns error code with the error code of err as its
// additional error code, as B6 and B8 report key block errors.
func withDetail(code string, err error) (model.Response, error) {
	return model.Response{ErrorCode: code, Data: []byte(model.CodeOf(err))}, nil
}

// importTR34: B6 (import a key from a TR-34 key token). Key block LMK only.
// Fields: EnvelopedData (DER), authenticated attributes (DER), signature
// algorithm '0' (RSA), KDH public key block (usage 02, algorithm R, mode V
// or N), signature length 4N, signature, signed data pad mode '01', digest
// '0' (SHA-256), private key flag '99', KRD private key block (usage 03,
// mode D or N), OAEP parameters length 2N [+ parameters + ';'], modified
// key usage 2A, optional blocks 2N (at most 6) + blocks, ['%' LMK ID].
// Returns the key block, the KDH credential (DER), a 6H check value, then
// ';' and the time stamp, or the nonce length 2N and nonce, if the token
// had one.
func (h *HSM) importTR34(_ context.Context, r *fieldReader) (model.Response, error) {
	var t crypto.TR34Token
	var err error
	if t.Envelope, err = readDER(r, "D2"); err != nil {
		return model.Response{}, err
	}
	if t.Attributes, err = readDER(r, "DB"); err != nil {
		return model.Response{}, err
	}
	if a, err := r.readN(1); err != nil || a[0] != '0' {
		return model.Response{}, model.Errorf("DD", "invalid signature algorithm")
	}
	if r.peek() != 'S' {
		return model.Response{}, model.Errorf("EF", "KDH public key is not a key block")
	}
	kf, err := r.readKeyBlock('S')
	if err != nil {
		return withDetail("EF", err)
	}
	kdh, err := h.blockPublic(kf, false, "VN", "DC")
	if err != nil {
		if model.CodeOf(err) == "DC" {
			return model.Response{}, err
		}
		return withDetail("EF", err)
	}
	if t.Signature, err = readLength4N(r); err != nil {
		return model.Response{}, err
	}
	if p, err := r.readString(2); err != nil || p != "01" {
		return model.Response{}, model.Errorf("DF", "invalid signed data pad mode")
	}
	if d, err := r.readN(1); err != nil || d[0] != '0' {
		return model.Response{}, model.Errorf("E0", "invalid signed data digest algorithm")
	}
	if flag, err := r.readDigits(2); err != nil || flag != "99" {
		return model.Response{}, model.Errorf("49", "private key flag %q: no stored private keys", flag)
	}
	if r.peek() != 'S' {
		return model.Response{}, model.Errorf("E1", "KRD private key is not a key block")
	}
	if kf, err = r.readKeyBlock('S'); err != nil {
		return withDetail("E1", err)
	}
	krd, err := h.blockPrivate(kf)
	if err != nil {
		return withDetail("E1", err)
	}
	if krd.rsa == nil || !krd.decrypt {
		return model.Response{}, model.Errorf("E1", "KRD private key cannot decrypt")
	}
	label, err := readOAEPLabel(r, "15")
	if err != nil {
		return model.Response{}, err
	}
	usage, err := r.readString(2)
	if err != nil {
		return model.Response{}, err
	}
	opts, err := readOptionalBlocks(r, 6)
	if err != nil {
		if model.CodeOf(err) == model.ErrOptionalBlockCount {
			return model.Response{}, model.Wrap("B3", err)
		}
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	lmk, err := h.outputKBLMK(r.lmkID)
	if err != nil {
		return model.Response{}, err
	}
	in, err := crypto.OpenTR34(t, kdh.rsa, krd.rsa, label)
	if err != nil {
		for _, m := range tr34ImportErrors {
			if errors.Is(err, m.err) {
				return model.Response{}, model.Wrap(m.code, err)
			}
		}
		return model.Response{}, model.Wrap(model.ErrInternal, err)
	}
	hdr, key, err := tr34ImportHeader(in, usage, opts)
	if err != nil {
		return model.Response{}, err
	}
	block, err := lmk.wrap(hdr, key)
	if err != nil {
		return model.Response{}, err
	}
	out := []string{block, string(in.KDHCred), kbKCV(hdr.Algorithm, key)}
	switch {
	case in.Time != "":
		out = append(out, ";", in.Time)
	case len(in.Nonce) > 0:
		out = append(out, fmt.Sprintf("%02d", len(in.Nonce)), string(in.Nonce))
	}
	return ok(out...)
}

// tr34ImportHeader builds the LMK key block header of an imported key from
// the recovered X9.143 header and the modified key usage, and returns it
// with the key (DES keys with their parity fixed).
func tr34ImportHeader(in crypto.TR34Import, usage string, opts []crypto.OptionalBlock) (crypto.KeyBlockHeader, []byte, error) {
	s := in.Header
	if len(s) < crypto.KeyBlockHeaderLen {
		return crypto.KeyBlockHeader{}, nil, model.Errorf("E6", "recovered key block header too short")
	}
	hdr := crypto.KeyBlockHeader{Usage: usage, Algorithm: s[7], ModeOfUse: s[8], KeyVersion: s[9:11],
		Exportability: s[11], Optional: opts}
	n := len(in.Key)
	switch {
	case strings.IndexByte("ADT", hdr.Algorithm) < 0:
		return hdr, nil, model.Errorf("EB", "key algorithm %c not supported", hdr.Algorithm)
	case hdr.Algorithm == 'A' && n != 16 && n != 24 && n != 32,
		hdr.Algorithm == 'T' && n != 16 && n != 24,
		hdr.Algorithm == 'D' && n != 8:
		return hdr, nil, model.Errorf(model.ErrIncompatibleLength, "%d-byte key for algorithm %c", n, hdr.Algorithm)
	case hdr.Algorithm == 'T' && masqueraded(in.Key):
		return hdr, nil, model.Errorf(model.ErrMasqueradedKey, "single-length key masquerading as a longer key")
	}
	u, okU := model.LookupKeyUsage(usage)
	if !okU || !u.AllowsAlgorithm(hdr.Algorithm) {
		return hdr, nil, model.Errorf("E2", "invalid modified key usage %q", usage)
	}
	if !u.AllowsMode(hdr.ModeOfUse) {
		return hdr, nil, model.Errorf("EC", "invalid mode of use %c", hdr.ModeOfUse)
	}
	key := in.Key
	if hdr.Algorithm != 'A' {
		key = crypto.FixParity(key)
	}
	return hdr, key, checkHeader(hdr)
}

// readLength4N reads a 4N length and that many bytes.
func readLength4N(r *fieldReader) ([]byte, error) {
	s, err := r.readDigits(4)
	if err != nil {
		return nil, err
	}
	n, _ := strconv.Atoi(s)
	return r.readN(n)
}

// readOAEPLabel reads an OAEP encoding parameters length 2N and, if it is
// not zero, the parameters and ';'.
func readOAEPLabel(r *fieldReader, code string) ([]byte, error) {
	s, err := r.readDigits(2)
	if err != nil {
		return nil, model.Errorf(code, "invalid OAEP encoding parameters length")
	}
	n, _ := strconv.Atoi(s)
	if n == 0 {
		return nil, nil
	}
	b, err := r.readN(n)
	if err != nil || !r.accept(';') {
		return nil, model.Errorf(code, "invalid OAEP encoding parameters")
	}
	return b, nil
}

// exportTR34: B8 (export a key as a TR-34 key token).
// Fields: scheme 1N ('0', '1' or '2'), key type 3H ('FFF' for a key block),
// key, KDH credential (DER), key block encryption algorithm 2N ('00' TDES,
// '01' AES-128), ephemeral key encryption algorithm '00' (RSA-OAEP),
// recipients '01', KRD credential (DER), KRD public key (DER, 2048 bits,
// exponent 65537), OAEP parameters length 2N [+ parameters + ';'], private
// key flag '99', KDH private key length 4N or 'FFFF', KDH private key, pad
// mode '01', digest '0', then ';' + time stamp 13A or nonce length 2N +
// nonce, ['%' LMK ID]; for a variant key '&' usage, mode of use, key
// version, exportability, optional blocks (at most 2) and ['!' version];
// for a key block ['&N'], ['!' version], ['*' usage K0/K1].
// Returns the authenticated attributes (DER), the check value 3B, the
// EnvelopedData (DER), the signature length 4N and the signature.
func (h *HSM) exportTR34(_ context.Context, r *fieldReader) (model.Response, error) {
	s, err := r.readN(1)
	if err != nil || s[0] < '0' || s[0] > '2' {
		return model.Response{}, model.Errorf("D1", "invalid scheme")
	}
	p := crypto.TR34Export{Scheme: crypto.TR34Scheme(s[0] - '0')}
	ktCode, err := r.readHex(3)
	if err != nil {
		return model.Response{}, err
	}
	var kt model.KeyType
	if ktCode != "FFF" {
		if kt, err = model.ParseKeyType(ktCode); err != nil {
			return model.Response{}, err
		}
	}
	kf, err := r.readKey(32)
	if err != nil {
		return model.Response{}, err
	}
	if p.KDHCred, err = readCredential(r, "D5"); err != nil {
		return model.Response{}, err
	}
	switch a, _ := r.readString(2); a {
	case "00":
	case "01":
		p.AES = true
	default:
		return model.Response{}, model.Errorf("D6", "invalid key block encryption algorithm %q", a)
	}
	if a, _ := r.readString(2); a != "00" {
		return model.Response{}, model.Errorf("D7", "invalid ephemeral key encryption algorithm %q", a)
	}
	if n, _ := r.readString(2); n != "01" {
		return model.Response{}, model.Errorf("D4", "invalid number of recipients %q", n)
	}
	if p.KRDCred, err = readCredential(r, "D8"); err != nil {
		return model.Response{}, err
	}
	der, err := readDER(r, "D9")
	if err != nil {
		return model.Response{}, err
	}
	pub, err := parsePublic(der, false, "D9")
	if err != nil {
		return model.Response{}, err
	}
	if pub.rsa.N.BitLen() != tr34KRDBits || pub.rsa.E != defaultExponent {
		return model.Response{}, model.Errorf("DA", "KRD key must be %d bits with exponent 65537", tr34KRDBits)
	}
	p.KRDPub = pub.rsa
	if p.OAEPLabel, err = readOAEPLabel(r, "DB"); err != nil {
		return model.Response{}, err
	}
	kdh, err := h.readPrivateKey(r)
	if err != nil {
		return withDetail("DC", err)
	}
	if kdh.rsa == nil {
		return model.Response{}, model.Errorf("DC", "KDH private key is not RSA")
	}
	p.KDHPriv = kdh.rsa
	if m, _ := r.readString(2); m != "01" {
		return model.Response{}, model.Errorf("DD", "invalid signed data pad mode %q", m)
	}
	if d, _ := r.readString(1); d != "0" {
		return model.Response{}, model.Errorf("DE", "invalid signed data digest algorithm %q", d)
	}
	if err := readTimeOrNonce(r, &p); err != nil {
		return model.Response{}, err
	}
	if err := r.readLMKID(); err != nil {
		return model.Response{}, err
	}
	hdr, key, err := h.tr34ExportKey(r, kt, ktCode == "FFF", kf, p.AES)
	if err != nil {
		return model.Response{}, err
	}
	if err := r.finish(); err != nil {
		return model.Response{}, err
	}
	if p.Header, err = crypto.TR34Header(hdr); err != nil {
		return model.Response{}, kbErr(err)
	}
	p.Key = key
	tok, err := crypto.BuildTR34(p)
	if err != nil {
		return model.Response{}, model.Wrap(model.ErrInternal, err)
	}
	check, _ := hex.DecodeString(kbKCV(hdr.Algorithm, key))
	return ok(string(tok.Attributes), string(check), string(tok.Envelope),
		fmt.Sprintf("%04d", len(tok.Signature)), string(tok.Signature))
}

// readCredential reads a DER IssuerAndSerialNumber.
func readCredential(r *fieldReader, code string) ([]byte, error) {
	b, err := readDER(r, code)
	if err != nil {
		return nil, err
	}
	if !crypto.IsCredential(b) {
		return nil, model.Errorf(code, "credential is not an issuer and serial number")
	}
	return b, nil
}

// readTimeOrNonce reads ';' + a 13A UTC time stamp, or a nonce length 2N and
// the nonce.
func readTimeOrNonce(r *fieldReader, p *crypto.TR34Export) error {
	if r.accept(';') {
		ts, err := r.readString(13)
		if err != nil || ts[12] != 'Z' || !isDigitsOnly([]byte(ts[:12])) {
			return inputErr("invalid time stamp %q", ts)
		}
		p.Time = ts
		return nil
	}
	s, err := r.readDigits(2)
	if err != nil {
		return model.Errorf("DF", "invalid random nonce length")
	}
	n, _ := strconv.Atoi(s)
	if p.Nonce, err = r.readN(n); err != nil {
		return model.Errorf("DF", "random nonce shorter than %d bytes", n)
	}
	return nil
}

// tr34ExportKey decrypts the key B8 exports and builds the X9.143 header
// that goes with it, reading the trailing '&', '!' and '*' fields.
func (h *HSM) tr34ExportKey(r *fieldReader, kt model.KeyType, isBlock bool, kf keyField, aesEph bool) (crypto.KeyBlockHeader, []byte, error) {
	var hdr crypto.KeyBlockHeader
	var key []byte
	if isBlock {
		var err error
		if hdr, key, _, err = h.unwrapLMK(kf); err != nil {
			return hdr, nil, err
		}
		switch {
		case strings.IndexByte("ADT", hdr.Algorithm) < 0:
			return hdr, nil, model.Errorf(model.ErrAlgorithm, "algorithm %c cannot be exported", hdr.Algorithm)
		case hdr.Exportability == 'N':
			return hdr, nil, model.Errorf(model.ErrExportability, "key is not exportable")
		}
		if r.accept('&') {
			if x, err := r.readN(1); err != nil || x[0] != 'N' {
				return hdr, nil, model.Errorf("E1", "invalid modified exportability")
			}
			hdr.Exportability = 'N'
		}
		if err := readTR34Version(r, &hdr); err != nil {
			return hdr, nil, err
		}
		usage := hdr.Usage
		if r.accept('*') {
			u, err := r.readString(2)
			if err != nil || (u != "K0" && u != "K1") {
				return hdr, nil, model.Errorf(model.ErrKeyUsage, "optional key usage must be K0 or K1")
			}
			hdr.Usage = u
		} else if u, okU := model.LookupKeyUsage(usage); okU {
			if u.ANSI == "" {
				return hdr, nil, model.Errorf(model.ErrKeyUsage, "key usage %s has no X9.143 equivalent", usage)
			}
			hdr.Usage = u.ANSI
		}
		hdr.Optional = nil
	} else {
		var err error
		if key, err = h.lmkKey(kt, kf, model.ErrSourceParity); err != nil {
			return hdr, nil, err
		}
		if !r.accept('&') {
			return hdr, nil, inputErr("key block header fields required for a variant key")
		}
		f, err := readKBHeaderFields(r, false, 2)
		if err != nil {
			return hdr, nil, err
		}
		hdr = f.header(desAlgorithm(key))
		if err := readTR34Version(r, &hdr); err != nil {
			return hdr, nil, err
		}
	}
	if hdr.Version == 0 {
		hdr.Version = 'B'
		if aesEph {
			hdr.Version = 'D'
		}
	}
	hdr.Reserved = "00"
	return hdr, key, nil
}

// readTR34Version reads an optional '!' + X9.143 key block version.
func readTR34Version(r *fieldReader, hdr *crypto.KeyBlockHeader) error {
	hdr.Version = 0
	if !r.accept('!') {
		return nil
	}
	v, err := r.readN(1)
	if err != nil || strings.IndexByte("ABCD", v[0]) < 0 {
		return model.Errorf("E0", "invalid key block version")
	}
	hdr.Version = v[0]
	return nil
}
