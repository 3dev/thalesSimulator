package service

import (
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service/crypto"
)

// Fixed identifiers of the LMKs the simulator can hold: the Variant LMK and
// one key block LMK of each kind.
const (
	VariantLMKID   = "00"
	KeyBlockDESID  = "01"
	KeyBlockAESID  = "02"
	exportedLMKID  = "FF" // header LMK ID of a key block exported under a KEK
	kbKCVDigits    = 6
	maxOptionalGen = 8 // optional blocks accepted by the generate/import commands
)

// KeyBlockLMK is a key block LMK: a triple-length DES key, which protects
// version '0' key blocks, or a 256-bit AES key, which protects version '1'
// key blocks.
type KeyBlockLMK struct {
	id      string
	key     []byte
	version byte
}

// NewKeyBlockLMK builds a key block LMK from 48 hex characters (3DES) or 64
// (AES-256). The identifier is the one written into the key block headers it
// produces.
func NewKeyBlockLMK(id, hexKey string) (*KeyBlockLMK, error) {
	key, err := hex.DecodeString(strings.ReplaceAll(hexKey, " ", ""))
	if err != nil {
		return nil, fmt.Errorf("key block LMK %s: not hex", id)
	}
	switch len(key) {
	case 24:
		return &KeyBlockLMK{id: id, key: key, version: crypto.KeyBlockVersionDES}, nil
	case 32:
		return &KeyBlockLMK{id: id, key: key, version: crypto.KeyBlockVersionAES}, nil
	}
	return nil, fmt.Errorf("key block LMK %s must be 48 (3DES) or 64 (AES) hex characters", id)
}

// ID returns the LMK identifier.
func (l *KeyBlockLMK) ID() string { return l.id }

// wrap protects a key under this LMK and returns the field, 'S' included.
// The header's version and LMK ID are set from the LMK.
func (l *KeyBlockLMK) wrap(h crypto.KeyBlockHeader, key []byte) (string, error) {
	if h.Algorithm == 'A' && l.version == crypto.KeyBlockVersionDES {
		return "", model.Errorf(model.ErrAESUnderDESLMK, "an AES key cannot be protected by a 3DES key block LMK")
	}
	h.Version, h.Reserved = l.version, l.id
	b, err := crypto.WrapKeyBlock(crypto.KeyBlockThales, l.key, h, key)
	if err != nil {
		return "", kbErr(err)
	}
	return "S" + b, nil
}

// kbErr maps a key block error from the crypto package to an HSM error code.
func kbErr(err error) error {
	code := model.ErrInternal
	switch {
	case errors.Is(err, crypto.ErrKeyBlockFormat):
		code = model.ErrKeyBlockFormat
	case errors.Is(err, crypto.ErrKeyBlockVersion):
		code = model.ErrKeyBlockHeaderID
	case errors.Is(err, crypto.ErrKeyBlockMAC):
		code = model.ErrKeyBlockAuth
	case errors.Is(err, crypto.ErrKeyBlockKBPK):
		code = model.ErrWrappingKey
	case errors.Is(err, crypto.ErrRepeatedOptionalBlock):
		code = model.ErrRepeatedOptional
	case errors.Is(err, crypto.ErrOptionalBlock):
		code = model.ErrOptionalBlock
	}
	return model.Wrap(code, err)
}

// kbLMKFor returns the loaded key block LMK for a key block version.
// Key blocks are matched to an LMK by version rather than by the LMK ID in
// their header, like a real HSM with the "ignore LMK ID" security setting.
func (h *HSM) kbLMKFor(version byte) (*KeyBlockLMK, error) {
	for _, l := range h.kbLMKs {
		if l.version == version {
			return l, nil
		}
	}
	if version != crypto.KeyBlockVersionDES && version != crypto.KeyBlockVersionAES {
		return nil, model.Errorf(model.ErrKeyBlockHeaderID, "invalid key block version %q", version)
	}
	return nil, model.Errorf(model.ErrLMKIdentifier, "no key block LMK loaded for version %c", version)
}

// outputKBLMK returns the key block LMK a command's output is protected by:
// the one selected with '%', otherwise the AES key block LMK if loaded, else
// the 3DES one. Selecting the Variant LMK gives A1 (incompatible LMK
// schemes); no key block LMK at all gives 26.
func (h *HSM) outputKBLMK(id string) (*KeyBlockLMK, error) {
	if id == VariantLMKID {
		return nil, model.Errorf(model.ErrLMKScheme, "LMK %s is a Variant LMK", id)
	}
	for _, want := range []string{id, KeyBlockAESID, KeyBlockDESID} {
		for _, l := range h.kbLMKs {
			if want != "" && l.id == want {
				return l, nil
			}
		}
		if id != "" {
			break
		}
	}
	return nil, model.Errorf(model.ErrKeyScheme, "no key block LMK loaded")
}

// unwrapLMK authenticates and decrypts a key block under its LMK. A key whose
// status block marks it pending, expired or revoked cannot be used (AD).
func (h *HSM) unwrapLMK(kf keyField) (crypto.KeyBlockHeader, []byte, *KeyBlockLMK, error) {
	if kf.Tag != 'S' {
		return crypto.KeyBlockHeader{}, nil, nil, model.Errorf(model.ErrKeyScheme, "key scheme %q is not an LMK key block", kf.Tag)
	}
	l, err := h.kbLMKFor(kf.Block[0])
	if err != nil {
		return crypto.KeyBlockHeader{}, nil, nil, err
	}
	hdr, key, err := crypto.UnwrapKeyBlock(crypto.KeyBlockThales, l.key, kf.Block)
	if err != nil {
		return crypto.KeyBlockHeader{}, nil, nil, kbErr(err)
	}
	if st, ok := hdr.Block("00"); ok && st != "L" && st != "T" {
		return crypto.KeyBlockHeader{}, nil, nil, model.Errorf(model.ErrKeyStatus, "key status %q does not allow use", st)
	}
	return hdr, key, l, nil
}

// kbKey decrypts a key block that a command uses in place of a variant key of
// type kt. Its usage must correspond to the key type (A6) and it must be a
// DES key (A7) with odd parity (parityCode).
func (h *HSM) kbKey(kt model.KeyType, kf keyField, parityCode string) ([]byte, error) {
	key, isAES, err := h.workingKey(kt, kf, parityCode)
	if err != nil {
		return nil, err
	}
	if isAES {
		return nil, model.Errorf(model.ErrAlgorithm, "algorithm A is not DES")
	}
	return key, nil
}

// workingKey decrypts a key for a command that accepts both DES and AES keys.
// AES keys exist only in key blocks; isAES reports one. A variant LMK key is
// always DES. A key block must have a usage that corresponds to kt (A6) and
// algorithm D, T or A (A7); a DES key must have odd parity (parityCode).
func (h *HSM) workingKey(kt model.KeyType, kf keyField, parityCode string) (key []byte, isAES bool, err error) {
	if kf.Tag != 'S' {
		key, err = decryptLMK(h.lmk, kt, kf, parityCode)
		return key, false, err
	}
	hdr, key, _, err := h.unwrapLMK(kf)
	if err != nil {
		return nil, false, err
	}
	if !model.UsageMatchesKeyType(hdr.Usage, kt) {
		return nil, false, model.Errorf(model.ErrKeyUsage, "key usage %s cannot be used as key type %s", hdr.Usage, kt)
	}
	return checkKeyAlgorithm(hdr, key, parityCode)
}

// usageKey decrypts an LMK key block whose usage must be one of usages (A6),
// for commands that take key blocks by usage rather than by key type. The
// algorithm and parity are checked as in workingKey.
func (h *HSM) usageKey(kf keyField, parityCode string, usages ...string) (key []byte, isAES bool, err error) {
	hdr, key, _, err := h.unwrapLMK(kf)
	if err != nil {
		return nil, false, err
	}
	if !slices.Contains(usages, hdr.Usage) {
		return nil, false, model.Errorf(model.ErrKeyUsage, "key usage %s is not one of %v", hdr.Usage, usages)
	}
	return checkKeyAlgorithm(hdr, key, parityCode)
}

// checkKeyAlgorithm accepts a DES key with odd parity or an AES key.
func checkKeyAlgorithm(hdr crypto.KeyBlockHeader, key []byte, parityCode string) ([]byte, bool, error) {
	switch hdr.Algorithm {
	case 'A':
		return key, true, nil
	case 'D', 'T':
		if !crypto.IsOddParity(key) {
			return nil, false, model.Errorf(parityCode, "key block key parity error")
		}
		return key, false, nil
	}
	return nil, false, model.Errorf(model.ErrAlgorithm, "algorithm %c is not supported here", hdr.Algorithm)
}

// isAESField reports whether a key field is a key block holding an AES key.
// Commands use it while parsing, before any key is decrypted, because the
// length of later fields (PIN blocks, IVs, KSNs) depends on the algorithm.
// The header is not authenticated here; unwrapping does that later.
func isAESField(kf keyField) bool {
	return kf.Tag == 'S' && len(kf.Block) > 7 && kf.Block[7] == 'A'
}

// kbKCV returns the 6-digit check value of a key of the given algorithm:
// AES-CMAC of a zero block for AES, DES encryption of zeros otherwise.
func kbKCV(alg byte, key []byte) string {
	if alg == 'A' {
		v, err := crypto.AESCheckValue(key, kbKCVDigits)
		if err != nil {
			return strings.Repeat("0", kbKCVDigits)
		}
		return v
	}
	return kcv(key, kbKCVDigits)
}

// desAlgorithm is the key block algorithm byte of a DES key.
func desAlgorithm(key []byte) byte {
	if len(key) == 8 {
		return 'D'
	}
	return 'T'
}

// kbFields are the key block header fields a command supplies.
type kbFields struct {
	usage    string
	alg      model.KeyBlockAlgorithm // set only by the generate commands
	mode     byte
	kvn      string
	export   byte
	optional []crypto.OptionalBlock
}

// readKBHeaderFields reads usage (2A), [algorithm (2A)], mode of use (1A), key
// version number (2N), exportability (1A) and the optional blocks.
func readKBHeaderFields(r *fieldReader, withAlg bool, maxOpt int) (kbFields, error) {
	var f kbFields
	var err error
	if f.usage, err = r.readString(2); err != nil {
		return f, err
	}
	if withAlg {
		s, err := r.readString(2)
		if err != nil {
			return f, err
		}
		a, ok := model.ParseKeyBlockAlgorithm(s)
		if !ok {
			return f, model.Errorf(model.ErrAlgorithm, "invalid algorithm %q", s)
		}
		f.alg = a
	}
	m, err := r.readN(1)
	if err != nil {
		return f, err
	}
	f.mode = m[0]
	if f.kvn, err = r.readString(2); err != nil {
		return f, err
	}
	e, err := r.readN(1)
	if err != nil {
		return f, err
	}
	f.export = e[0]
	if f.optional, err = readOptionalBlocks(r, maxOpt); err != nil {
		return f, err
	}
	return f, nil
}

// readOptionalBlocks reads a 2N count and that many optional blocks: identifier
// (2A), length (2H, counting identifier and length; "00" introduces an
// extended length "02" + 4H) and data. A count above max gives AB; the padding
// block 'PB', which the HSM adds itself, gives AC; a repeat gives BC.
func readOptionalBlocks(r *fieldReader, max int) ([]crypto.OptionalBlock, error) {
	s, err := r.readDigits(2)
	if err != nil {
		return nil, err
	}
	n := int(s[0]-'0')*10 + int(s[1]-'0')
	if n > max {
		return nil, model.Errorf(model.ErrOptionalBlockCount, "%d optional blocks, at most %d", n, max)
	}
	var out []crypto.OptionalBlock
	seen := map[string]bool{}
	for i := 0; i < n; i++ {
		id, err := r.readString(2)
		if err != nil {
			return nil, err
		}
		l, err := r.readHexInt(2)
		if err != nil {
			return nil, err
		}
		head := 4
		if l == 0 {
			if ll, err := r.readString(2); err != nil || ll != "02" {
				return nil, model.Errorf(model.ErrOptionalBlock, "invalid extended length for %s", id)
			}
			if l, err = r.readHexInt(4); err != nil {
				return nil, err
			}
			head = 10
		}
		if l < head {
			return nil, model.Errorf(model.ErrOptionalBlock, "optional block %s length %d", id, l)
		}
		data, err := r.readString(l - head)
		if err != nil {
			return nil, err
		}
		if id == "PB" {
			return nil, model.Errorf(model.ErrOptionalBlock, "padding block cannot be supplied")
		}
		if seen[id] {
			return nil, model.Errorf(model.ErrRepeatedOptional, "repeated optional block %s", id)
		}
		seen[id] = true
		out = append(out, crypto.OptionalBlock{ID: id, Data: data})
	}
	return out, nil
}

// checkHeader validates key block header fields against the key usage table:
// A6 unknown usage, A7 algorithm, A8 mode of use, A9 key version number, AA
// exportability, AD key status.
func checkHeader(hdr crypto.KeyBlockHeader) error {
	u, ok := model.LookupKeyUsage(hdr.Usage)
	if !ok {
		return model.Errorf(model.ErrKeyUsage, "invalid key usage %q", hdr.Usage)
	}
	if !u.AllowsAlgorithm(hdr.Algorithm) {
		return model.Errorf(model.ErrAlgorithm, "algorithm %c not permitted for usage %s", hdr.Algorithm, hdr.Usage)
	}
	if !u.AllowsMode(hdr.ModeOfUse) {
		return model.Errorf(model.ErrModeOfUse, "mode of use %c not permitted for usage %s", hdr.ModeOfUse, hdr.Usage)
	}
	if len(hdr.KeyVersion) != 2 || !isDigitsOnly([]byte(hdr.KeyVersion)) {
		return model.Errorf(model.ErrKeyVersionNumber, "invalid key version number %q", hdr.KeyVersion)
	}
	if strings.IndexByte("ENS", hdr.Exportability) < 0 {
		return model.Errorf(model.ErrExportability, "invalid exportability %q", hdr.Exportability)
	}
	if st, ok := hdr.Block("00"); ok && (len(st) != 1 || strings.IndexByte("ELPRT", st[0]) < 0) {
		return model.Errorf(model.ErrKeyStatus, "invalid key status %q", st)
	}
	return nil
}

// header builds a key block header from command fields for a key with
// algorithm alg.
func (f kbFields) header(alg byte) crypto.KeyBlockHeader {
	return crypto.KeyBlockHeader{Usage: f.usage, Algorithm: alg, ModeOfUse: f.mode,
		KeyVersion: f.kvn, Exportability: f.export, Optional: f.optional}
}

// kekKey decrypts the ZMK or TMK of an import or export. A variant key is
// decrypted as key type kt (and a ZMK gets the Atalla variant); a key block
// must have a key encryption usage (A6), a DES or AES algorithm (A7) and a
// mode of use in modes (A8). It returns the key and its algorithm ('A' for
// AES, 'D' or 'T' for DES).
func (h *HSM) kekKey(kf keyField, kt model.KeyType, modes string, atalla int) ([]byte, byte, error) {
	if kf.Tag != 'S' {
		k, err := h.lmkKey(kt, kf, model.ErrSourceParity)
		if err != nil {
			return nil, 0, err
		}
		if kt == model.KeyZMK {
			k = crypto.ApplyAtallaVariant(k, atalla)
		}
		return k, desAlgorithm(k), nil
	}
	hdr, key, _, err := h.unwrapLMK(kf)
	if err != nil {
		return nil, 0, err
	}
	switch {
	case !kekUsages[hdr.Usage]:
		return nil, 0, model.Errorf(model.ErrKeyUsage, "key usage %s is not a key encryption key", hdr.Usage)
	case strings.IndexByte("ADT", hdr.Algorithm) < 0:
		return nil, 0, model.Errorf(model.ErrAlgorithm, "invalid wrapping key algorithm %c", hdr.Algorithm)
	case strings.IndexByte(modes, hdr.ModeOfUse) < 0:
		return nil, 0, model.Errorf(model.ErrModeOfUse, "wrapping key mode of use %c", hdr.ModeOfUse)
	case hdr.Algorithm != 'A' && !crypto.IsOddParity(key):
		return nil, 0, model.Errorf(model.ErrSourceParity, "wrapping key parity error")
	}
	return key, hdr.Algorithm, nil
}

// kekUsages are the key block usages that may wrap other keys: generic
// key encryption keys, key block protection keys, TMKs and ZMKs.
var kekUsages = map[string]bool{"K0": true, "K1": true, "51": true, "52": true}

// exportBlock wraps key under kek as a Thales ('S') or TR-31 ('R') key block.
// A single-length DES KEK cannot wrap a key block (BB). For TR-31 the usage
// is converted to its X9.143 equivalent (A6 if it has none) and version is
// the requested key block version, defaulting to 'B' for a DES KEK and 'D'
// for an AES KEK.
func exportBlock(scheme byte, kek []byte, kekAlg byte, hdr crypto.KeyBlockHeader, key []byte, version byte) (string, error) {
	if len(kek) == 8 {
		return "", model.Errorf(model.ErrWrappingKey, "a single-length key cannot wrap a key block")
	}
	format := crypto.KeyBlockThales
	if scheme == 'R' {
		format = crypto.KeyBlockTR31
		if u, ok := model.LookupKeyUsage(hdr.Usage); ok {
			if u.ANSI == "" {
				return "", model.Errorf(model.ErrKeyUsage, "key usage %s has no X9.143 equivalent", hdr.Usage)
			}
			hdr.Usage = u.ANSI
		}
		switch {
		case version == 0 && kekAlg == 'A':
			version = 'D'
		case version == 0:
			version = 'B'
		case (version == 'D') != (kekAlg == 'A'):
			// A 16 or 24-byte key fits both DES and AES versions, so the
			// KEK's own algorithm decides.
			return "", model.Errorf(model.ErrWrappingKey, "key block version %c does not suit the KEK algorithm", version)
		}
		hdr.Version, hdr.Reserved = version, "00"
	} else {
		hdr.Version, hdr.Reserved = crypto.KeyBlockVersionDES, exportedLMKID
		if kekAlg == 'A' {
			hdr.Version = crypto.KeyBlockVersionAES
		}
	}
	b, err := crypto.WrapKeyBlock(format, kek, hdr, key)
	if err != nil {
		return "", kbErr(err)
	}
	return string(scheme) + b, nil
}

// unwrapKEK decrypts a key block ('S' or 'R') received under a KEK.
func unwrapKEK(kek []byte, kf keyField) (crypto.KeyBlockHeader, []byte, error) {
	format := crypto.KeyBlockThales
	if kf.Tag == 'R' {
		format = crypto.KeyBlockTR31
	}
	hdr, key, err := crypto.UnwrapKeyBlock(format, kek, kf.Block)
	if err != nil {
		return crypto.KeyBlockHeader{}, nil, kbErr(err)
	}
	return hdr, key, nil
}
