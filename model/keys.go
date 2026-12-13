package model

import "fmt"

// LMK pair codes used in key type codes, mapped to the index of the LMK pair
// (0 = pair 00-01, 1 = 02-03, ... 19 = 38-39).
//
// The codes are not the pair numbers: "00" is LMK pair 04-05, "01" is 06-07,
// "02" is 14-15, and so on. Pairs 00-01, 02-03 and 08-13 have no key type
// code and are not reachable through this table.
var lmkPairCodes = map[string]int{
	"00": 2, "01": 3, "02": 7, "03": 8, "04": 9, "05": 10, "06": 11, "07": 12,
	"08": 13, "09": 14, "0A": 15, "0B": 16, "0C": 17, "0D": 18, "0E": 19,
}

// KeyType identifies how a key is protected under a Variant LMK: the key is
// encrypted under LMK pair PairIndex with variant Variant applied.
type KeyType struct {
	Code      string // 3-character key type code, e.g. "001"
	PairIndex int    // index into the 20 LMK pairs
	Variant   int    // LMK variant 0..9
}

// String returns the key type code.
func (k KeyType) String() string { return k.Code }

// ParseKeyType parses a 3-character key type code (variant digit + LMK pair code).
// For example "402" is variant 4 of LMK pair 14-15 (CVK). An invalid code
// returns an HSMError with code 04.
func ParseKeyType(code string) (KeyType, error) {
	if len(code) != 3 || code[0] < '0' || code[0] > '9' {
		return KeyType{}, Errorf(ErrKeyTypeCode, "invalid key type code %q", code)
	}
	idx, ok := lmkPairCodes[code[1:]]
	if !ok {
		return KeyType{}, Errorf(ErrKeyTypeCode, "invalid key type code %q", code)
	}
	return KeyType{Code: code, PairIndex: idx, Variant: int(code[0] - '0')}, nil
}

// KeyTypeForPair returns the key type that encrypts under LMK pair pair (the
// even number of its first key, e.g. 6 for pair 06-07) with a variant, as
// written in the 'PPVV' key type field of the RSA key transport commands.
// A pair without a key type code returns error 04.
func KeyTypeForPair(pair, variant int) (KeyType, error) {
	if pair%2 == 0 && variant >= 0 && variant <= 9 {
		for code, idx := range lmkPairCodes {
			if idx == pair/2 {
				return ParseKeyType(fmt.Sprintf("%d%s", variant, code))
			}
		}
	}
	return KeyType{}, Errorf(ErrKeyTypeCode, "no key type for LMK pair %02d variant %d", pair, variant)
}

// MustKeyType parses a key type code known to be valid.
// It panics otherwise; use it only for constants, never for host input.
func MustKeyType(code string) KeyType {
	k, err := ParseKeyType(code)
	if err != nil {
		panic(fmt.Sprintf("invalid built-in key type: %v", err))
	}
	return k
}

// Key types used by the simulator (non PCI-HSM compliant key type table).
var (
	KeyZMK          = MustKeyType("000")
	KeyZMKComponent = MustKeyType("100")
	KeyKML          = MustKeyType("200")
	KeyZPK          = MustKeyType("001")
	KeyTPK          = MustKeyType("002") // also TMK, PVK
	KeyIKEY         = MustKeyType("302")
	KeyCVK          = MustKeyType("402")
	KeyTAK          = MustKeyType("003")
	KeyTAKIV        = MustKeyType("103") // LMK 16-17 variant 1: MU/MW intermediate IV
	KeyDecTable     = MustKeyType("104") // LMK 18-19 variant 1: DTAB
	KeyWWK          = MustKeyType("006")
	KeyZAK          = MustKeyType("008")
	KeyBDK          = MustKeyType("009") // BDK-1
	KeyBDK2         = MustKeyType("609") // BDK-2 (G0 with the '~' flag)
	KeyMKAC         = MustKeyType("109")
	KeyZEK          = MustKeyType("00A")
	KeyDEK          = MustKeyType("00B")
	KeyRSAPrivate   = MustKeyType("00C") // LMK 34-35: RSA private keys
	KeyPublicMAC    = MustKeyType("00D") // LMK 36-37: MACs on public keys
	KeyHMAC         = MustKeyType("10C") // LMK 34-35 variant 1: HMAC keys
)

// Permission describes what may be done with a key type (Key Type Table G/E/I):
// generate (A0), export under a ZMK/TMK (A0 mode 1) and import (A6).
type Permission struct {
	Generate, Export, Import bool
}

// keyPermissions lists the key types A0/A6 accept, following Key Type Table 1
// with the HSM in the authorized state ('A' and 'U' are both allowed).
// Key types missing from the table are rejected with error 04; a key type
// present but lacking the needed permission gets error 29.
var keyPermissions = map[string]Permission{
	"000": {Generate: true},
	"001": {true, true, true},
	"002": {true, true, true},
	"003": {true, true, true},
	"006": {true, true, true},
	"008": {true, true, true},
	"009": {true, true, true},
	"00A": {true, true, true},
	"00B": {true, false, false},
	"109": {true, true, true},
	"209": {true, true, true},
	"309": {true, true, true},
	"402": {true, true, true},
	"302": {true, true, true},
	"200": {true, true, true},
	"100": {true, true, true},
	"102": {true, true, true},
	"202": {true, true, true},
	"602": {true, true, true},
	"103": {true, true, true},
	"203": {true, true, true},
	"108": {true, true, true},
	"208": {true, true, true},
	"30B": {true, true, false},
	"409": {true, true, true},
	"509": {true, true, true},
	"607": {true, true, true},
	"609": {true, true, true},
	"709": {true, true, true},
	"809": {true, true, true},
	"909": {true, true, true},
}

// PermissionFor returns the permissions of a key type and whether it is known.
func PermissionFor(code string) (Permission, bool) {
	p, ok := keyPermissions[code]
	return p, ok
}
