package model

import "strings"

// KeyUsage describes one key block key usage code: the algorithms and modes
// of use a key with that usage may have, and the X9.143/TR-31 usage it is
// converted to on export ("" when it has no equivalent and cannot be
// exported in that format).
type KeyUsage struct {
	Code       string
	ANSI       string
	Algorithms string // allowed algorithm bytes, e.g. "ADT"
	Modes      string // allowed mode of use bytes, e.g. "BDEN"
}

var keyUsages = func() map[string]KeyUsage {
	m := map[string]KeyUsage{}
	add := func(ansi, algs, modes string, codes ...string) {
		for _, c := range codes {
			m[c] = KeyUsage{Code: c, ANSI: ansi, Algorithms: algs, Modes: modes}
		}
	}
	add("", "DT", "CGNV", "01")             // WatchWord key
	add("", "RE", "BENSVX", "02")           // public key
	add("", "RE", "BDNSX", "03")            // private key: signature or key management
	add("", "R", "BDNS", "04", "05", "06")  // private key: ICC, PIN, data
	add("B0", "AT", "NX", "B0", "41", "43") // BDK-1, BDK-2, BDK-4
	add("B0", "T", "NX", "42", "44")        // BDK-3, BDK-5
	add("B1", "AT", "NX", "B1")             // DUKPT initial key
	add("C0", "AT", "CGNV", "C0", "13")     // CVK, Visa CVV
	add("C0", "T", "CGNV", "11", "12")      // Amex CSC, Mastercard CVC
	add("D0", "ADT", "BDEN", "D0", "21", "22", "23")
	add("", "A", "BDEN", "24")
	add("D0", "A", "BDEN", "25")
	for _, c := range []string{"E0", "E1", "E2", "E3", "E6"} {
		add(c, "AT", "NX", c)
	}
	add("E4", "T", "NX", "E4")
	add("E5", "T", "NX", "E5")
	add("", "AT", "NX", "E7", "37", "38", "39")
	add("E6", "AT", "NX", "32") // MK-CVC3
	add("", "A", "NX", "33", "34")
	add("", "A", "BDEN", "35")
	add("M3", "A", "CN", "36")
	add("", "T", "N", "40")
	add("", "AT", "BN", "47")
	add("", "AT", "GVN", "48")
	add("", "T", "BE", "49")
	add("K0", "ADT", "BDEN", "K0", "51", "52")
	add("K1", "AT", "BDEN", "K1")
	add("11", "AT", "X", "53")
	add("", "AT", "BDEN", "54")
	add("", "A", "E", "55")
	add("", "DT", "NX", "56", "57")
	add("M0", "T", "CGNV", "M0")
	add("M1", "DT", "CGNV", "M1")
	add("M2", "DT", "CGNV", "M2")
	add("M3", "T", "CGNV", "M3")
	add("M4", "T", "CGNV", "M4")
	add("M5", "AT", "CGNV", "M5")
	add("M6", "A", "CGNV", "M6")
	add("", "H", "CGNV", "61", "62", "63", "64", "65")
	add("P0", "ADT", "BDEN", "P0", "71", "72")
	add("P0", "DT", "N", "73")
	add("V0", "DT", "CGNV", "V0")
	add("V1", "DT", "CGNV", "V1")
	add("V2", "ADT", "CGNV", "V2")
	return m
}()

// LookupKeyUsage returns a key usage by code.
func LookupKeyUsage(code string) (KeyUsage, bool) {
	u, ok := keyUsages[code]
	return u, ok
}

// UsageForImport maps an X9.143/TR-31 key usage to the key block usage it
// is stored under: '11' (AES ZKA master key) becomes '53'; standard usages
// are kept.
func UsageForImport(ansi string) string {
	if ansi == "11" {
		return "53"
	}
	return ansi
}

// variantUsages lists, for each variant LMK key type, the key block usages a
// key of that type may carry. Key type 002 covers TPKs, TMKs and PVKs.
var variantUsages = map[string]string{
	"000": "52K0K1", "100": "52K0K1",
	"001": "72P0",
	"002": "71P051V0V1V2",
	"402": "C0111213",
	"003": "M0M1M2M3M4M5M6", "008": "M0M1M2M3M4M5M6",
	"006": "01",
	"009": "B0", "609": "41", "809": "42", "909": "43",
	"302": "B1",
	"109": "E0", "209": "E2", "309": "E1", "409": "E3", "509": "E4", "709": "32E6",
	"00A": "22D0", "00B": "21D0", "30B": "23",
	"607": "53",
}

// UsageMatchesKeyType reports whether a key block with the given usage may be
// used where a command expects a key of the variant key type kt.
func UsageMatchesKeyType(usage string, kt KeyType) bool {
	codes := variantUsages[kt.Code]
	for i := 0; i+2 <= len(codes); i += 2 {
		if codes[i:i+2] == usage {
			return true
		}
	}
	return false
}

// KeyBlockAlgorithm describes an algorithm and key length option ('T2' etc.)
// as used in the key block fields of the generate commands.
type KeyBlockAlgorithm struct {
	Algorithm byte // header byte 7
	KeyLen    int  // bytes
}

// ParseKeyBlockAlgorithm parses a 2-character algorithm and length option.
func ParseKeyBlockAlgorithm(s string) (KeyBlockAlgorithm, bool) {
	a, ok := map[string]KeyBlockAlgorithm{
		"D1": {'D', 8}, "T2": {'T', 16}, "T3": {'T', 24},
		"A1": {'A', 16}, "A2": {'A', 24}, "A3": {'A', 32},
	}[s]
	return a, ok
}

// AllowsAlgorithm reports whether the usage permits algorithm a.
func (u KeyUsage) AllowsAlgorithm(a byte) bool { return strings.IndexByte(u.Algorithms, a) >= 0 }

// AllowsMode reports whether the usage permits mode of use m.
func (u KeyUsage) AllowsMode(m byte) bool { return strings.IndexByte(u.Modes, m) >= 0 }
