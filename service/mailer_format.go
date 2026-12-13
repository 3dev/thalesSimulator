package service

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
)

// Print formats for PIN mailers. A format is a string of constants and
// symbols, loaded with PA and extended with PC:
//
//	>L  CR/LF          >V  vertical tab     >H  horizontal tab
//	>F  form feed      >nnn  skip to column nnn (3 decimal digits)
//	^0..^9, ^A..^F     print field 0-15;  ^^10..^^1F  print field 16-31
//	^P / ^Q            clear PIN of mailer 1 / 2;  ^Pn / ^Qn  PIN digit n
//	                   (1-9, A-C for digits 10-12)
//	^V / ^W            the PIN in words;  ^Vn / ^Wn  digit n in words
//	^R / ^S            reference number of mailer 1 / 2
//	^T / ^U            last 6 account digits of mailer 1 / 2
//	^M                 third key component (key documents; prints nothing)
//	|Lhh..             L (hex 0-F) bytes given as hex, sent as is
//
// Anything else is a constant character.

// maxFormSymbols is the most symbols and constant characters a format holds.
const maxFormSymbols = 299

// errFormSyntax reports a malformed print format.
var errFormSyntax = errors.New("invalid print format symbol")

// formToken is one symbol or constant character of a print format.
type formToken struct {
	kind   byte   // see the constants below
	mailer int    // 1 or 2 for the mailer symbols
	n      int    // field number, column, or PIN digit (0 = whole PIN)
	raw    []byte // constant or binary bytes
}

const (
	tokText   = 'c'
	tokCRLF   = 'L'
	tokVT     = 'V'
	tokHT     = 'H'
	tokFF     = 'F'
	tokColumn = 'n'
	tokField  = 'f'
	tokPIN    = 'P'
	tokWords  = 'W'
	tokRef    = 'R'
	tokLast6  = 'T'
	tokNone   = 'M'
)

// digitIndex maps a PIN digit symbol (1-9, A-C) to 1..12, or 0.
func digitIndex(c byte) int {
	switch {
	case c >= '1' && c <= '9':
		return int(c - '0')
	case c >= 'A' && c <= 'C':
		return int(c-'A') + 10
	}
	return 0
}

// parseForm splits a print format into tokens.
func parseForm(s string) ([]formToken, error) {
	var out []formToken
	for i := 0; i < len(s); {
		c := s[i]
		switch c {
		case '>':
			t, n, err := parseControl(s[i:])
			if err != nil {
				return nil, err
			}
			out = append(out, t)
			i += n
		case '^':
			t, n, err := parseInsert(s[i:])
			if err != nil {
				return nil, err
			}
			out = append(out, t)
			i += n
		case '|':
			if i+1 >= len(s) {
				return nil, errFormSyntax
			}
			l, err := strconv.ParseUint(s[i+1:i+2], 16, 8)
			if err != nil || i+2+2*int(l) > len(s) {
				return nil, errFormSyntax
			}
			b, err := hex.DecodeString(s[i+2 : i+2+2*int(l)])
			if err != nil {
				return nil, errFormSyntax
			}
			out = append(out, formToken{kind: tokText, raw: b})
			i += 2 + 2*int(l)
		default:
			out = append(out, formToken{kind: tokText, raw: []byte{c}})
			i++
		}
	}
	return out, nil
}

// parseControl parses a '>' symbol; n is the number of characters used.
func parseControl(s string) (formToken, int, error) {
	if len(s) < 2 {
		return formToken{}, 0, errFormSyntax
	}
	switch s[1] {
	case 'L':
		return formToken{kind: tokCRLF}, 2, nil
	case 'V':
		return formToken{kind: tokVT}, 2, nil
	case 'H':
		return formToken{kind: tokHT}, 2, nil
	case 'F':
		return formToken{kind: tokFF}, 2, nil
	}
	if len(s) < 4 || !isDigitString(s[1:4]) {
		return formToken{}, 0, errFormSyntax
	}
	return formToken{kind: tokColumn, n: atoi(s[1:4])}, 4, nil
}

// parseInsert parses a '^' symbol; n is the number of characters used.
func parseInsert(s string) (formToken, int, error) {
	if len(s) < 2 {
		return formToken{}, 0, errFormSyntax
	}
	c := s[1]
	mailer := 1
	switch c {
	case '^':
		if len(s) < 4 || s[2] != '1' || hexVal(s[3]) < 0 {
			return formToken{}, 0, errFormSyntax
		}
		return formToken{kind: tokField, n: 16 + hexVal(s[3])}, 4, nil
	case 'P', 'Q', 'V', 'W':
		if c == 'Q' || c == 'W' {
			mailer = 2
		}
		kind := byte(tokPIN)
		if c == 'V' || c == 'W' {
			kind = tokWords
		}
		if len(s) > 2 && digitIndex(s[2]) > 0 {
			return formToken{kind: kind, mailer: mailer, n: digitIndex(s[2])}, 3, nil
		}
		return formToken{kind: kind, mailer: mailer}, 2, nil
	case 'R', 'S':
		if c == 'S' {
			mailer = 2
		}
		return formToken{kind: tokRef, mailer: mailer}, 2, nil
	case 'T', 'U':
		if c == 'U' {
			mailer = 2
		}
		return formToken{kind: tokLast6, mailer: mailer}, 2, nil
	case 'M':
		return formToken{kind: tokNone}, 2, nil
	}
	if v := hexVal(c); v >= 0 && (c < 'a' || c > 'f') {
		return formToken{kind: tokField, n: v}, 2, nil
	}
	return formToken{}, 0, errFormSyntax
}

// formSize counts the symbols and constant characters of a format.
func formSize(tokens []formToken) int { return len(tokens) }

// mailerData is one PIN mailer's variable data.
type mailerData struct {
	pin    string
	ref    string
	last6  string
	fields []string
}

// defaultPINWords are the words for the digits 0-9.
var defaultPINWords = [10]string{"ZERO", "ONE", "TWO", "THREE", "FOUR", "FIVE", "SIX", "SEVEN", "EIGHT", "NINE"}

// renderForm produces the printer output for one form: mailer 1 and, on a
// 2-up form, mailer 2 (nil otherwise). A print field comes from mailer 2
// when that mailer gives it a non-empty value, else from mailer 1.
func renderForm(tokens []formToken, m1, m2 *mailerData, words [10]string) []byte {
	var out bytes.Buffer
	col := 0
	write := func(s string) {
		out.WriteString(s)
		col += len(s)
	}
	pick := func(mailer int) *mailerData {
		if mailer == 2 {
			return m2
		}
		return m1
	}
	for _, t := range tokens {
		switch t.kind {
		case tokText:
			out.Write(t.raw)
			col += len(t.raw)
		case tokCRLF:
			out.WriteString("\r\n")
			col = 0
		case tokVT:
			out.WriteByte('\v')
		case tokHT:
			out.WriteByte('\t')
			col++
		case tokFF:
			out.WriteByte('\f')
			col = 0
		case tokColumn:
			if t.n > col {
				write(strings.Repeat(" ", t.n-col))
			}
		case tokField:
			write(fieldValue(t.n, m1, m2))
		case tokPIN, tokWords:
			if m := pick(t.mailer); m != nil {
				write(pinText(m.pin, t, words))
			}
		case tokRef:
			if m := pick(t.mailer); m != nil {
				write(m.ref)
			}
		case tokLast6:
			if m := pick(t.mailer); m != nil {
				write(m.last6)
			}
		}
	}
	return out.Bytes()
}

func fieldValue(n int, m1, m2 *mailerData) string {
	if m2 != nil && n < len(m2.fields) && m2.fields[n] != "" {
		return m2.fields[n]
	}
	if m1 != nil && n < len(m1.fields) {
		return m1.fields[n]
	}
	return ""
}

// pinText renders the PIN, or one digit of it, as digits or words.
func pinText(pin string, t formToken, words [10]string) string {
	digits := pin
	if t.n > 0 {
		if t.n > len(pin) {
			return ""
		}
		digits = pin[t.n-1 : t.n]
	}
	if t.kind == tokPIN {
		return digits
	}
	w := make([]string, len(digits))
	for i := range digits {
		w[i] = words[digits[i]-'0']
	}
	return strings.Join(w, " ")
}
