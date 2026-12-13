package model

import (
	"errors"
	"fmt"
)

// Standard HSM host command error codes.
// Only the codes the simulator returns are listed. 01 is a verification
// failure or advisory warning rather than a fault, and is the one non-00 code
// that may still carry data (see Response.ForceData).
const (
	ErrNone               = "00"
	ErrVerification       = "01"
	ErrKeyLength          = "02"
	ErrInvalidComponents  = "03" // A4: number of components
	ErrKeyTypeCode        = "04"
	ErrKeyLengthFlag      = "05"
	ErrOffsetLength       = "06" // DA/EA: invalid PIN offset
	ErrSourceParity       = "10"
	ErrDestParity         = "11"
	ErrUserStorage        = "12"
	ErrLMKIdentifier      = "13"
	ErrInvalidInput       = "15"
	ErrPrinterNotReady    = "16"
	ErrNotAuthorized      = "17"
	ErrPinBlock           = "20"
	ErrInvalidIndex       = "21"
	ErrAccount            = "22"
	ErrPinBlockFormat     = "23"
	ErrPinLength          = "24"
	ErrDecTable           = "25"
	ErrKeyScheme          = "26"
	ErrIncompatibleLength = "27"
	ErrKeyType            = "28"
	ErrKeyFunction        = "29"
	ErrKeyChangeStorage   = "33"
	ErrInternal           = "41"
	ErrCommandDisabled    = "68"
	ErrPinFormatDisabled  = "69"
	ErrDataLength         = "80"
	ErrMasqueradedKey     = "75"
	ErrZeroLengthData     = "81"
)

// Key block error codes.
const (
	ErrAESUnderDESLMK     = "48" // AES key cannot be protected by a 3DES key block LMK
	ErrKeyBlockFormat     = "83"
	ErrLMKScheme          = "A1" // key block operation on a Variant LMK
	ErrKeyBlockAuth       = "A4"
	ErrKeyUsage           = "A6"
	ErrAlgorithm          = "A7"
	ErrModeOfUse          = "A8"
	ErrKeyVersionNumber   = "A9"
	ErrExportability      = "AA"
	ErrOptionalBlockCount = "AB"
	ErrOptionalBlock      = "AC"
	ErrKeyStatus          = "AD"
	ErrChangeField        = "B7"
	ErrOldValue           = "B8"
	ErrNewValue           = "B9"
	ErrNoKeyStatusBlock   = "BA"
	ErrWrappingKey        = "BB"
	ErrRepeatedOptional   = "BC"
	ErrKeyBlockHeaderID   = "BE"
	ErrModeNeedsAES       = "D2" // cipher mode requires an AES key
)

// HSMError is an error that carries an HSM error code.
// The service layer returns it from deep inside command handling and turns it
// into the response error code with CodeOf; Err keeps the detail for logs.
type HSMError struct {
	Code string
	Err  error
}

// Error implements error.
func (e *HSMError) Error() string {
	if e.Err == nil {
		return "hsm error " + e.Code
	}
	return fmt.Sprintf("hsm error %s: %v", e.Code, e.Err)
}

// Unwrap returns the underlying cause.
func (e *HSMError) Unwrap() error { return e.Err }

// Errorf builds an HSMError with a formatted cause.
func Errorf(code, format string, args ...any) *HSMError {
	return &HSMError{Code: code, Err: fmt.Errorf(format, args...)}
}

// Wrap attaches an error code to err.
func Wrap(code string, err error) *HSMError {
	return &HSMError{Code: code, Err: err}
}

// CodeOf returns the HSM error code for err: the code of the first HSMError
// in the chain, or "41" (internal error) for any other error, or "00" for nil.
//
// An error without a code is one the simulator did not anticipate (a bug or
// a library failure), so it maps to 41 rather than a code that would blame
// the host's input.
func CodeOf(err error) string {
	if err == nil {
		return ErrNone
	}
	var he *HSMError
	if errors.As(err, &he) {
		return he.Code
	}
	return ErrInternal
}
