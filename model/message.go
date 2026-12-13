// Package model holds the data structures shared by the API and service layers.
// It has no dependencies on either, so both can import it.
package model

// TrailerDelimiter is the End Message Delimiter (EM, X'19) that precedes a message trailer.
const TrailerDelimiter byte = 0x19

// MaxTrailerLen is the maximum message trailer length. The API layer also uses
// it to tell a trailer from binary data that happens to contain X'19.
const MaxTrailerLen = 32

// Request is a parsed host command.
type Request struct {
	Header     []byte // first m bytes, echoed unchanged in the response
	Code       string // 2-character command code, e.g. "A0"
	Body       []byte // command fields, without header, code or trailer
	Trailer    []byte // text after X'19, without the delimiter
	HasTrailer bool   // distinguishes an empty trailer from none
}

// Response is the service-layer result for a command. The API layer adds the
// header, the response code and the trailer.
type Response struct {
	ErrorCode string // 2-digit HSM error code, see the Err* constants
	Data      []byte // response fields after the error code
	// ForceData returns Data even when ErrorCode is not "00" (e.g. advisory
	// parity error 01 on key import).
	ForceData bool
	// Warning marks a non-00 code that the command defines as a warning
	// (e.g. advisory 02 for a double-length PVK), so the trailer is echoed.
	Warning bool
	// After is a second response sent once this one is written, with its
	// own response code AfterCode: the print commands answer before and
	// after printing.
	After     *Response
	AfterCode string
}

// IncludeData reports whether Data is sent back to the host.
func (r Response) IncludeData() bool {
	return r.ErrorCode == ErrNone || r.ForceData
}

// IncludeTrailer reports whether a trailer is echoed: only with 00 or a
// warning code. An advisory code that still returns data (ForceData) is a
// warning.
func (r Response) IncludeTrailer() bool {
	return r.ErrorCode == ErrNone || r.Warning || r.ForceData
}

// ResponseCode derives the response code from a command code: the second
// character is incremented by one (AA -> AB, G0 -> G1). Codes that cannot be
// incremented to a letter or digit (e.g. an unknown "AZ") answer with "ZZ".
//
// "ZZ" keeps the response well formed (two characters) for codes with no
// valid response code, such as "AZ" or "A9", or a code of the wrong length;
// the host still gets an answer with an error code instead of silence.
func ResponseCode(cmd string) string {
	if len(cmd) != 2 {
		return "ZZ"
	}
	c := cmd[1] + 1
	if !(c >= '0' && c <= '9') && !(c >= 'A' && c <= 'Z') {
		return "ZZ"
	}
	return string([]byte{cmd[0], c})
}
