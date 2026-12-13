package tcp

import (
	"errors"

	"github.com/3dev/thalesSimulator/model"
)

// ErrShortMessage is returned when a payload cannot hold the header and command code.
// Such a frame has no command code to derive a response code from, so the
// router drops it instead of replying.
var ErrShortMessage = errors.New("message shorter than header and command code")

// ParseRequest splits a payload into header, command code, body and optional trailer.
// The header is the first headerLen bytes (server.header_length), echoed back
// unchanged; the returned slices alias payload.
//
// The trailer is the text after the last EM (X'19) when it is at most 32
// printable characters. Binary command data that happens to end with such a
// sequence would be misread as a trailer; hosts sending binary data should not
// rely on trailers.
//
// This is a heuristic because the framing itself does not mark a trailer:
// finding where the fields end would need per-command field parsing in the
// API layer. The last X'19 is used because a trailer always comes last, and
// the printable/length test keeps an X'19 inside binary data (MK, MU, KQ) from
// being taken as a delimiter in most cases.
func ParseRequest(payload []byte, headerLen int) (model.Request, error) {
	if len(payload) < headerLen+2 {
		return model.Request{}, ErrShortMessage
	}
	req := model.Request{
		Header: payload[:headerLen],
		Code:   string(payload[headerLen : headerLen+2]),
		Body:   payload[headerLen+2:],
	}
	if i := lastIndex(req.Body, model.TrailerDelimiter); i >= 0 {
		t := req.Body[i+1:]
		if len(t) <= model.MaxTrailerLen && printable(t) {
			req.Trailer, req.Body, req.HasTrailer = t, req.Body[:i], true
		}
	}
	return req, nil
}

// lastIndex returns the index of the last c in b, or -1.
func lastIndex(b []byte, c byte) int {
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] == c {
			return i
		}
	}
	return -1
}

// printable reports whether b is all printable ASCII (X'20'..X'7E').
// An empty slice is printable, so a bare trailing X'19 is an empty trailer.
func printable(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7E {
			return false
		}
	}
	return true
}

// BuildResponse assembles the response payload: header, response code, error
// code, data (when the error code allows it) and the trailer for 00 or a
// warning code.
// The trailer is echoed only if the request carried one; the rules for data
// and trailer live in model.Response so the service layer can force data for
// advisory codes such as 01.
func BuildResponse(req model.Request, resp model.Response) []byte {
	return buildFrame(req, model.ResponseCode(req.Code), resp)
}

// BuildResponses returns the response payloads for a request: the response,
// then the follow-up response (resp.After, with its own code) if any.
func BuildResponses(req model.Request, resp model.Response) [][]byte {
	out := [][]byte{BuildResponse(req, resp)}
	if resp.After != nil {
		out = append(out, buildFrame(req, resp.AfterCode, *resp.After))
	}
	return out
}

func buildFrame(req model.Request, code string, resp model.Response) []byte {
	out := make([]byte, 0, len(req.Header)+4+len(resp.Data)+len(req.Trailer)+1)
	out = append(out, req.Header...)
	out = append(out, code...)
	out = append(out, resp.ErrorCode...)
	if resp.IncludeData() {
		out = append(out, resp.Data...)
	}
	if req.HasTrailer && resp.IncludeTrailer() {
		out = append(out, model.TrailerDelimiter)
		out = append(out, req.Trailer...)
	}
	return out
}
