package tcp

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/3dev/thalesSimulator/model"
)

func TestParseRequest(t *testing.T) {
	tests := []struct {
		name      string
		payload   string
		headerLen int
		code      string
		body      string
		trailer   string
		has       bool
		err       bool
	}{
		{"plain", "1234NC", 4, "NC", "", "", false, false},
		{"body", "HDR1KA0123", 4, "KA", "0123", "", false, false},
		{"trailer", "1234MAabc\x19TRAIL", 4, "MA", "abc", "TRAIL", true, false},
		{"empty trailer", "1234MAabc\x19", 4, "MA", "abc", "", true, false},
		{"binary not trailer", "1234MKab\x19\x01\x02", 4, "MK", "ab\x19\x01\x02", "", false, false},
		{"no header", "NC", 0, "NC", "", "", false, false},
		{"short", "12N", 4, "", "", "", false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req, err := ParseRequest([]byte(tc.payload), tc.headerLen)
			if tc.err {
				assert.ErrorIs(t, err, ErrShortMessage)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.code, req.Code)
			assert.Equal(t, tc.body, string(req.Body))
			assert.Equal(t, tc.trailer, string(req.Trailer))
			assert.Equal(t, tc.has, req.HasTrailer)
		})
	}
}

func TestBuildResponse(t *testing.T) {
	req := model.Request{Header: []byte("1234"), Code: "NC", Trailer: []byte("T"), HasTrailer: true}
	tests := []struct {
		name string
		resp model.Response
		want string
	}{
		{"ok with trailer", model.Response{ErrorCode: "00", Data: []byte("DATA")}, "1234ND00DATA\x19T"},
		{"error drops data and trailer", model.Response{ErrorCode: "15", Data: []byte("DATA")}, "1234ND15"},
		{"warning keeps trailer", model.Response{ErrorCode: "02", Warning: true}, "1234ND02\x19T"},
		{"advisory data keeps trailer", model.Response{ErrorCode: "01", Data: []byte("K"), ForceData: true}, "1234ND01K\x19T"},
		{"02 error drops trailer", model.Response{ErrorCode: "02"}, "1234ND02"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, string(BuildResponse(req, tc.resp)))
		})
	}
}
