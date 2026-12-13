package tcp

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFramingRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	require.NoError(t, WriteFrame(&buf, []byte("1234NC")))
	assert.Equal(t, []byte{0x00, 0x06, '1', '2', '3', '4', 'N', 'C'}, buf.Bytes())
	got, err := ReadFrame(&buf)
	require.NoError(t, err)
	assert.Equal(t, []byte("1234NC"), got)
}

func TestReadFrameErrors(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
		want error
	}{
		{"eof", nil, io.EOF},
		{"too large", []byte{0x80, 0x01}, ErrFrameTooLarge},
		{"truncated", []byte{0x00, 0x05, 'a'}, io.ErrUnexpectedEOF},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ReadFrame(bytes.NewReader(tc.in))
			assert.ErrorIs(t, err, tc.want)
		})
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestWriteFrameErrors(t *testing.T) {
	assert.ErrorIs(t, WriteFrame(io.Discard, make([]byte, 0x10000)), ErrFrameTooLarge)
	assert.Error(t, WriteFrame(failWriter{}, []byte("x")))
}
