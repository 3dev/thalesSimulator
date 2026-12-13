// Package tcp is the inbound adapter: it accepts host connections, frames
// HSM host command TCP messages and dispatches commands to the service layer.
//
// On the wire each message is a 2-byte big-endian length followed by the
// payload. There is no STX/ETX, and several frames may arrive in one TCP
// segment, so the length prefix is the only message boundary.
package tcp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// MaxFrameSize is the HSM input buffer size per connection (32 KB).
// The 2-byte prefix could announce up to 64 KB, but a larger frame cannot fit
// the real device's buffer, so it is never a valid command.
const MaxFrameSize = 32 * 1024

// ErrFrameTooLarge is returned when a frame exceeds MaxFrameSize.
var ErrFrameTooLarge = errors.New("frame exceeds 32 KB")

// ReadFrame reads one message: a 2-byte big-endian length followed by that many bytes.
//
// Any error is fatal for the connection. In particular an oversized length
// returns ErrFrameTooLarge without reading the body: skipping the body could
// not be trusted to land on the next frame boundary, so the stream is
// considered out of sync and the caller closes the connection.
func ReadFrame(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n > MaxFrameSize {
		return nil, ErrFrameTooLarge
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, fmt.Errorf("read frame body: %w", err)
	}
	return buf, nil
}

// WriteFrame writes payload prefixed with its 2-byte big-endian length.
// The prefix and payload go out in a single Write so a frame is never split
// across writes by this function.
func WriteFrame(w io.Writer, payload []byte) error {
	// The limit here is what the 2-byte prefix can encode, not MaxFrameSize:
	// MaxFrameSize only bounds what the simulator accepts from hosts.
	if len(payload) > 0xFFFF {
		return ErrFrameTooLarge
	}
	buf := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(buf, uint16(len(payload)))
	copy(buf[2:], payload)
	if _, err := w.Write(buf); err != nil {
		return fmt.Errorf("write frame: %w", err)
	}
	return nil
}
