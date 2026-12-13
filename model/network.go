package model

import "net/netip"

// Connection is one open host connection, as reported by NI.
type Connection struct {
	LocalPort uint16
	Remote    netip.AddrPort
}

// Traffic counts the bytes and frames the host port has carried.
type Traffic struct {
	BytesSent, BytesReceived   uint64
	FramesSent, FramesReceived uint64
}
