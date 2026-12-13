package tcp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/3dev/thalesSimulator/model"
)

// echoDispatcher answers every payload with "R:" + payload; "drop" gets no
// answer and "twice" gets two.
type echoDispatcher struct{}

func (echoDispatcher) Dispatch(_ context.Context, p []byte) [][]byte {
	switch string(p) {
	case "drop":
		return nil
	case "twice":
		return [][]byte{[]byte("R:1"), []byte("R:2")}
	}
	return [][]byte{append([]byte("R:"), p...)}
}

func startServer(t *testing.T, maxConns int, idle time.Duration) (*Server, context.CancelFunc, *sync.WaitGroup) {
	t.Helper()
	s := NewServer("127.0.0.1:0", maxConns, idle, echoDispatcher{})
	require.Nil(t, s.Addr())
	require.NoError(t, s.Listen())
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		assert.NoError(t, s.Serve(ctx))
	}()
	return s, cancel, &wg
}

func TestServerMultipleFramesInOneWrite(t *testing.T) {
	s, cancel, wg := startServer(t, 4, time.Second)
	defer func() { cancel(); wg.Wait() }()

	conn, err := net.Dial("tcp", s.Addr().String())
	require.NoError(t, err)
	defer conn.Close()

	// Four frames in one TCP send; "drop" gets no answer and "twice" two.
	batch := []byte{0, 3, 'o', 'n', 'e', 0, 4, 'd', 'r', 'o', 'p', 0, 5, 't', 'w', 'i', 'c', 'e', 0, 3, 't', 'w', 'o'}
	_, err = conn.Write(batch)
	require.NoError(t, err)
	for _, want := range []string{"R:one", "R:1", "R:2", "R:two"} {
		got, err := ReadFrame(conn)
		require.NoError(t, err)
		assert.Equal(t, want, string(got))
	}
}

func TestServerRejectsBeyondMaxConnections(t *testing.T) {
	s, cancel, wg := startServer(t, 1, time.Second)
	defer func() { cancel(); wg.Wait() }()

	c1, err := net.Dial("tcp", s.Addr().String())
	require.NoError(t, err)
	defer c1.Close()
	require.NoError(t, WriteFrame(c1, []byte("a")))
	_, err = ReadFrame(c1)
	require.NoError(t, err)

	c2, err := net.Dial("tcp", s.Addr().String())
	require.NoError(t, err)
	defer c2.Close()
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	_ = WriteFrame(c2, []byte("b"))
	_, err = ReadFrame(c2)
	assert.Error(t, err, "second connection should be closed by the server")
}

func TestServerClosesOversizedFrameAndIdle(t *testing.T) {
	s, cancel, wg := startServer(t, 2, 200*time.Millisecond)
	defer func() { cancel(); wg.Wait() }()

	c, err := net.Dial("tcp", s.Addr().String())
	require.NoError(t, err)
	defer c.Close()
	_, err = c.Write([]byte{0xFF, 0xFF})
	require.NoError(t, err)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = ReadFrame(c)
	assert.Error(t, err)

	idle, err := net.Dial("tcp", s.Addr().String())
	require.NoError(t, err)
	defer idle.Close()
	_ = idle.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = ReadFrame(idle)
	assert.Error(t, err, "idle connection should time out")
}

func TestServerListenError(t *testing.T) {
	s := NewServer("256.0.0.1:bad", 1, 0, echoDispatcher{})
	assert.Error(t, s.Serve(context.Background()))
}

func TestServerShutdownClosesConnections(t *testing.T) {
	s, cancel, wg := startServer(t, 2, 0)
	c, err := net.Dial("tcp", s.Addr().String())
	require.NoError(t, err)
	defer c.Close()
	require.NoError(t, WriteFrame(c, []byte("x")))
	_, err = ReadFrame(c)
	require.NoError(t, err)
	cancel()
	wg.Wait()
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	_, err = ReadFrame(c)
	assert.Error(t, err)
}

func TestTrackRefusesConnectionsAfterShutdown(t *testing.T) {
	s := NewServer("127.0.0.1:0", 1, 0, echoDispatcher{})
	a, b := net.Pipe()
	defer b.Close()
	s.closeAll()
	assert.False(t, s.track(a, true), "a connection accepted during shutdown must be refused")
	assert.True(t, s.track(a, false))
	assert.Empty(t, s.conns)
}

// failingListener accepts one connection and then fails with a non-shutdown error.
type failingListener struct {
	net.Listener
	once chan net.Conn
}

func (l *failingListener) Accept() (net.Conn, error) {
	if c, ok := <-l.once; ok {
		return c, nil
	}
	return nil, errors.New("too many open files")
}

func (l *failingListener) Close() error { return nil }
func (l *failingListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
}

func TestServeAcceptErrorClosesOpenConnections(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()
	once := make(chan net.Conn, 1)
	s := NewServer("unused", 2, 0, echoDispatcher{})
	s.listener = &failingListener{once: once}

	done := make(chan error, 1)
	go func() { done <- s.Serve(context.Background()) }()
	once <- server
	// Prove the connection is being served before the listener fails.
	go func() { _ = WriteFrame(client, []byte("hi")) }()
	got, err := ReadFrame(client)
	require.NoError(t, err)
	assert.Equal(t, "R:hi", string(got))
	close(once)

	select {
	case err := <-done:
		assert.ErrorContains(t, err, "too many open files")
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return: open connection was not closed")
	}
	_, err = ReadFrame(client)
	assert.Error(t, err, "connection should have been closed")
}

func TestServerReportsConnectionsAndTraffic(t *testing.T) {
	s, cancel, wg := startServer(t, 4, time.Second)
	defer func() { cancel(); wg.Wait() }()
	assert.Empty(t, s.Connections())

	conn, err := net.Dial("tcp", s.Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write([]byte{0, 3, 'o', 'n', 'e'})
	require.NoError(t, err)
	_, err = ReadFrame(conn)
	require.NoError(t, err)

	conns := s.Connections()
	require.Len(t, conns, 1)
	local, err := netip.ParseAddrPort(s.Addr().String())
	require.NoError(t, err)
	assert.Equal(t, local.Port(), conns[0].LocalPort)
	assert.Equal(t, conn.LocalAddr().String(), conns[0].Remote.String())
	// "one" (3 bytes + 2-byte length) in, "R:one" (5 + 2) out.
	assert.Equal(t, model.Traffic{BytesSent: 7, BytesReceived: 5, FramesSent: 1, FramesReceived: 1}, s.Traffic())
}
