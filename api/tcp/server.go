package tcp

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/3dev/thalesSimulator/model"
)

// Dispatcher turns a request payload into response payloads, written in
// order. A nil result means "send nothing" for that frame. Router implements it; the
// interface lets server tests run without the service layer.
type Dispatcher interface {
	Dispatch(ctx context.Context, payload []byte) [][]byte
}

// Server is the HSM host command TCP listener.
//
// Each connection gets its own goroutine; frames on one connection are handled
// one at a time. At most maxConns connections are served at once.
type Server struct {
	addr        string
	maxConns    int
	idleTimeout time.Duration
	dispatcher  Dispatcher

	// mu guards listener and conns, which are shared by Serve, the connection
	// goroutines and the shutdown goroutine.
	mu       sync.Mutex
	listener net.Listener
	conns    map[net.Conn]struct{} // open connections, closed on shutdown
	closing  bool                  // set by closeAll; later connections are refused
	wg       sync.WaitGroup        // counts running connection goroutines

	// Traffic on the host port, reported by the network information command.
	bytesIn, bytesOut, framesIn, framesOut atomic.Uint64
}

// NewServer creates a server; maxConns limits concurrent host connections.
// idleTimeout closes a connection that sends no frame for that long; 0
// disables it. The server does not listen until Listen or Serve is called.
func NewServer(addr string, maxConns int, idleTimeout time.Duration, d Dispatcher) *Server {
	return &Server{addr: addr, maxConns: maxConns, idleTimeout: idleTimeout, dispatcher: d, conns: map[net.Conn]struct{}{}}
}

// Addr returns the bound listener address once Listen (or Serve) has bound
// it, or nil before that. Useful with ":0" to learn the chosen port.
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return nil
	}
	return s.listener.Addr()
}

// Listen binds the listener. Calling it before Serve lets the caller detect
// bind errors (and read Addr) before starting the accept loop.
func (s *Server) Listen() error {
	l, err := net.Listen("tcp", s.addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", s.addr, err)
	}
	s.mu.Lock()
	s.listener = l
	s.mu.Unlock()
	return nil
}

// Serve accepts connections until ctx is cancelled, then closes all
// connections and waits for their goroutines to finish.
// It returns nil on shutdown and an error only if binding or Accept fails.
func (s *Server) Serve(ctx context.Context) error {
	if s.Addr() == nil {
		if err := s.Listen(); err != nil {
			return err
		}
	}
	slog.InfoContext(ctx, "HSM simulator listening", "addr", s.Addr().String(), "max_connections", s.maxConns)
	// Accept blocks and ignores ctx, so shutdown closes the listener (which
	// unblocks Accept with net.ErrClosed) and every open connection (which
	// unblocks their reads). Without closing the connections, wg.Wait below
	// would hang until each host disconnected or hit the idle timeout.
	go func() {
		<-ctx.Done()
		s.closeAll()
	}()
	// sem is a counting semaphore: a slot is taken per served connection and
	// released when its goroutine ends.
	sem := make(chan struct{}, s.maxConns)
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				s.wg.Wait()
				return nil
			}
			// An unexpected accept failure (e.g. out of file descriptors)
			// still ends the server, so shut down the live connections too
			// instead of leaking their goroutines.
			s.closeAll()
			s.wg.Wait()
			return fmt.Errorf("accept: %w", err)
		}
		// Over the limit the connection is accepted and closed at once rather
		// than left in the kernel backlog, so the host sees a prompt failure
		// and can retry or use another connection.
		select {
		case sem <- struct{}{}:
		default:
			slog.WarnContext(ctx, "connection rejected: maximum connections reached", "remote", conn.RemoteAddr().String())
			_ = conn.Close()
			continue
		}
		// Shutdown may have run between Accept returning and this point; its
		// sweep of s.conns would have missed this connection, and nothing
		// would ever close it. track refuses it in that case.
		if !s.track(conn, true) {
			_ = conn.Close()
			<-sem
			continue // the next Accept fails with net.ErrClosed
		}
		s.wg.Add(1)
		go func() {
			defer func() {
				s.track(conn, false)
				<-sem
				s.wg.Done()
			}()
			s.handleConn(ctx, conn)
		}()
	}
}

// track adds c to, or removes it from, the set of connections closeAll
// closes. Adding reports false once shutdown has begun; the caller must then
// close c itself.
func (s *Server) track(c net.Conn, add bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !add {
		delete(s.conns, c)
		return true
	}
	if s.closing {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

// closeAll closes the listener and all tracked connections. Called once, on
// shutdown.
func (s *Server) closeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Set under the same lock track uses, so every connection is either in
	// the map swept below or refused by track afterwards.
	s.closing = true
	if s.listener != nil {
		_ = s.listener.Close()
	}
	for c := range s.conns {
		_ = c.Close()
	}
}

// handleConn processes frames sequentially so responses keep request order.
//
// The host protocol has no request ID: a host matches each response to its
// request by order (the echoed header helps, but is optional). Handling frames
// concurrently on one connection could reorder responses, so hosts that want
// parallelism open more connections instead.
//
// Any read or write error ends the connection, including an oversized frame,
// since the stream can no longer be trusted to be on a frame boundary.
func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	remote := conn.RemoteAddr().String()
	slog.DebugContext(ctx, "host connected", "remote", remote)
	defer func() {
		_ = conn.Close()
		slog.DebugContext(ctx, "host disconnected", "remote", remote)
	}()
	r := bufio.NewReader(conn)
	for {
		// The deadline is renewed before every frame, so it limits idle time
		// between frames, not the life of the connection. It frees semaphore
		// slots held by hosts that vanished without closing the socket.
		if s.idleTimeout > 0 {
			_ = conn.SetReadDeadline(time.Now().Add(s.idleTimeout))
		}
		payload, err := ReadFrame(r)
		if err == nil {
			s.framesIn.Add(1)
			s.bytesIn.Add(uint64(len(payload) + 2))
		}
		if err != nil {
			// EOF is a normal host disconnect and errors during shutdown are
			// expected, so only other errors are logged.
			if !errors.Is(err, io.EOF) && ctx.Err() == nil {
				slog.WarnContext(ctx, "closing connection", "remote", remote, "error", err)
			}
			return
		}
		// A malformed frame gets no reply (nil): the loop just reads on.
		for _, out := range s.dispatcher.Dispatch(ctx, payload) {
			if err := WriteFrame(conn, out); err != nil {
				slog.WarnContext(ctx, "write response", "remote", remote, "error", err)
				return
			}
			s.framesOut.Add(1)
			s.bytesOut.Add(uint64(len(out) + 2))
		}
	}
}

// Connections lists the open host connections, ordered by remote address,
// for the network information command.
func (s *Server) Connections() []model.Connection {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.Connection, 0, len(s.conns))
	for c := range s.conns {
		local, _ := netip.ParseAddrPort(c.LocalAddr().String())
		remote, _ := netip.ParseAddrPort(c.RemoteAddr().String())
		out = append(out, model.Connection{LocalPort: local.Port(), Remote: remote})
	}
	slices.SortFunc(out, func(a, b model.Connection) int { return a.Remote.Compare(b.Remote) })
	return out
}

// Traffic returns the bytes and frames carried since the server started.
// A frame's bytes include its 2-byte length prefix.
func (s *Server) Traffic() model.Traffic {
	return model.Traffic{
		BytesSent: s.bytesOut.Load(), BytesReceived: s.bytesIn.Load(),
		FramesSent: s.framesOut.Load(), FramesReceived: s.framesIn.Load(),
	}
}
