package transport

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// startRealityEchoDest starts a plain TCP echo server used as the REALITY `dest`, so unauthenticated
// (non-REALITY) clients are camouflage-forwarded to it and see their bytes echoed back.
func startRealityEchoDest(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

func testRealityKey(t *testing.T) string {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(k.Bytes())
}

// faultyListener injects a scripted sequence of Accept errors before delegating to the real listener.
type faultyListener struct {
	net.Listener
	mu     sync.Mutex
	errs   []error
	calls  atomic.Int32
	failed atomic.Int32
}

func (l *faultyListener) Accept() (net.Conn, error) {
	l.calls.Add(1)
	l.mu.Lock()
	if len(l.errs) > 0 {
		err := l.errs[0]
		l.errs = l.errs[1:]
		l.mu.Unlock()
		l.failed.Add(1)
		return nil, err
	}
	l.mu.Unlock()
	return l.Listener.Accept()
}

func buildTestReality(t *testing.T, inner net.Listener, timeout time.Duration, maxPending int) net.Listener {
	t.Helper()
	rln, err := BuildRealityListener(inner, RealityOptions{
		Dest:                 startRealityEchoDest(t),
		PrivateKey:           testRealityKey(t),
		ServerNames:          []string{"example.com"},
		HandshakeTimeout:     timeout,
		MaxPendingHandshakes: maxPending,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rln.Close() })
	// Drain the listener like the server's acceptLoop would (fallback conns never reach Accept).
	go func() {
		for {
			c, err := rln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return rln
}

// expectEcho sends a non-TLS probe and expects REALITY to camouflage-forward it to the echo dest.
func expectEcho(t *testing.T, c net.Conn, msg string, within time.Duration) {
	t.Helper()
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatalf("write probe: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(within))
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("expected fallback echo of %q: %v", msg, err)
	}
	if string(buf) != msg {
		t.Fatalf("echo = %q, want %q", buf, msg)
	}
	_ = c.SetReadDeadline(time.Time{})
}

func TestIsTemporaryAcceptError(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{nil, false},
		{net.ErrClosed, false},
		{&net.OpError{Op: "accept", Err: net.ErrClosed}, false},
		{errors.New("boom"), false},
		{&net.OpError{Op: "accept", Err: os.NewSyscallError("accept4", syscall.EMFILE)}, true},
		{&net.OpError{Op: "accept", Err: os.NewSyscallError("accept4", syscall.ENFILE)}, true},
		{&net.OpError{Op: "accept", Err: os.NewSyscallError("accept4", syscall.ECONNABORTED)}, true},
		{fmt.Errorf("wrapped: %w", syscall.ENOBUFS), true},
		{os.ErrDeadlineExceeded, true},
		{errors.New("accept tcp: too many open files"), true},
	}
	for _, tc := range cases {
		if got := IsTemporaryAcceptError(tc.err); got != tc.want {
			t.Errorf("IsTemporaryAcceptError(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

// Regression (#2): a transient EMFILE from the inner listener used to permanently close the
// xtls/reality accept channel. The guard must absorb it and keep the listener serving.
func TestRealityListenerSurvivesTemporaryAcceptErrors(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	emfile := &net.OpError{Op: "accept", Net: "tcp", Err: os.NewSyscallError("accept4", syscall.EMFILE)}
	fl := &faultyListener{Listener: raw, errs: []error{emfile, emfile, emfile}}
	buildTestReality(t, fl, 5*time.Second, 0)

	for i := 0; i < 2; i++ {
		c, err := net.Dial("tcp", raw.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		expectEcho(t, c, fmt.Sprintf("probe-%d\n", i), 5*time.Second)
		_ = c.Close()
	}
	if got := fl.failed.Load(); got != 3 {
		t.Fatalf("expected all 3 injected errors to be consumed, got %d", got)
	}
}

// Permanent inner errors must surface from Accept (not hang or busy-loop).
func TestRealityListenerPermanentAcceptErrorSurfaces(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	perm := errors.New("permanent listener failure")
	fl := &faultyListener{Listener: raw, errs: []error{perm}}
	rln, err := BuildRealityListener(fl, RealityOptions{
		Dest:        startRealityEchoDest(t),
		PrivateKey:  testRealityKey(t),
		ServerNames: []string{"example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rln.Close()
	done := make(chan error, 1)
	go func() {
		_, err := rln.Accept()
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, perm) {
			t.Fatalf("Accept err = %v, want %v", err, perm)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Accept did not return on permanent inner error")
	}
}

// Regression (#3): a client that connects and never sends a ClientHello must be dropped once the
// handshake deadline expires instead of pinning an fd + goroutines forever.
func TestRealityHandshakeTimeoutClosesSilentConn(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	buildTestReality(t, raw, 300*time.Millisecond, 0)

	c, err := net.Dial("tcp", raw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
	start := time.Now()
	_, err = c.Read(make([]byte, 1))
	if err == nil {
		t.Fatal("expected server to close silent handshake conn")
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("server never closed silent conn (client read timed out after %v)", time.Since(start))
	}
}

// Camouflage fallback forwarding to `dest` must not be cut by the handshake deadline: active
// probers have to see a normally behaving website.
func TestRealityFallbackOutlivesHandshakeTimeout(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	timeout := 300 * time.Millisecond
	buildTestReality(t, raw, timeout, 0)

	c, err := net.Dial("tcp", raw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	expectEcho(t, c, "GET / HTTP/1.1\r\n\r\n", 3*time.Second)
	time.Sleep(timeout + 1500*time.Millisecond) // past both the deadline and the backstop timer
	expectEcho(t, c, "still-alive\n", 3*time.Second)
}

// Regression (#3): concurrent pending handshakes are capped; excess clients wait in the backlog
// until a slot frees up.
func TestRealityPendingHandshakeCap(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	buildTestReality(t, raw, 10*time.Second, 1)

	a, err := net.Dial("tcp", raw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	time.Sleep(100 * time.Millisecond) // let the silent conn occupy the only slot

	b, err := net.Dial("tcp", raw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, err := b.Write([]byte("queued\n")); err != nil {
		t.Fatal(err)
	}
	_ = b.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, err := b.Read(make([]byte, 16)); err == nil {
		t.Fatalf("second conn was served (%d bytes) while the handshake slot was occupied", n)
	}

	_ = a.Close() // frees the slot (server sees EOF on ClientHello read)
	_ = b.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, len("queued\n"))
	if _, err := io.ReadFull(b, buf); err != nil || string(buf) != "queued\n" {
		t.Fatalf("queued conn not served after slot freed: %q err=%v", buf, err)
	}
}

type stubNetConnWrapper struct {
	net.Conn
	inner net.Conn
}

func (s *stubNetConnWrapper) NetConn() net.Conn { return s.inner }

type chanListener struct {
	ch chan net.Conn
}

func (l *chanListener) Accept() (net.Conn, error) {
	c, ok := <-l.ch
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}
func (l *chanListener) Close() error   { return nil }
func (l *chanListener) Addr() net.Addr { return &net.TCPAddr{} }

// Completed handshakes must release their slot and clear the handshake deadline; handshakes that
// completed only after expiry must be dropped rather than handed to the protocol handler.
func TestRealityListenerHandoff(t *testing.T) {
	g := newRealityGuardListener(&chanListener{}, time.Second, 4)
	newHC := func(timeout time.Duration) (*realityHandshakeConn, net.Conn) {
		g.sem <- struct{}{}
		s, c := net.Pipe()
		t.Cleanup(func() { _ = s.Close(); _ = c.Close() })
		return newRealityHandshakeConn(s, timeout, g.releaseSlot), c
	}

	expired, _ := newHC(10 * time.Millisecond)
	live, peer := newHC(500 * time.Millisecond)
	time.Sleep(1100 * time.Millisecond) // expired's backstop (timeout+1s) fires; live's has not yet
	if !expired.settled.Load() {
		t.Fatal("expired handshake conn was not settled by backstop timer")
	}

	ch := make(chan net.Conn, 2)
	ch <- &stubNetConnWrapper{Conn: expired, inner: expired}
	ch <- &stubNetConnWrapper{Conn: live, inner: live}
	rl := &realityListener{Listener: &chanListener{ch: ch}}
	got, err := rl.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if got.(*stubNetConnWrapper).inner != live {
		t.Fatal("expired handshake conn was handed off")
	}
	if n := len(g.sem); n != 0 {
		t.Fatalf("handshake slots still held after handoff: %d", n)
	}
	// The 500ms handshake deadline has already passed; handoff must have cleared it.
	go func() { _, _ = peer.Write([]byte("x")) }()
	if _, err := live.Read(make([]byte, 1)); err != nil {
		t.Fatalf("read after handoff failed (deadline not cleared?): %v", err)
	}
	if tc, ok := live.UnwrapTCP(); ok || tc != nil {
		t.Fatal("UnwrapTCP on a non-TCP conn must report false")
	}
}
