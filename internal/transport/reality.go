package transport

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xmg665/xoga/internal/logger"
	"github.com/xtls/reality"
)

const (
	// DefaultRealityHandshakeTimeout bounds how long an accepted TCP connection may stay in the
	// REALITY handshake phase (ClientHello read, Dest dial, TLS 1.3 handshake) before it is closed.
	DefaultRealityHandshakeTimeout = 10 * time.Second
	// DefaultRealityMaxPendingHandshakes caps concurrently in-flight REALITY handshakes. When the cap
	// is reached the listener stops calling accept(2) so excess clients wait in the kernel backlog.
	DefaultRealityMaxPendingHandshakes = 1024

	acceptBackoffMin = 5 * time.Millisecond
	acceptBackoffMax = time.Second
)

// RealityOptions configures a server-side REALITY TLS 1.3 camouflage listener.
type RealityOptions struct {
	Dest        string
	PrivateKey  string
	ShortIDs    []string
	ServerNames []string
	FallbackSNI string

	// HandshakeTimeout bounds the REALITY handshake phase; <= 0 uses DefaultRealityHandshakeTimeout.
	HandshakeTimeout time.Duration
	// MaxPendingHandshakes caps concurrent in-flight handshakes; <= 0 uses DefaultRealityMaxPendingHandshakes.
	MaxPendingHandshakes int
}

// BuildRealityListener wraps `inner` with official `github.com/xtls/reality.NewListener`,
// providing genuine TLS 1.3 certificate-less handshake & active-probing forward camouflage.
//
// `reality.NewListener` permanently closes its accept channel on the first inner Accept error
// (even a transient EMFILE), and runs handshakes with no deadline. To keep the listener alive and
// bounded, `inner` is first wrapped in a guard that retries temporary accept errors with backoff,
// arms a handshake deadline on every accepted conn and caps concurrent pending handshakes; the
// returned listener clears that deadline once a handshake completes.
func BuildRealityListener(inner net.Listener, opts RealityOptions) (net.Listener, error) {
	privBytes, err := decodeRealityPrivateKey(opts.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("invalid REALITY X25519 private_key: %w", err)
	}
	privKey, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		return nil, fmt.Errorf("construct X25519 private key: %w", err)
	}

	sniList := opts.ServerNames
	if len(sniList) == 0 && opts.FallbackSNI != "" {
		for _, s := range strings.Split(opts.FallbackSNI, ",") {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				sniList = append(sniList, trimmed)
			}
		}
	}
	dest := strings.TrimSpace(opts.Dest)
	if dest == "" {
		if len(sniList) > 0 {
			cand := strings.TrimSpace(sniList[0])
			if _, _, err := net.SplitHostPort(cand); err == nil {
				dest = cand
			} else {
				dest = net.JoinHostPort(strings.Trim(cand, "[]"), "443")
			}
		} else {
			dest = "www.apple.com:443"
		}
	} else if _, _, splitErr := net.SplitHostPort(dest); splitErr != nil {
		dest = net.JoinHostPort(strings.Trim(dest, "[]"), "443")
	}

	serverNames := make(map[string]bool, max(len(sniList), 1))
	for _, s := range sniList {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			serverNames[trimmed] = true
		}
	}
	if len(serverNames) == 0 {
		host, _, err := net.SplitHostPort(dest)
		if err != nil || host == "" {
			host = "www.apple.com"
		}
		serverNames[host] = true
	}

	shortIDs := make(map[[8]byte]bool, max(len(opts.ShortIDs), 1))
	if len(opts.ShortIDs) == 0 {
		shortIDs[[8]byte{}] = true
	} else {
		for _, rawSID := range opts.ShortIDs {
			sid, err := parseShortIDHex(rawSID)
			if err != nil {
				return nil, err
			}
			shortIDs[sid] = true
		}
	}

	dialer := &net.Dialer{
		Timeout:   8 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	rcfg := &reality.Config{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, address)
		},
		Type:        "tcp",
		Dest:        dest,
		Xver:        0,
		ServerNames: serverNames,
		PrivateKey:  privKey,
		ShortIds:    shortIDs,
		MaxTimeDiff: 2 * time.Minute,
	}

	guard := newRealityGuardListener(inner, opts.HandshakeTimeout, opts.MaxPendingHandshakes)
	return &realityListener{Listener: reality.NewListener(guard, rcfg)}, nil
}

// IsTemporaryAcceptError reports whether an Accept error is transient (fd exhaustion, aborted
// connection, timeouts, ...) so the accept loop should back off and retry instead of exiting.
func IsTemporaryAcceptError(err error) bool {
	if err == nil || errors.Is(err, net.ErrClosed) {
		return false
	}
	for _, errno := range []syscall.Errno{
		syscall.EMFILE, syscall.ENFILE, syscall.ECONNABORTED, syscall.ECONNRESET,
		syscall.ENOBUFS, syscall.ENOMEM, syscall.EINTR, syscall.EAGAIN,
	} {
		if errors.Is(err, errno) {
			return true
		}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	var te interface{ Temporary() bool }
	if errors.As(err, &te) && te.Temporary() {
		return true
	}
	return strings.Contains(err.Error(), "too many open files")
}

// realityGuardListener sits between the raw TCP listener and `reality.NewListener`. Its Accept
// never surfaces temporary errors (they would permanently kill the REALITY listener), limits the
// number of handshakes in flight and arms a per-connection handshake deadline.
type realityGuardListener struct {
	net.Listener
	timeout   time.Duration
	sem       chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

func newRealityGuardListener(inner net.Listener, timeout time.Duration, maxPending int) *realityGuardListener {
	if timeout <= 0 {
		timeout = DefaultRealityHandshakeTimeout
	}
	if maxPending <= 0 {
		maxPending = DefaultRealityMaxPendingHandshakes
	}
	return &realityGuardListener{
		Listener: inner,
		timeout:  timeout,
		sem:      make(chan struct{}, maxPending),
		done:     make(chan struct{}),
	}
}

func (l *realityGuardListener) Accept() (net.Conn, error) {
	// Acquire a handshake slot before accept(2): when saturated, new clients queue in the kernel backlog.
	select {
	case l.sem <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	var backoff time.Duration
	for {
		c, err := l.Listener.Accept()
		if err == nil {
			return newRealityHandshakeConn(c, l.timeout, l.releaseSlot), nil
		}
		if l.isClosed() {
			l.releaseSlot()
			return nil, net.ErrClosed
		}
		if !IsTemporaryAcceptError(err) {
			l.releaseSlot()
			if !errors.Is(err, net.ErrClosed) {
				logger.Errorf("REALITY listener %s: permanent accept error, stopping: %v", l.Addr(), err)
			}
			return nil, err
		}
		if backoff == 0 {
			backoff = acceptBackoffMin
		} else if backoff *= 2; backoff > acceptBackoffMax {
			backoff = acceptBackoffMax
		}
		logger.Warnf("REALITY listener %s: temporary accept error: %v; retrying in %v", l.Addr(), err, backoff)
		t := time.NewTimer(backoff)
		select {
		case <-t.C:
		case <-l.done:
			t.Stop()
			l.releaseSlot()
			return nil, net.ErrClosed
		}
	}
}

func (l *realityGuardListener) releaseSlot() { <-l.sem }

func (l *realityGuardListener) isClosed() bool {
	select {
	case <-l.done:
		return true
	default:
		return false
	}
}

func (l *realityGuardListener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return l.Listener.Close()
}

// realityHandshakeConn wraps a raw accepted conn for the duration of the REALITY handshake. It
// holds a pending-handshake slot and a deadline until it is "settled": handed off to the server
// after a successful handshake, switched to REALITY's camouflage fallback forwarding, closed, or
// expired. It stays in the data path afterwards, so it transparently exposes the wrapped conn for
// TCP tuning, half-close and splice(2) unwrapping.
type realityHandshakeConn struct {
	net.Conn
	settled atomic.Bool
	release func()
	timer   *time.Timer
}

func newRealityHandshakeConn(c net.Conn, timeout time.Duration, release func()) *realityHandshakeConn {
	hc := &realityHandshakeConn{Conn: c, release: release}
	_ = c.SetDeadline(time.Now().Add(timeout))
	// Backstop: the deadline unblocks I/O, but the handshake goroutine may be blocked elsewhere
	// (e.g. waiting for the Dest dial); forcibly close and free the slot shortly after expiry.
	hc.timer = time.AfterFunc(timeout+time.Second, func() {
		if hc.settled.CompareAndSwap(false, true) {
			hc.release()
			_ = hc.Conn.Close()
		}
	})
	return hc
}

// settle releases the handshake slot exactly once; it returns false if already settled.
func (c *realityHandshakeConn) settle() bool {
	if !c.settled.CompareAndSwap(false, true) {
		return false
	}
	c.timer.Stop()
	c.release()
	return true
}

// handoff marks a successful handshake: frees the slot and clears the handshake deadline (the
// protocol handler installs its own deadlines). Returns false if the conn already expired/closed.
func (c *realityHandshakeConn) handoff() bool {
	if !c.settle() {
		return false
	}
	_ = c.Conn.SetDeadline(time.Time{})
	return true
}

func (c *realityHandshakeConn) Close() error {
	c.settle()
	return c.Conn.Close()
}

// ReadFrom is only reached when REALITY switches an unauthenticated client to bidirectional
// camouflage forwarding (`io.Copy(underlying, target)`); the handshake path writes through Write.
// Such probes must look like the real Dest site, so the handshake deadline is lifted for them.
func (c *realityHandshakeConn) ReadFrom(r io.Reader) (int64, error) {
	if c.settle() {
		_ = c.Conn.SetDeadline(time.Time{})
	}
	return io.Copy(c.Conn, r)
}

func (c *realityHandshakeConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("half-close unsupported")
}

func (c *realityHandshakeConn) CanHalfCloseWrite() bool {
	if hc, ok := c.Conn.(interface{ CanHalfCloseWrite() bool }); ok {
		return hc.CanHalfCloseWrite()
	}
	_, ok := c.Conn.(interface{ CloseWrite() error })
	return ok
}

// NetConn exposes the wrapped connection (TuneTCP, Vision direct-copy unwrapping).
func (c *realityHandshakeConn) NetConn() net.Conn { return c.Conn }

// RawWriteConn marks this wrapper as a transparent write pass-through.
func (c *realityHandshakeConn) RawWriteConn() net.Conn { return c.Conn }

// UnwrapTCP exposes the raw *net.TCPConn for splice(2) once the handshake has settled.
func (c *realityHandshakeConn) UnwrapTCP() (*net.TCPConn, bool) {
	if !c.settled.Load() {
		return nil, false
	}
	if tc, ok := c.Conn.(*net.TCPConn); ok {
		return tc, true
	}
	if u, ok := c.Conn.(interface{ UnwrapTCP() (*net.TCPConn, bool) }); ok {
		return u.UnwrapTCP()
	}
	return nil, false
}

// realityListener wraps the `reality.NewListener` result and settles each completed handshake.
type realityListener struct {
	net.Listener
}

func (l *realityListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if nc, ok := c.(interface{ NetConn() net.Conn }); ok {
			if hc, ok := nc.NetConn().(*realityHandshakeConn); ok && !hc.handoff() {
				// Handshake finished just as its deadline expired; the conn is already closed.
				_ = c.Close()
				continue
			}
		}
		return c, nil
	}
}

func decodeRealityPrivateKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty private key")
	}
	trimmed := strings.TrimRight(s, "=")
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.StdEncoding,
	} {
		target := trimmed
		if enc == base64.URLEncoding || enc == base64.StdEncoding {
			target = s
		}
		if b, err := enc.DecodeString(target); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	return nil, fmt.Errorf("expected 32-byte X25519 key (base64url/base64/hex)")
}

func parseShortIDHex(s string) ([8]byte, error) {
	var out [8]byte
	s = strings.TrimSpace(strings.TrimPrefix(s, "0x"))
	if s == "" {
		return out, nil
	}
	if len(s) > 16 {
		return out, fmt.Errorf("short_id %q exceeds 16 hex chars", s)
	}
	if len(s)%2 == 1 {
		return out, fmt.Errorf("short_id %q must have an even number of hex characters", s)
	}
	decoded, err := hex.DecodeString(s)
	if err != nil {
		return out, fmt.Errorf("invalid hex short_id %q: %w", s, err)
	}
	copy(out[:], decoded)
	return out, nil
}
