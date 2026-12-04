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
	// DefaultRealityFallbackIdleTimeout bounds idle periods during camouflage fallback forwarding
	// while refreshing on active transfers so dead/idle probes cannot leak FDs forever.
	DefaultRealityFallbackIdleTimeout = 30 * time.Second
	// DefaultRealityFallbackDrainTimeout bounds how long a half-open client may stay blocked in Read
	// after Dest closes its write side during camouflage fallback.
	DefaultRealityFallbackDrainTimeout = 5 * time.Second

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
	// FallbackIdleTimeout bounds idle periods during camouflage fallback forwarding; <= 0 uses DefaultRealityFallbackIdleTimeout.
	FallbackIdleTimeout time.Duration
	// FallbackDrainTimeout bounds half-open client drain after Dest EOF/error; <= 0 uses DefaultRealityFallbackDrainTimeout.
	FallbackDrainTimeout time.Duration
	// MaxFallbackConns caps concurrent camouflage fallback relays; <= 0 uses MaxPendingHandshakes*2.
	MaxFallbackConns int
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

	guard := newRealityGuardListener(inner, opts.HandshakeTimeout, opts.MaxPendingHandshakes)
	if opts.FallbackIdleTimeout > 0 {
		guard.fallbackIdleTimeout = opts.FallbackIdleTimeout
	}
	if opts.FallbackDrainTimeout > 0 {
		guard.fallbackDrainTimeout = opts.FallbackDrainTimeout
	}
	if opts.MaxFallbackConns > 0 {
		guard.fallbackSem = make(chan struct{}, opts.MaxFallbackConns)
	}

	dialer := &net.Dialer{
		KeepAlive: 30 * time.Second,
	}

	rcfg := &reality.Config{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if guard.isClosed() {
				return nil, net.ErrClosed
			}
			dialCtx, cancel := context.WithTimeout(ctx, guard.timeout)
			defer cancel()
			stopCancel := context.AfterFunc(guard.doneCtx, cancel)
			defer stopCancel()

			c, err := dialer.DialContext(dialCtx, network, address)
			if err != nil {
				return nil, err
			}
			tc, ok := newRealityTargetConn(c, guard)
			if !ok {
				return nil, net.ErrClosed
			}
			return tc, nil
		},
		Type:                   "tcp",
		Dest:                   dest,
		Xver:                   0,
		ServerNames:            serverNames,
		PrivateKey:             privKey,
		ShortIds:               shortIDs,
		MaxTimeDiff:            2 * time.Minute,
		SessionTicketsDisabled: true,
	}

	return &realityListener{Listener: reality.NewListener(guard, rcfg), guard: guard}, nil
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
// number of handshakes and camouflage-fallback relays in flight, arms per-connection deadlines,
// and closes all non-handed-off connections when the listener shuts down.
type realityGuardListener struct {
	net.Listener
	timeout              time.Duration
	fallbackIdleTimeout  time.Duration
	fallbackDrainTimeout time.Duration
	sem                  chan struct{}
	fallbackSem          chan struct{}
	done                 chan struct{}
	doneCtx              context.Context
	doneCancel           context.CancelFunc
	closeOnce            sync.Once

	mu             sync.Mutex
	closed         bool
	tracked        map[*realityHandshakeConn]struct{}
	trackedTargets map[*realityTargetConn]struct{}
}

func newRealityGuardListener(inner net.Listener, timeout time.Duration, maxPending int) *realityGuardListener {
	if timeout <= 0 {
		timeout = DefaultRealityHandshakeTimeout
	}
	if maxPending <= 0 {
		maxPending = DefaultRealityMaxPendingHandshakes
	}
	doneCtx, doneCancel := context.WithCancel(context.Background())
	return &realityGuardListener{
		Listener:             inner,
		timeout:              timeout,
		fallbackIdleTimeout:  DefaultRealityFallbackIdleTimeout,
		fallbackDrainTimeout: DefaultRealityFallbackDrainTimeout,
		sem:                  make(chan struct{}, maxPending),
		fallbackSem:          make(chan struct{}, maxPending*2),
		done:                 make(chan struct{}),
		doneCtx:              doneCtx,
		doneCancel:           doneCancel,
		tracked:              make(map[*realityHandshakeConn]struct{}),
		trackedTargets:       make(map[*realityTargetConn]struct{}),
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
			hc := newRealityHandshakeConn(c, l.timeout, l.releaseSlot, l)
			if !l.trackConn(hc) {
				_ = hc.Close()
				return nil, net.ErrClosed
			}
			if hc.closed.Load() {
				l.untrackConn(hc)
			}
			return hc, nil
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

func (l *realityGuardListener) trackConn(c *realityHandshakeConn) bool {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return false
	}
	l.tracked[c] = struct{}{}
	l.mu.Unlock()
	return true
}

func (l *realityGuardListener) untrackConn(c *realityHandshakeConn) {
	l.mu.Lock()
	if l.tracked != nil {
		delete(l.tracked, c)
	}
	l.mu.Unlock()
}

func (l *realityGuardListener) untrackForHandoff(c *realityHandshakeConn) bool {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return false
	}
	if l.tracked != nil {
		delete(l.tracked, c)
	}
	l.mu.Unlock()
	return true
}

func (l *realityGuardListener) acquireFallbackSlot() bool {
	if l.isClosed() {
		return false
	}
	select {
	case l.fallbackSem <- struct{}{}:
		if l.isClosed() {
			<-l.fallbackSem
			return false
		}
		return true
	default:
		return false
	}
}

func (l *realityGuardListener) releaseFallbackSlot() { <-l.fallbackSem }

func (l *realityGuardListener) isClosed() bool {
	select {
	case <-l.done:
		return true
	default:
		return false
	}
}

func (l *realityGuardListener) trackTarget(tc *realityTargetConn) bool {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return false
	}
	if l.trackedTargets == nil {
		l.trackedTargets = make(map[*realityTargetConn]struct{})
	}
	l.trackedTargets[tc] = struct{}{}
	l.mu.Unlock()
	return true
}

func (l *realityGuardListener) untrackTarget(tc *realityTargetConn) {
	l.mu.Lock()
	if l.trackedTargets != nil {
		delete(l.trackedTargets, tc)
	}
	l.mu.Unlock()
}

func (l *realityGuardListener) Close() error {
	l.closeOnce.Do(func() {
		close(l.done)
		if l.doneCancel != nil {
			l.doneCancel()
		}
	})
	err := l.Listener.Close()
	l.mu.Lock()
	l.closed = true
	orphans := make([]*realityHandshakeConn, 0, len(l.tracked))
	for hc := range l.tracked {
		orphans = append(orphans, hc)
	}
	l.tracked = nil
	targets := make([]*realityTargetConn, 0, len(l.trackedTargets))
	for tc := range l.trackedTargets {
		targets = append(targets, tc)
	}
	l.trackedTargets = nil
	l.mu.Unlock()
	for _, hc := range orphans {
		_ = hc.Close()
	}
	for _, tc := range targets {
		_ = tc.Close()
	}
	return err
}

// realityTargetConn wraps a dialed camouflage `Dest` socket so pre-ReadFrom stalls expire on
// `guard.timeout` and `guard.Close()` immediately tears down in-flight `Dest` sockets.
type realityTargetConn struct {
	net.Conn
	guard     *realityGuardListener
	closeOnce sync.Once
	closeErr  error
}

func newRealityTargetConn(c net.Conn, guard *realityGuardListener) (*realityTargetConn, bool) {
	tc := &realityTargetConn{Conn: c, guard: guard}
	_ = c.SetDeadline(time.Now().Add(guard.timeout))
	if !guard.trackTarget(tc) {
		_ = c.Close()
		return nil, false
	}
	return tc, true
}

func (tc *realityTargetConn) Close() error {
	tc.closeOnce.Do(func() {
		if tc.guard != nil {
			tc.guard.untrackTarget(tc)
		}
		tc.closeErr = tc.Conn.Close()
	})
	return tc.closeErr
}

func (tc *realityTargetConn) CloseWrite() error {
	if cw, ok := tc.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("half-close unsupported")
}

type connDeadliner interface {
	SetDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

// realityHandshakeConn wraps a raw accepted conn for the duration of the REALITY handshake. It
// holds a pending-handshake slot and a deadline until it is "settled": handed off to the server
// after a successful handshake, switched to REALITY's camouflage fallback forwarding, closed, or
// expired. It stays in the data path afterwards, so it transparently exposes the wrapped conn for
// TCP tuning, half-close and splice(2) unwrapping.
type realityHandshakeConn struct {
	net.Conn
	guard        *realityGuardListener
	settled      atomic.Bool
	closed       atomic.Bool
	fallbackHeld atomic.Bool
	fallbackMode atomic.Int32 // 0=handshake/handed-off, 1=active fallback, 2=dest-EOF draining
	fallbackPeer atomic.Pointer[io.Closer]
	fallbackDL   atomic.Pointer[connDeadliner]
	release      func()
	timer        *time.Timer
}

func newRealityHandshakeConn(c net.Conn, timeout time.Duration, release func(), guards ...*realityGuardListener) *realityHandshakeConn {
	var guard *realityGuardListener
	if len(guards) > 0 {
		guard = guards[0]
	}
	hc := &realityHandshakeConn{Conn: c, guard: guard, release: release}
	_ = c.SetDeadline(time.Now().Add(timeout))
	// Backstop: the deadline unblocks I/O, but the handshake goroutine may be blocked elsewhere
	// (e.g. waiting for the Dest dial); forcibly close and free the slot shortly after expiry.
	hc.timer = time.AfterFunc(timeout+time.Second, func() {
		if hc.settled.CompareAndSwap(false, true) {
			hc.release()
			_ = hc.Close()
		}
	})
	return hc
}

func (c *realityHandshakeConn) untrack() {
	if c.guard != nil {
		c.guard.untrackConn(c)
	}
}

func (c *realityHandshakeConn) idleTimeout() time.Duration {
	if c.guard != nil && c.guard.fallbackIdleTimeout > 0 {
		return c.guard.fallbackIdleTimeout
	}
	return DefaultRealityFallbackIdleTimeout
}

func (c *realityHandshakeConn) drainTimeout() time.Duration {
	if c.guard != nil && c.guard.fallbackDrainTimeout > 0 {
		return c.guard.fallbackDrainTimeout
	}
	return DefaultRealityFallbackDrainTimeout
}

func (c *realityHandshakeConn) refreshFallbackDeadline() {
	dl := time.Now().Add(c.idleTimeout())
	_ = c.Conn.SetDeadline(dl)
	if dlConn := c.fallbackDL.Load(); dlConn != nil {
		_ = (*dlConn).SetDeadline(dl)
	}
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

// handoff marks a successful handshake: frees the slot, removes the conn from orphan tracking,
// and clears the handshake deadline (the protocol handler installs its own deadlines).
// Returns false if the conn already expired/closed or the listener has shut down.
func (c *realityHandshakeConn) handoff() bool {
	if !c.settle() {
		return false
	}
	if c.guard != nil && !c.guard.untrackForHandoff(c) {
		return false
	}
	if c.closed.Load() {
		return false
	}
	_ = c.Conn.SetDeadline(time.Time{})
	return true
}

func (c *realityHandshakeConn) Close() error {
	c.closed.Store(true)
	c.settle()
	c.untrack()
	if c.fallbackHeld.CompareAndSwap(true, false) && c.guard != nil {
		c.guard.releaseFallbackSlot()
	}
	if peer := c.fallbackPeer.Swap(nil); peer != nil {
		_ = (*peer).Close()
	}
	return c.Conn.Close()
}

func (c *realityHandshakeConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 && c.fallbackMode.Load() == 1 && !c.closed.Load() {
		c.refreshFallbackDeadline()
	}
	return n, err
}

type fallbackActivityReader struct {
	r  io.Reader
	hc *realityHandshakeConn
}

func (fr *fallbackActivityReader) Read(p []byte) (int, error) {
	n, err := fr.r.Read(p)
	if n > 0 && !fr.hc.closed.Load() {
		fr.hc.refreshFallbackDeadline()
	}
	return n, err
}

// ReadFrom is only reached when REALITY switches an unauthenticated client to bidirectional
// camouflage forwarding (`io.Copy(underlying, target)`); the handshake path writes through Write.
// Active camouflage transfers refresh a rolling idle deadline, bounded by fallbackSem, and when
// ReadFrom returns (Dest sent FIN/error) a short read deadline unwinds half-open clients promptly.
func (c *realityHandshakeConn) ReadFrom(r io.Reader) (int64, error) {
	c.settle()
	if c.closed.Load() {
		if cl, ok := r.(io.Closer); ok {
			_ = cl.Close()
		}
		return 0, net.ErrClosed
	}
	if c.guard != nil {
		if !c.guard.acquireFallbackSlot() {
			if cl, ok := r.(io.Closer); ok {
				_ = cl.Close()
			}
			_ = c.Close()
			return 0, net.ErrClosed
		}
		c.fallbackHeld.Store(true)
		if c.closed.Load() {
			if c.fallbackHeld.CompareAndSwap(true, false) {
				c.guard.releaseFallbackSlot()
			}
			if cl, ok := r.(io.Closer); ok {
				_ = cl.Close()
			}
			return 0, net.ErrClosed
		}
	}
	if cl, ok := r.(io.Closer); ok {
		c.fallbackPeer.Store(&cl)
		if c.closed.Load() {
			_ = cl.Close()
			return 0, net.ErrClosed
		}
	}
	var targetDL connDeadliner
	if td, ok := r.(connDeadliner); ok {
		targetDL = td
		c.fallbackDL.Store(&td)
	}

	c.fallbackMode.Store(1)
	c.refreshFallbackDeadline()
	defer func() {
		c.fallbackMode.Store(2)
		c.fallbackDL.Store(nil)
		if !c.closed.Load() {
			drainDL := time.Now().Add(c.drainTimeout())
			_ = c.Conn.SetReadDeadline(drainDL)
			if targetDL != nil {
				_ = targetDL.SetWriteDeadline(drainDL)
			}
		}
	}()

	return io.Copy(c.Conn, &fallbackActivityReader{
		r:  r,
		hc: c,
	})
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
	if !c.settled.Load() || c.fallbackMode.Load() != 0 {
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
	guard *realityGuardListener
}

func (l *realityListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if nc, ok := c.(interface{ NetConn() net.Conn }); ok {
			if hc, ok := nc.NetConn().(*realityHandshakeConn); ok && !hc.handoff() {
				// Handshake finished just as its deadline expired or listener closed; conn is closed.
				_ = c.Close()
				continue
			}
		}
		return c, nil
	}
}

func (l *realityListener) Close() error {
	err := l.Listener.Close()
	if l.guard != nil {
		_ = l.guard.Close()
	}
	return err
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
