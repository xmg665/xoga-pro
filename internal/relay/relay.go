package relay

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/xmg665/xoga/internal/bufpool"
	"github.com/xmg665/xoga/internal/limiter"
	"github.com/xmg665/xoga/internal/stats"
)

const spliceChunkSize = 256 * 1024 // 256 KiB kernel splice window for responsive dynamic throttling & live accounting

// PipeBidirectional relays data between clientConn and remoteConn with:
// 1. Linux kernel splice(2) zero-copy fast-path when both ends are raw *net.TCPConn and unthrottled.
// 2. Zero-buffer idle epoll polling on *net.TCPConn (`copyFromRawTCP`) so thousands of idle streams hold 0 B of heap.
// 3. 2 goroutines per stream instead of 3 (download runs inline on caller goroutine, cutting goroutine count & stack RAM by 33%).
func PipeBidirectional(
	clientConn net.Conn,
	remoteConn net.Conn,
	initialClientPayload []byte,
	user *stats.UserEntry,
	nodeLim *limiter.Bucket,
	idleTimeout time.Duration,
	enableZeroCopy bool,
) {
	TuneTCP(clientConn)
	TuneTCP(remoteConn)

	relayCtx, cancelRelay := context.WithCancel(context.Background())
	defer cancelRelay()

	var abortUpload atomic.Bool
	var abortDownload atomic.Bool

	if user != nil {
		if dc := user.DisabledDone(); dc != nil {
			select {
			case <-dc:
				abortUpload.Store(true)
				abortDownload.Store(true)
				cancelRelay()
				_ = clientConn.Close()
				_ = remoteConn.Close()
				return
			default:
				go func() {
					select {
					case <-dc:
						abortUpload.Store(true)
						abortDownload.Store(true)
						cancelRelay()
						_ = clientConn.Close()
						_ = remoteConn.Close()
					case <-relayCtx.Done():
					}
				}()
			}
		}
	}

	if len(initialClientPayload) > 0 {
		n := len(initialClientPayload)
		if user != nil {
			if ul := user.EffectiveLimiter(); ul != nil {
				if err := ul.WaitContext(relayCtx, n); err != nil {
					return
				}
			}
		}
		if nodeLim != nil {
			if err := nodeLim.WaitContext(relayCtx, n); err != nil {
				return
			}
		}
		if user != nil {
			if user.IsDisabled() {
				return
			}
			user.AddUpload(int64(n))
		}
		_ = remoteConn.SetWriteDeadline(time.Now().Add(idleTimeout))
		if _, err := writeFull(remoteConn, initialClientPayload); err != nil {
			return
		}
	}

	uploadDone := make(chan struct{})
	var uploadPeerDone atomic.Bool
	var downloadPeerDone atomic.Bool
	var connClosed atomic.Bool
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())

	// Upload: client -> remote (1 child goroutine)
	go func() {
		defer close(uploadDone)
		upErr := copyOneWay(relayCtx, remoteConn, clientConn, user, nodeLim, true, idleTimeout, enableZeroCopy, &abortUpload, &uploadPeerDone, &lastActive, &connClosed)
		if user != nil && user.IsDisabled() {
			// User was disabled/kicked mid-stream -> immediately sever remoteConn too so download never lingers!
			abortDownload.Store(true)
			cancelRelay()
			_ = remoteConn.Close()
			_ = clientConn.Close()
			return
		}
		if (upErr != nil && !abortUpload.Load()) || connClosed.Load() {
			// Upload died with a hard (non-EOF) error such as client RST, a failed write to remote,
			// or local socket close: the stream is broken, so stop the download promptly instead of
			// letting it linger until the remote closes or the idle timeout fires.
			abortDownload.Store(true)
			cancelRelay()
			_ = remoteConn.SetReadDeadline(time.Now())
			return
		}
		if abortUpload.Load() {
			cancelRelay()
			return
		}
		if !tryHalfCloseWrite(remoteConn) {
			// Outbounds without TCP half-close (e.g. SS/WS) may still be actively sending the HTTP/RPC response!
			// Do NOT abort download at 0ms; bound idle response wait to 15s while letting active downloads finish.
			downloadPeerDone.Store(true)
			_ = remoteConn.SetReadDeadline(time.Now().Add(min(idleTimeout, 15*time.Second)))
		}
	}()

	// Download: remote -> client (inline on current goroutine -> eliminates 1 goroutine + 4-8 KiB stack per connection!)
	downErr := copyOneWay(relayCtx, clientConn, remoteConn, user, nodeLim, false, idleTimeout, enableZeroCopy, &abortDownload, &downloadPeerDone, &lastActive, &connClosed)
	if user != nil && user.IsDisabled() {
		abortUpload.Store(true)
		cancelRelay()
		_ = clientConn.Close()
		_ = remoteConn.Close()
	} else if (downErr != nil && !abortDownload.Load()) || connClosed.Load() {
		// Download failed with a hard error (remote RST, broken write to client, or write stall)
		// or local socket close: skip tryHalfCloseWrite(clientConn) (which can block 5s sending
		// TLS close_notify into a dead stream) and unwind upload immediately instead of lingering 15s!
		abortUpload.Store(true)
		cancelRelay()
		_ = clientConn.SetReadDeadline(time.Now())
	} else if abortDownload.Load() {
		abortUpload.Store(true)
		cancelRelay()
	} else {
		flushResponseHeader(clientConn)
		if !tryHalfCloseWrite(clientConn) {
			// Framing protocols without half-close (VMess, WS, SS, AnyTLS) cannot notify peer via CloseWrite:
			// atomically flag abortUpload BEFORE SetReadDeadline(now) so the upload loop can never clobber it back to +idleTimeout!
			abortUpload.Store(true)
			cancelRelay()
			_ = clientConn.SetReadDeadline(time.Now())
		} else {
			// Bound half-closed client linger to at most 15s once remote has already closed.
			uploadPeerDone.Store(true)
			_ = clientConn.SetReadDeadline(time.Now().Add(min(idleTimeout, 15*time.Second)))
		}
	}

	<-uploadDone
}

func isNetTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func effectiveIdle(idleTimeout time.Duration, peerDone *atomic.Bool) time.Duration {
	if peerDone != nil && peerDone.Load() {
		return min(idleTimeout, 15*time.Second)
	}
	return idleTimeout
}

func isStreamStillActive(lastActive *atomic.Int64, effIdle time.Duration) bool {
	if lastActive == nil {
		return false
	}
	return time.Since(time.Unix(0, lastActive.Load())) < effIdle
}

// refreshDeadlineIfNeeded coalesces SetReadDeadline / SetWriteDeadline calls under load so active
// streams do not reset runtime timers on every single Read/Write chunk. Short timeouts (<= 2s)
// always refresh so sub-second tests stay exact; longer timeouts refresh once remaining margin
// shrinks by >= min(dur/4, 1s) or whenever the target deadline moves earlier (e.g. peerDone).
func refreshDeadlineIfNeeded(now, curDL time.Time, dur time.Duration) (time.Time, bool) {
	want := now.Add(dur)
	if curDL.IsZero() || dur <= 2*time.Second || want.Before(curDL) {
		return want, true
	}
	if want.Sub(curDL) >= min(dur/4, time.Second) {
		return want, true
	}
	return curDL, false
}

// isHardCopyErr reports whether a copy loop ended because of a genuine stream failure rather than
// a clean EOF / peer FIN inside a framed protocol, a local close, or an idle timeout (idle
// timeouts are already shared across both directions).
func isHardCopyErr(err error) bool {
	var sw *stalledWriteError
	if errors.As(err, &sw) {
		return true
	}
	return err != nil &&
		!errors.Is(err, io.EOF) &&
		!errors.Is(err, io.ErrUnexpectedEOF) &&
		!errors.Is(err, net.ErrClosed) &&
		!isNetTimeout(err)
}

// copyOneWay relays src -> dst until EOF, error, idle timeout or peer abort. It returns a non-nil
// error only for hard failures (see isHardCopyErr); clean EOF, idle expiry and aborts return nil.
func copyOneWay(
	relayCtx context.Context,
	dst net.Conn,
	src net.Conn,
	user *stats.UserEntry,
	nodeLim *limiter.Bucket,
	isUpload bool,
	idleTimeout time.Duration,
	enableZeroCopy bool,
	abortPeer *atomic.Bool,
	peerDone *atomic.Bool,
	lastActive *atomic.Int64,
	connClosed *atomic.Bool,
) error {
	srcTCP, srcIsTCP := unwrapTCP(src)

	// Fast-path 1: kernel splice(2) on Linux when both ends are raw *net.TCPConn and no token-bucket throttle is active.
	// Re-checks user & node limiters every 256 KiB so dynamic speed limits (`dy_limit`) take effect mid-stream,
	// and preserves active low-rate & unidirectional streams using shared bidirectional `lastActive`!
	if enableZeroCopy && srcIsTCP {
		if dstTCP, ok1 := unwrapTCP(dst); ok1 {
			var readDeadlineAt, writeDeadlineAt time.Time
			var lastEffIdle time.Duration
			for {
				if (user != nil && user.IsDisabled()) || (abortPeer != nil && abortPeer.Load()) {
					return nil
				}
				if (user != nil && user.EffectiveLimiter() != nil) || !nodeLim.IsUnlimited() {
					// Dynamic or panel rate limit became active -> seamlessly drop down to throttled path!
					break
				}
				effIdle := effectiveIdle(idleTimeout, peerDone)
				if effIdle != lastEffIdle {
					readDeadlineAt = time.Time{}
					writeDeadlineAt = time.Time{}
					lastEffIdle = effIdle
				}
				// Use half of effIdle as the splice read-deadline slice so low-rate
				// unidirectional splice transfers (<256 KiB per window) always return
				// and refresh shared `lastActive` well before the peer direction reaches effIdle.
				spliceSlice := effIdle / 2
				if spliceSlice < 10*time.Millisecond {
					spliceSlice = effIdle
				}
				now := time.Now()
				if dl, ok := refreshDeadlineIfNeeded(now, readDeadlineAt, spliceSlice); ok {
					_ = srcTCP.SetReadDeadline(dl)
					readDeadlineAt = dl
				}
				if dl, ok := refreshDeadlineIfNeeded(now, writeDeadlineAt, effIdle+15*time.Second); ok {
					_ = dstTCP.SetWriteDeadline(dl)
					writeDeadlineAt = dl
				}
				if abortPeer != nil && abortPeer.Load() {
					_ = srcTCP.SetReadDeadline(now)
					return nil
				}
				n, err := dstTCP.ReadFrom(io.LimitReader(srcTCP, spliceChunkSize))
				if n > 0 {
					if lastActive != nil {
						lastActive.Store(time.Now().UnixNano())
					}
					if user != nil {
						if isUpload {
							user.AddUpload(n)
						} else {
							user.AddDownload(n)
						}
					}
				}
				if err == nil {
					if n == 0 {
						return nil
					}
					continue
				}
				if spliceTimeoutIsReadSide(err, writeDeadlineAt, time.Now()) {
					// Only the read-side idle slice expired: nothing was left in the splice pipe
					// (splice drains src into the pipe only when data is readable), so it is safe to
					// keep going while the stream is active in either direction.
					effIdleNow := effectiveIdle(idleTimeout, peerDone)
					if n > 0 || isStreamStillActive(lastActive, effIdleNow) {
						readDeadlineAt = time.Time{}
						continue
					}
					return nil
				}
				// Write-side timeout (dst stalled past its deadline) or any other error: bytes already
				// drained from src into the kernel pipe may have been discarded, so the stream can no
				// longer be continued without corruption -> terminate it.
				if isNetTimeout(err) {
					return &stalledWriteError{err: err}
				}
				if errors.Is(err, net.ErrClosed) {
					if connClosed != nil {
						connClosed.Store(true)
					}
					return nil
				}
				if isHardCopyErr(err) {
					return err
				}
				return nil
			}
		}
	}

	slabSize := bufpool.MediumSize
	if isUpload {
		slabSize = bufpool.UploadSize
	}

	// Fast-path 2: when `src` is a raw *net.TCPConn (e.g. `remoteConn` download across all VMess/VLESS/Trojan/SS streams!),
	// use `syscall.RawConn.Read` on Unix so `bp` is returned to `bufpool` BEFORE parking in epoll on `EAGAIN`.
	// Active streams perform the exact same 1 `read(2)` syscall/chunk, while 4,000+ idle connections hold 0 B of heap!
	if srcIsTCP {
		if handled, err := tryCopyFromRawTCP(relayCtx, dst, srcTCP, slabSize, user, nodeLim, isUpload, idleTimeout, abortPeer, peerDone, lastActive, connClosed); handled {
			return err
		}
	}

	bp := bufpool.Get(slabSize)
	buf := *bp
	defer bufpool.Put(bp)

	var readDeadlineAt, writeDeadlineAt time.Time
	var lastEffIdle time.Duration
	for {
		if (user != nil && user.IsDisabled()) || (abortPeer != nil && abortPeer.Load()) {
			return nil
		}
		effIdle := effectiveIdle(idleTimeout, peerDone)
		if effIdle != lastEffIdle {
			readDeadlineAt = time.Time{}
			lastEffIdle = effIdle
		}
		now := time.Now()
		if dl, ok := refreshDeadlineIfNeeded(now, readDeadlineAt, effIdle); ok {
			_ = src.SetReadDeadline(dl)
			readDeadlineAt = dl
		}
		if abortPeer != nil && abortPeer.Load() {
			_ = src.SetReadDeadline(now)
			return nil
		}
		nr, rerr := src.Read(buf)
		if nr > 0 {
			if lastActive != nil {
				lastActive.Store(time.Now().UnixNano())
			}
			if user != nil {
				if ul := user.EffectiveLimiter(); ul != nil {
					if err := ul.WaitContext(relayCtx, nr); err != nil {
						return nil
					}
				}
			}
			if nodeLim != nil {
				if err := nodeLim.WaitContext(relayCtx, nr); err != nil {
					return nil
				}
			}
			if (user != nil && user.IsDisabled()) || (abortPeer != nil && abortPeer.Load()) {
				return nil
			}
			if user != nil {
				if isUpload {
					user.AddUpload(int64(nr))
				} else {
					user.AddDownload(int64(nr))
				}
			}

			wNow := time.Now()
			if dl, ok := refreshDeadlineIfNeeded(wNow, writeDeadlineAt, idleTimeout); ok {
				_ = dst.SetWriteDeadline(dl)
				writeDeadlineAt = dl
			}
			nw, werr := writeFull(dst, buf[:nr])
			if nw > 0 && lastActive != nil {
				lastActive.Store(time.Now().UnixNano())
			}
			if werr != nil || nw != nr {
				if werr == nil {
					werr = io.ErrShortWrite
				}
				if isNetTimeout(werr) {
					// A write stall past its deadline (writeDeadlineAt) is a hard failure (unlike an idle read timeout).
					return &stalledWriteError{err: werr}
				}
				if errors.Is(werr, net.ErrClosed) {
					if connClosed != nil {
						connClosed.Store(true)
					}
					return nil
				}
				return werr
			}
		}
		if rerr != nil {
			if isNetTimeout(rerr) && !(user != nil && user.IsDisabled()) && !(abortPeer != nil && abortPeer.Load()) {
				if isStreamStillActive(lastActive, effectiveIdle(idleTimeout, peerDone)) {
					readDeadlineAt = time.Time{}
					continue
				}
			}
			if errors.Is(rerr, net.ErrClosed) {
				if connClosed != nil {
					connClosed.Store(true)
				}
				return nil
			}
			if isHardCopyErr(rerr) {
				return rerr
			}
			return nil
		}
	}
}

// stalledWriteError marks a write-deadline expiry so callers treat it as a hard failure
// (isHardCopyErr would otherwise classify any net timeout as benign idle expiry).
type stalledWriteError struct{ err error }

func (e *stalledWriteError) Error() string { return "relay write stalled: " + e.err.Error() }
func (e *stalledWriteError) Unwrap() error { return e.err }

// spliceTimeoutIsReadSide reports whether err from the splice fast path is a timeout caused by the
// src read-deadline slice (benign: the pipe is empty) rather than dst's write deadline (data that
// was already drained into the splice pipe is lost). Go reports both as the same "readfrom"
// timeout, so the dst write deadline is the discriminator: a write timeout can only fire at or
// after writeDeadline, which is always set later than the read slice.
func spliceTimeoutIsReadSide(err error, writeDeadline, now time.Time) bool {
	return isNetTimeout(err) && now.Before(writeDeadline)
}

func writeFull(w io.Writer, b []byte) (int, error) {
	total := 0
	for total < len(b) {
		n, err := w.Write(b[total:])
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

type netConnWrapper interface {
	NetConn() net.Conn
}

type tcpUnwrapper interface {
	UnwrapTCP() (*net.TCPConn, bool)
}

func TuneTCP(c net.Conn) {
	cur := c
	for depth := 0; depth < 4 && cur != nil; depth++ {
		if tc, ok := cur.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(45 * time.Second)
			return
		}
		if w, ok := cur.(netConnWrapper); ok {
			cur = w.NetConn()
			continue
		}
		break
	}
}

func unwrapTCP(c net.Conn) (*net.TCPConn, bool) {
	if tc, ok := c.(*net.TCPConn); ok {
		return tc, true
	}
	if u, ok := c.(tcpUnwrapper); ok {
		return u.UnwrapTCP()
	}
	return nil, false
}

type closeWriter interface {
	CloseWrite() error
}

type halfCloseChecker interface {
	CanHalfCloseWrite() bool
}

type responseHeaderFlusher interface {
	FlushResponseHeader() error
}

func flushResponseHeader(c net.Conn) {
	if rf, ok := c.(responseHeaderFlusher); ok {
		_ = rf.FlushResponseHeader()
	}
}

func canConnHalfCloseWrite(c net.Conn) bool {
	if c == nil {
		return false
	}
	if hc, ok := c.(halfCloseChecker); ok {
		return hc.CanHalfCloseWrite()
	}
	_, ok := c.(closeWriter)
	return ok
}

func tryHalfCloseWrite(c net.Conn) bool {
	if !canConnHalfCloseWrite(c) {
		return false
	}
	if cw, ok := c.(closeWriter); ok {
		return cw.CloseWrite() == nil
	}
	return false
}

// PrependConn wraps a net.Conn when bytes have already been buffered/peeked during handshake or sniffing.
type PrependConn struct {
	net.Conn
	Reader io.Reader
}

func (p *PrependConn) NetConn() net.Conn {
	return p.Conn
}

func (p *PrependConn) RawWriteConn() net.Conn {
	return p.Conn
}

func (p *PrependConn) CanHalfCloseWrite() bool {
	return canConnHalfCloseWrite(p.Conn)
}

func (p *PrependConn) CloseWrite() error {
	if cw, ok := p.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return errors.New("half-close unsupported")
}

func (p *PrependConn) Read(b []byte) (int, error) {
	return p.Reader.Read(b)
}

// ExtractClientIP parses a netip.Addr from a net.Addr without allocating strings when possible.
func ExtractClientIP(addr net.Addr) netip.Addr {
	if addr == nil {
		return netip.Addr{}
	}
	switch a := addr.(type) {
	case *net.TCPAddr:
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			return ip.Unmap()
		}
	case *net.UDPAddr:
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			return ip.Unmap()
		}
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	ip, _ := netip.ParseAddr(host)
	return ip.Unmap()
}
