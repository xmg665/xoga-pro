package protocol

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/bufpool"
	"github.com/xmg665/xoga/internal/relay"
	"github.com/xmg665/xoga/internal/sniff"
	"github.com/xmg665/xoga/internal/stats"
)

// Mux.Cool upload queue bounds. The queue is bounded in BYTES (not frames) so a slow or
// rate-limited target cannot make a single mux connection buffer up to
// 256 sub-streams x 128 frames x 64 KiB (~2 GiB).
const (
	// muxSubMaxQueuedBytes caps queued (not yet dequeued by the upload writer) bytes per sub-stream.
	muxSubMaxQueuedBytes = 512 << 10
	// muxConnMaxQueuedBytes caps queued bytes across all sub-streams sharing one muxConnBudget.
	muxConnMaxQueuedBytes = 8 << 20
	// muxSubMaxQueuedFrames is a secondary bound on queued frame count (protects against
	// floods of tiny frames whose per-slice overhead dwarfs their payload).
	muxSubMaxQueuedFrames = 1024
)

// muxEnqueueStall is how long enqueue waits for queue space WITHOUT any drain progress before
// aborting the sub-stream (with an End+Error frame). Any drain progress restarts the window, so
// rate-limited uploads get backpressure instead of being truncated, while a wedged target only
// stalls sibling sub-streams on the same mux connection briefly.
var muxEnqueueStall = 500 * time.Millisecond

// muxConnBudget is an optional byte budget shared by all TCP sub-streams of one mux connection.
type muxConnBudget struct {
	used  atomic.Int64
	max   int64
	space chan struct{} // 1-slot wakeup signalled whenever any sub-stream drains
}

func newMuxConnBudget() *muxConnBudget {
	return &muxConnBudget{max: muxConnMaxQueuedBytes, space: make(chan struct{}, 1)}
}

type muxTCPSubSession struct {
	txCh     chan []byte
	txMu     sync.Mutex
	txClosed bool
	txDone   chan struct{} // closed when tx is shut down; wakes blocked senders
	txOnce   sync.Once
	aborted  atomic.Bool
	// internalErr marks an abort initiated by the server (queue overflow / stalled target) that
	// must be reported to the client with an End frame carrying the Error option.
	internalErr atomic.Bool

	queued   atomic.Int64  // bytes enqueued but not yet dequeued
	maxBytes int64         // per-sub-stream queued byte cap
	space    chan struct{} // 1-slot wakeup signalled on dequeue
	budget   *muxConnBudget

	connMu sync.Mutex
	remote net.Conn
}

func newMuxTCPSubSession() *muxTCPSubSession {
	return newMuxTCPSubSessionWithBudget(nil)
}

// newMuxTCPSubSessionWithBudget creates a sub-stream whose queued bytes are additionally charged
// against the shared per-connection budget (nil disables the connection-level cap).
func newMuxTCPSubSessionWithBudget(budget *muxConnBudget) *muxTCPSubSession {
	return &muxTCPSubSession{
		txCh:     make(chan []byte, muxSubMaxQueuedFrames),
		txDone:   make(chan struct{}),
		maxBytes: muxSubMaxQueuedBytes,
		space:    make(chan struct{}, 1),
		budget:   budget,
	}
}

// reserve charges n bytes against the sub-stream and connection budgets. Called with txMu held.
// A single frame is always admitted into an empty sub-stream queue so one stream can never be
// starved by its siblings' share of the connection budget.
func (m *muxTCPSubSession) reserve(n int) bool {
	q := m.queued.Load()
	if q > 0 && q+int64(n) > m.maxBytes {
		return false
	}
	if b := m.budget; b != nil {
		if used := b.used.Add(int64(n)); used > b.max && q > 0 {
			b.used.Add(-int64(n))
			return false
		}
	}
	m.queued.Add(int64(n))
	return true
}

// release returns n dequeued bytes to the budgets and wakes a blocked enqueue.
func (m *muxTCPSubSession) release(n int) {
	if n <= 0 {
		return
	}
	m.queued.Add(-int64(n))
	select {
	case m.space <- struct{}{}:
	default:
	}
	if b := m.budget; b != nil {
		b.used.Add(-int64(n))
		select {
		case b.space <- struct{}{}:
		default:
		}
	}
}

// dequeue receives the next queued chunk (blocking) and releases its budget.
func (m *muxTCPSubSession) dequeue() ([]byte, bool) {
	b, ok := <-m.txCh
	if ok {
		m.release(len(b))
	}
	return b, ok
}

func (m *muxTCPSubSession) enqueue(data []byte) bool {
	if len(data) == 0 || m.aborted.Load() {
		return false
	}
	cp := make([]byte, len(data))
	copy(cp, data)

	var connSpace chan struct{}
	if m.budget != nil {
		connSpace = m.budget.space
	}
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		m.txMu.Lock()
		if m.txClosed || m.aborted.Load() {
			m.txMu.Unlock()
			return false
		}
		if m.reserve(len(cp)) {
			select {
			case m.txCh <- cp:
				m.txMu.Unlock()
				return true
			default:
				// Frame-count bound hit: undo reservation and wait like a byte overflow.
				m.queued.Add(-int64(len(cp)))
				if b := m.budget; b != nil {
					b.used.Add(-int64(len(cp)))
				}
			}
		}
		m.txMu.Unlock()

		// Backpressure: wait for the upload writer to drain. Sends only ever happen under txMu
		// with a non-blocking select, so closeClientTx can safely close txCh afterwards.
		if timer == nil {
			timer = time.NewTimer(muxEnqueueStall)
		}
		select {
		case <-m.space:
		case <-connSpace:
		case <-m.txDone:
			return false
		case <-timer.C:
			// No drain progress within the stall window: abort and report error to the client.
			m.abortWithError()
			return false
		}
		// Drain progress observed: restart the stall window (reusing the timer).
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(muxEnqueueStall)
	}
}

func (m *muxTCPSubSession) closeClientTx() {
	m.txMu.Lock()
	if !m.txClosed {
		m.txClosed = true
		close(m.txDone)
	}
	m.txMu.Unlock()
	m.txOnce.Do(func() { close(m.txCh) })
}

// abortWithError aborts the sub-stream and flags it so the client receives End+Error.
func (m *muxTCPSubSession) abortWithError() {
	m.internalErr.Store(true)
	m.abort()
}

func (m *muxTCPSubSession) abort() {
	if m.aborted.CompareAndSwap(false, true) {
		m.closeClientTx()
		m.connMu.Lock()
		rc := m.remote
		m.connMu.Unlock()
		if rc != nil {
			_ = rc.Close()
		}
		// Drop anything still queued so the shared connection budget is returned.
		// txCh is closed above, so this terminates; concurrent receivers release their own items.
		for {
			if _, ok := m.dequeue(); !ok {
				break
			}
		}
	}
}

func encodeMuxTCPReplyData(dst []byte, sid uint16, payload []byte) []byte {
	// [metaLen=4 (2B)][sid (2B)][status=0x02 Keep (1B)][opt=0x01 Data (1B)][dataLen (2B)][payload]
	total := 8 + len(payload)
	out := dst
	if cap(out) < total {
		out = make([]byte, total)
	} else {
		out = out[:total]
	}
	binary.BigEndian.PutUint16(out[0:2], 4)
	binary.BigEndian.PutUint16(out[2:4], sid)
	out[4] = 0x02 // SessionStatusKeep
	out[5] = 0x01 // OptionData
	binary.BigEndian.PutUint16(out[6:8], uint16(len(payload)))
	copy(out[8:], payload)
	return out
}

func encodeMuxTCPEndFrame(sid uint16, isErr bool) []byte {
	var out [6]byte
	binary.BigEndian.PutUint16(out[0:2], 4)
	binary.BigEndian.PutUint16(out[2:4], sid)
	out[4] = 0x03 // SessionStatusEnd
	if isErr {
		out[5] = 0x02 // OptionError
	} else {
		out[5] = 0x00
	}
	return out[:]
}

func (s *Server) runMuxTCPSubSession(
	sid uint16,
	destHost string,
	destPort uint16,
	user *stats.UserEntry,
	sub *muxTCPSubSession,
	writeFrame func([]byte) error,
	onActivity func(),
	onDone func(),
) {
	defer func() {
		user.ReleaseSubStream()
		sub.abort()
		onDone()
	}()

	if user == nil || user.IsDisabled() {
		_ = writeFrame(encodeMuxTCPEndFrame(sid, true))
		return
	}

	aclEng := s.aclEng.Load()
	if aclEng.IsPortForbidden(destPort) {
		_ = writeFrame(encodeMuxTCPEndFrame(sid, true))
		return
	}

	// Use the first payload if it is already queued (Xray sends it together with SessionStatusNew)
	// for SNI/HTTP domain sniffing. Do NOT wait for it: Xray's mux client already waits ~100ms for
	// a first payload before sending New without data, which in practice means a server-first
	// protocol (SMTP/FTP/MySQL...), so an extra wait only adds dial latency.
	var firstChunk []byte
	select {
	case b, ok := <-sub.txCh:
		if ok {
			sub.release(len(b))
			firstChunk = b
		}
	default:
	}

	sn := sniff.Inspect(firstChunk)
	effectiveHost := s.resolveEffectiveHost(aclEng, destHost, sn.Domain)
	route := aclEng.DecideForNode(s.cfg.NodeID, effectiveHost, destPort, sn.Domain, sn.Protocol)
	if route.Action == acl.ActionBlock {
		_ = writeFrame(encodeMuxTCPEndFrame(sid, true))
		return
	}
	if sub.aborted.Load() {
		if sub.internalErr.Load() {
			_ = writeFrame(encodeMuxTCPEndFrame(sid, true))
		}
		return
	}

	dialCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	remoteConn, err := relay.DialOutbound(dialCtx, effectiveHost, destPort, route, s.dnsRes, 10*time.Second)
	cancel()
	if err != nil {
		_ = writeFrame(encodeMuxTCPEndFrame(sid, true))
		return
	}

	sub.connMu.Lock()
	if sub.aborted.Load() {
		sub.connMu.Unlock()
		_ = remoteConn.Close()
		if sub.internalErr.Load() {
			_ = writeFrame(encodeMuxTCPEndFrame(sid, true))
		}
		return
	}
	sub.remote = remoteConn
	sub.connMu.Unlock()
	defer remoteConn.Close()

	idleDur := s.connIdleDur(15*time.Second, 120*time.Second)

	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	touch := func() {
		lastActive.Store(time.Now().UnixNano())
		if onActivity != nil {
			onActivity()
		}
	}

	// Upload writer goroutine: drains firstChunk + sub.txCh -> remoteConn
	go func() {
		writeRemote := func(chunk []byte) bool {
			if len(chunk) == 0 {
				return true
			}
			touch()
			if ul := user.EffectiveLimiter(); ul != nil {
				ul.Wait(len(chunk))
			}
			s.tracker.NodeLimiter.Wait(len(chunk))
			user.AddUpload(int64(len(chunk)))
			_ = remoteConn.SetWriteDeadline(time.Now().Add(idleDur))
			_, werr := remoteConn.Write(chunk)
			if werr == nil {
				touch()
			}
			return werr == nil
		}
		if len(firstChunk) > 0 && !writeRemote(firstChunk) {
			_ = remoteConn.Close()
			return
		}
		for {
			chunk, ok := sub.dequeue()
			if !ok {
				break
			}
			if user.IsDisabled() || sub.aborted.Load() || !writeRemote(chunk) {
				_ = remoteConn.Close()
				return
			}
		}
		if cw, ok := remoteConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	// Download reader loop: remoteConn -> Mux.Cool Keep+Data frames (max 16 KiB per frame)
	const maxMuxChunk = 16384
	rbp := bufpool.Get(8 + maxMuxChunk)
	fbuf := *rbp
	defer bufpool.Put(rbp)

	for {
		if user.IsDisabled() || sub.aborted.Load() {
			if sub.internalErr.Load() {
				_ = writeFrame(encodeMuxTCPEndFrame(sid, true))
			}
			return
		}
		_ = remoteConn.SetReadDeadline(time.Now().Add(idleDur))
		n, rerr := remoteConn.Read(fbuf[8 : 8+maxMuxChunk])
		if n > 0 {
			touch()
			if ul := user.EffectiveLimiter(); ul != nil {
				ul.Wait(n)
			}
			s.tracker.NodeLimiter.Wait(n)
			user.AddDownload(int64(n))

			frame := encodeMuxTCPReplyData(fbuf, sid, fbuf[8:8+n])
			if writeFrame(frame) != nil {
				return
			}
		}
		if rerr != nil {
			var ne net.Error
			if errors.As(rerr, &ne) && ne.Timeout() && !user.IsDisabled() && !sub.aborted.Load() &&
				time.Since(time.Unix(0, lastActive.Load())) < idleDur {
				continue
			}
			isErr := (rerr != io.EOF && !sub.aborted.Load()) || sub.internalErr.Load()
			_ = writeFrame(encodeMuxTCPEndFrame(sid, isErr))
			return
		}
	}
}
