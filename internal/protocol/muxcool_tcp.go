package protocol

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sort"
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

	mu   sync.Mutex
	subs map[*muxTCPSubSession]struct{}
}

func newMuxConnBudget() *muxConnBudget {
	return &muxConnBudget{
		max:   muxConnMaxQueuedBytes,
		space: make(chan struct{}, 1),
		subs:  make(map[*muxTCPSubSession]struct{}),
	}
}

func (b *muxConnBudget) register(sub *muxTCPSubSession) {
	if b == nil || sub == nil {
		return
	}
	b.mu.Lock()
	if b.subs == nil {
		b.subs = make(map[*muxTCPSubSession]struct{})
	}
	b.subs[sub] = struct{}{}
	b.mu.Unlock()
}

func (b *muxConnBudget) unregister(sub *muxTCPSubSession) {
	if b == nil || sub == nil {
		return
	}
	b.mu.Lock()
	delete(b.subs, sub)
	b.mu.Unlock()
}

// evictLargestFor aborts active sub-sessions holding the largest queued byte counts until enough
// connection budget is freed to admit need bytes for caller. Returns true if caller itself was
// aborted (because caller held the largest queue or no sibling freed enough space).
func (b *muxConnBudget) evictLargestFor(caller *muxTCPSubSession, need int) (killedCaller bool) {
	if b.used.Load()+int64(need) <= b.max {
		return false
	}
	b.mu.Lock()
	list := make([]*muxTCPSubSession, 0, len(b.subs))
	for sub := range b.subs {
		list = append(list, sub)
	}
	b.mu.Unlock()

	type cand struct {
		sub *muxTCPSubSession
		q   int64
	}
	cands := make([]cand, 0, len(list))
	for _, sub := range list {
		if sub.aborted.Load() {
			continue
		}
		if q := sub.queued.Load(); q > 0 {
			cands = append(cands, cand{sub: sub, q: q})
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].q != cands[j].q {
			return cands[i].q > cands[j].q
		}
		return cands[i].sub != caller && cands[j].sub == caller
	})
	if len(cands) == 0 {
		if b.used.Load()+int64(need) <= b.max {
			return false
		}
		caller.abortWithError()
		return true
	}
	if cands[0].sub == caller {
		caller.abortWithError()
		return true
	}
	for _, c := range cands {
		if b.used.Load()+int64(need) <= b.max {
			return false
		}
		if c.sub == caller {
			caller.abortWithError()
			return true
		}
		c.sub.abortWithError()
	}
	if b.used.Load()+int64(need) <= b.max {
		return false
	}
	caller.abortWithError()
	return true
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

	hookMu      sync.Mutex
	onErrAbort  func()
	errHookOnce sync.Once
	endOnce     sync.Once
}

func newMuxTCPSubSession() *muxTCPSubSession {
	return newMuxTCPSubSessionWithBudget(nil)
}

// newMuxTCPSubSessionWithBudget creates a sub-stream whose queued bytes are additionally charged
// against the shared per-connection budget (nil disables the connection-level cap).
func newMuxTCPSubSessionWithBudget(budget *muxConnBudget) *muxTCPSubSession {
	sub := &muxTCPSubSession{
		txCh:     make(chan []byte, muxSubMaxQueuedFrames),
		txDone:   make(chan struct{}),
		maxBytes: muxSubMaxQueuedBytes,
		space:    make(chan struct{}, 1),
		budget:   budget,
	}
	if budget != nil {
		budget.register(sub)
	}
	return sub
}

func (m *muxTCPSubSession) setErrorAbortHook(fn func()) {
	m.hookMu.Lock()
	m.onErrAbort = fn
	alreadyErr := m.internalErr.Load() && m.aborted.Load()
	m.hookMu.Unlock()
	if alreadyErr && fn != nil {
		m.errHookOnce.Do(fn)
	}
}

func (m *muxTCPSubSession) sendEndFrame(sid uint16, isErr bool, writeFrame func([]byte) error) {
	if writeFrame == nil {
		return
	}
	m.endOnce.Do(func() {
		_ = writeFrame(encodeMuxTCPEndFrame(sid, isErr))
	})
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

// fitsSelf reports whether n more bytes fit within m's own per-stream byte and frame caps.
func (m *muxTCPSubSession) fitsSelf(n int) bool {
	q := m.queued.Load()
	return (q == 0 || q+int64(n) <= m.maxBytes) && len(m.txCh) < cap(m.txCh)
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
		var waitConnSpace chan struct{}
		if m.fitsSelf(len(cp)) {
			waitConnSpace = connSpace
		}
		m.txMu.Unlock()

		// Backpressure: wait for the upload writer to drain. Sends only ever happen under txMu
		// with a non-blocking select, so closeClientTx can safely close txCh afterwards.
		if timer == nil {
			timer = time.NewTimer(muxEnqueueStall)
		}
		select {
		case <-m.space:
			// Drain progress on m itself: restart the stall window (reusing the timer).
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(muxEnqueueStall)
		case <-waitConnSpace:
			// Sibling drained connection budget: retry reserve without resetting timer so
			// trickle drains (< len(cp)) cannot postpone evictLargestFor forever.
		case <-m.txDone:
			return false
		case <-timer.C:
			// If this sub-stream fits within its own byte and frame caps, it is stalled on the
			// shared connection budget: evict the largest queued sub-stream(s) so wedged siblings
			// cannot starve healthy sub-streams.
			if m.budget != nil && m.fitsSelf(len(cp)) {
				if !m.budget.evictLargestFor(m, len(cp)) {
					timer.Reset(muxEnqueueStall)
					continue
				}
				return false
			}
			// No drain progress within the stall window: abort and report error to the client.
			m.abortWithError()
			return false
		}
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
	m.hookMu.Lock()
	fn := m.onErrAbort
	m.hookMu.Unlock()
	if fn != nil {
		m.errHookOnce.Do(fn)
	}
}

func (m *muxTCPSubSession) abort() {
	if m.aborted.CompareAndSwap(false, true) {
		if m.budget != nil {
			m.budget.unregister(m)
		}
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
	user.AcquireAsyncWork()
	defer user.ReleaseAsyncWork()
	defer func() {
		user.ReleaseSubStream()
		sub.abort()
		onDone()
	}()

	if user == nil || user.IsDisabled() {
		sub.sendEndFrame(sid, true, writeFrame)
		return
	}

	aclEng := s.aclEng.Load()
	if aclEng.IsPortForbidden(destPort) {
		sub.sendEndFrame(sid, true, writeFrame)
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
		sub.sendEndFrame(sid, true, writeFrame)
		return
	}
	if sub.aborted.Load() {
		if sub.internalErr.Load() {
			sub.sendEndFrame(sid, true, writeFrame)
		}
		return
	}

	dialCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	remoteConn, err := relay.DialOutbound(dialCtx, effectiveHost, destPort, route, s.dnsRes, 10*time.Second)
	cancel()
	if err != nil {
		sub.sendEndFrame(sid, true, writeFrame)
		return
	}

	sub.connMu.Lock()
	if sub.aborted.Load() {
		sub.connMu.Unlock()
		_ = remoteConn.Close()
		if sub.internalErr.Load() {
			sub.sendEndFrame(sid, true, writeFrame)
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
	user.AcquireAsyncWork()
	go func() {
		defer user.ReleaseAsyncWork()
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
				sub.sendEndFrame(sid, true, writeFrame)
			}
			return
		}
		_ = remoteConn.SetReadDeadline(time.Now().Add(idleDur))
		n, rerr := remoteConn.Read(fbuf[8 : 8+maxMuxChunk])
		if n > 0 && !sub.aborted.Load() {
			touch()
			if ul := user.EffectiveLimiter(); ul != nil {
				ul.Wait(n)
			}
			s.tracker.NodeLimiter.Wait(n)
			if sub.aborted.Load() {
				if sub.internalErr.Load() {
					sub.sendEndFrame(sid, true, writeFrame)
				}
				return
			}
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
			if sub.aborted.Load() {
				if sub.internalErr.Load() {
					sub.sendEndFrame(sid, true, writeFrame)
				}
				return
			}
			sub.sendEndFrame(sid, rerr != io.EOF || sub.internalErr.Load(), writeFrame)
			return
		}
	}
}
