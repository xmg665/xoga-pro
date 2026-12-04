package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/panel"
	"github.com/xmg665/xoga/internal/stats"
)

// ---------------------------------------------------------------------------
// AnyTLS (#4 backpressure + session budget, #16 UoT header deadline, SYN reject)
// ---------------------------------------------------------------------------

func newTestAnyTLSSession(t *testing.T) *anytlsSession {
	t.Helper()
	c1, c2 := net.Pipe()
	go func() { _, _ = io.Copy(io.Discard, c2) }()
	t.Cleanup(func() { _ = c1.Close(); _ = c2.Close() })
	return &anytlsSession{
		conn:    c1,
		user:    stats.NewUserEntry(1, "anytls-bp-test", 0, 0, 0, false),
		ctrlCh:  make(chan anytlsCtrlFrame, 64),
		doneCh:  make(chan struct{}),
		streams: make(map[uint32]*anytlsStream),
	}
}

func mustOpen(t *testing.T, sess *anytlsSession, id uint32) *anytlsStream {
	t.Helper()
	st, err := sess.openStream(id)
	if err != nil || st == nil {
		t.Fatalf("openStream(%d): %v", id, err)
	}
	return st
}

func setAnyTLSTimers(t *testing.T, stall, poll time.Duration) {
	t.Helper()
	oldStall, oldPoll := anytlsRxStallTimeout, anytlsRxPollInterval
	anytlsRxStallTimeout, anytlsRxPollInterval = stall, poll
	t.Cleanup(func() { anytlsRxStallTimeout, anytlsRxPollInterval = oldStall, oldPoll })
}

// pushAsync runs pushRx in a goroutine (as the session reader would) and returns a done channel.
func pushAsync(st *anytlsStream, data []byte) chan struct{} {
	done := make(chan struct{})
	go func() {
		st.pushRx(data)
		close(done)
	}()
	return done
}

func expectBlocked(t *testing.T, done chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
		t.Fatalf("%s: pushRx returned, expected it to block (backpressure)", what)
	case <-time.After(80 * time.Millisecond):
	}
}

func expectDone(t *testing.T, done chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("%s: pushRx still blocked", what)
	}
}

func fillPattern(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = seed + byte(i*7)
	}
	return b
}

// Regression #4: a full stream buffer must apply backpressure instead of FIN-ing the stream,
// and no byte may be lost or reordered.
func TestAnyTLSPushRxBackpressureNoTruncation(t *testing.T) {
	setAnyTLSTimers(t, 30*time.Second, 20*time.Millisecond)
	sess := newTestAnyTLSSession(t)
	st := mustOpen(t, sess, 1)

	var want bytes.Buffer
	frame := 0
	for st.rxBuf.Len()+65535 <= anytlsStreamRxCap {
		p := fillPattern(65535, byte(frame))
		want.Write(p)
		st.pushRx(p)
		frame++
	}
	extra := fillPattern(65535, 0xA5)
	want.Write(extra)
	done := pushAsync(st, extra)
	expectBlocked(t, done, "stream cap")

	select {
	case f := <-sess.ctrlCh:
		t.Fatalf("unexpected control frame while blocked: cmd=%d", f.cmd)
	default:
	}

	got := make([]byte, 0, want.Len())
	buf := make([]byte, 16384)
	for len(got) < want.Len() {
		_ = st.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := st.Read(buf)
		if err != nil {
			t.Fatalf("read after %d bytes: %v", len(got), err)
		}
		got = append(got, buf[:n]...)
	}
	expectDone(t, done, "after drain")
	if !bytes.Equal(got, want.Bytes()) {
		t.Fatal("stream data corrupted/truncated under backpressure")
	}
	if v := sess.rxBuffered.Load(); v != 0 {
		t.Fatalf("session rx budget not returned: %d", v)
	}
	if st.localClose || st.peerEOF {
		t.Fatal("stream must stay open after backpressure")
	}
}

// A stream closed locally must drop data rather than block, and must wake a blocked reader.
func TestAnyTLSPushRxLocalCloseWakesAndDrops(t *testing.T) {
	setAnyTLSTimers(t, 30*time.Second, time.Hour) // rely on explicit wakeups, not polling
	sess := newTestAnyTLSSession(t)
	st := mustOpen(t, sess, 1)
	st.pushRx(make([]byte, anytlsStreamRxCap))
	done := pushAsync(st, make([]byte, 1000))
	expectBlocked(t, done, "full stream")
	_ = st.Close()
	expectDone(t, done, "after local Close")
	if v := sess.rxBuffered.Load(); v != 0 {
		t.Fatalf("budget leak after Close: %d", v)
	}
	// Further pushes to a closed stream return immediately.
	expectDone(t, pushAsync(st, make([]byte, anytlsStreamRxCap)), "push to closed stream")
	if v := sess.rxBuffered.Load(); v != 0 {
		t.Fatalf("closed stream buffered data: %d", v)
	}
}

// Session close / peer FIN / closeAllStreams must wake a blocked session reader.
func TestAnyTLSPushRxSessionCloseWakes(t *testing.T) {
	setAnyTLSTimers(t, 30*time.Second, time.Hour)
	t.Run("markClosed", func(t *testing.T) {
		sess := newTestAnyTLSSession(t)
		st := mustOpen(t, sess, 1)
		st.pushRx(make([]byte, anytlsStreamRxCap))
		done := pushAsync(st, make([]byte, 10))
		expectBlocked(t, done, "full stream")
		sess.markClosed()
		expectDone(t, done, "after markClosed")
	})
	t.Run("closeAllStreams", func(t *testing.T) {
		sess := newTestAnyTLSSession(t)
		st := mustOpen(t, sess, 1)
		st.pushRx(make([]byte, anytlsStreamRxCap))
		done := pushAsync(st, make([]byte, 10))
		expectBlocked(t, done, "full stream")
		sess.closeAllStreams()
		expectDone(t, done, "after closeAllStreams")
	})
	t.Run("userDisabledPolled", func(t *testing.T) {
		setAnyTLSTimers(t, 30*time.Second, 20*time.Millisecond)
		sess := newTestAnyTLSSession(t)
		st := mustOpen(t, sess, 1)
		st.pushRx(make([]byte, anytlsStreamRxCap))
		done := pushAsync(st, make([]byte, 10))
		expectBlocked(t, done, "full stream")
		sess.user.DisableAndKick()
		expectDone(t, done, "after user disabled")
	})
}

// A wedged consumer is killed after the stall timeout (FIN to peer, error to local reader) so the
// session reader cannot hang forever.
func TestAnyTLSPushRxStallTimeoutKillsStream(t *testing.T) {
	setAnyTLSTimers(t, 150*time.Millisecond, 20*time.Millisecond)
	sess := newTestAnyTLSSession(t)
	st := mustOpen(t, sess, 7)
	st.pushRx(make([]byte, anytlsStreamRxCap))
	start := time.Now()
	done := pushAsync(st, make([]byte, 10))
	expectDone(t, done, "stall timeout")
	if el := time.Since(start); el < 100*time.Millisecond {
		t.Fatalf("stream killed too early: %v", el)
	}
	select {
	case f := <-sess.ctrlCh:
		if f.cmd != anytlsCmdFIN || f.streamID != 7 {
			t.Fatalf("expected FIN for stream 7, got cmd=%d sid=%d", f.cmd, f.streamID)
		}
	default:
		t.Fatal("expected FIN after stall kill")
	}
	if _, err := st.Read(make([]byte, 10)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed for killed stream, got %v", err)
	}
	if sess.getStream(7) != nil {
		t.Fatal("killed stream still registered")
	}
	if v := sess.rxBuffered.Load(); v != 0 {
		t.Fatalf("budget leak after kill: %d", v)
	}
}

// Per-session budget: when other streams hold the whole budget, pushing to another stream blocks
// until ANY stream drains, and the drain on a different stream wakes the session reader.
func TestAnyTLSSessionRxBudget(t *testing.T) {
	setAnyTLSTimers(t, 30*time.Second, time.Hour)
	sess := newTestAnyTLSSession(t)
	nFull := anytlsSessionRxBudget / anytlsStreamRxCap
	streams := make([]*anytlsStream, 0, nFull)
	for i := 0; i < nFull; i++ {
		st := mustOpen(t, sess, uint32(i+1))
		st.pushRx(make([]byte, anytlsStreamRxCap))
		streams = append(streams, st)
	}
	if v := sess.rxBuffered.Load(); v != anytlsSessionRxBudget {
		t.Fatalf("budget accounting: got %d want %d", v, anytlsSessionRxBudget)
	}
	other := mustOpen(t, sess, 9999)
	done := pushAsync(other, make([]byte, 4096))
	expectBlocked(t, done, "session budget")

	if _, err := streams[0].Read(make([]byte, 8192)); err != nil {
		t.Fatal(err)
	}
	expectDone(t, done, "after sibling drain")
	if other.rxBuf.Len() != 4096 {
		t.Fatalf("pushed data not buffered: %d", other.rxBuf.Len())
	}
	for _, st := range append(streams, other) {
		_ = st.Close()
	}
	if v := sess.rxBuffered.Load(); v != 0 {
		t.Fatalf("budget leak after closing all: %d", v)
	}
}

// Low: refused SYNs get an explicit answer (v2: SYNACK+error, v1: FIN); duplicates are ignored.
func TestAnyTLSRejectSYN(t *testing.T) {
	sess := newTestAnyTLSSession(t)
	for i := 0; i < anytlsMaxStreams; i++ {
		sess.streams[uint32(i+1)] = newAnyTLSStream(sess, uint32(i+1))
	}
	if _, err := sess.openStream(1); !errors.Is(err, errAnyTLSDupStream) {
		t.Fatalf("dup: got %v", err)
	}
	_, err := sess.openStream(5000)
	if !errors.Is(err, errAnyTLSTooManyStreams) {
		t.Fatalf("limit: got %v", err)
	}

	sess.rejectSYN(1, errAnyTLSDupStream)
	select {
	case f := <-sess.ctrlCh:
		t.Fatalf("duplicate SYN must be ignored, got cmd=%d", f.cmd)
	default:
	}

	sess.rejectSYN(5000, err) // v1 peer
	if f := <-sess.ctrlCh; f.cmd != anytlsCmdFIN || f.streamID != 5000 {
		t.Fatalf("v1: expected FIN, got cmd=%d sid=%d", f.cmd, f.streamID)
	}
	sess.peerVersion.Store(2)
	sess.rejectSYN(5000, err)
	if f := <-sess.ctrlCh; f.cmd != anytlsCmdSYNACK || f.streamID != 5000 || len(f.data) == 0 {
		t.Fatalf("v2: expected SYNACK with error, got cmd=%d sid=%d data=%q", f.cmd, f.streamID, f.data)
	}
}

// Regression #16: a UoT v2 stream whose client never sends the UoT request header must be torn
// down by the handshake deadline instead of pinning a goroutine and stream slot forever.
func TestAnyTLSUoTHeaderDeadline(t *testing.T) {
	old := anytlsStreamHandshakeTimeout
	anytlsStreamHandshakeTimeout = 150 * time.Millisecond
	t.Cleanup(func() { anytlsStreamHandshakeTimeout = old })

	sess := newTestAnyTLSSession(t)
	st := mustOpen(t, sess, 1)
	var addr bytes.Buffer
	addr.WriteByte(0x03)
	addr.WriteByte(byte(len(uotMagicV2)))
	addr.WriteString(uotMagicV2)
	_ = binary.Write(&addr, binary.BigEndian, uint16(443))
	st.pushRx(addr.Bytes())

	done := make(chan struct{})
	go func() {
		sess.serveStream(st)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = st.Close()
		t.Fatal("UoT stream without header was not timed out")
	}
}

// ---------------------------------------------------------------------------
// Mux.Cool TCP (#5)
// ---------------------------------------------------------------------------

func setMuxStall(t *testing.T, d time.Duration) {
	t.Helper()
	old := muxEnqueueStall
	muxEnqueueStall = d
	t.Cleanup(func() { muxEnqueueStall = old })
}

// The queue is bounded in bytes; with no drain progress the sub-stream is aborted with the
// internal-error flag set (so the client receives End+Error).
func TestMuxSubQueueByteBoundAndInternalAbort(t *testing.T) {
	setMuxStall(t, 100*time.Millisecond)
	sub := newMuxTCPSubSession()
	chunk := make([]byte, 64<<10)
	n := 0
	for sub.queued.Load()+int64(len(chunk)) <= muxSubMaxQueuedBytes {
		if !sub.enqueue(chunk) {
			t.Fatalf("enqueue %d failed below byte cap", n)
		}
		n++
	}
	if q := sub.queued.Load(); q > muxSubMaxQueuedBytes {
		t.Fatalf("queued %d exceeds cap", q)
	}
	start := time.Now()
	if sub.enqueue(chunk) {
		t.Fatal("enqueue beyond byte cap succeeded without drain")
	}
	if el := time.Since(start); el < 80*time.Millisecond {
		t.Fatalf("aborted without waiting for drain: %v", el)
	}
	if !sub.aborted.Load() || !sub.internalErr.Load() {
		t.Fatal("expected internal-error abort")
	}
	if q := sub.queued.Load(); q != 0 {
		t.Fatalf("abort did not release queued bytes: %d", q)
	}
}

// Drain progress keeps restarting the stall window, so a slow (rate-limited) consumer gets
// backpressure rather than truncation.
func TestMuxSubQueueBackpressureWithSlowDrain(t *testing.T) {
	setMuxStall(t, 150*time.Millisecond)
	sub := newMuxTCPSubSession()
	var got int
	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		for {
			b, ok := sub.dequeue()
			if !ok {
				return
			}
			got += len(b)
			time.Sleep(10 * time.Millisecond) // slow consumer
		}
	}()
	chunk := make([]byte, 64<<10)
	const total = 24 // 1.5 MiB > 512 KiB cap
	for i := 0; i < total; i++ {
		if !sub.enqueue(chunk) {
			t.Fatalf("enqueue %d failed despite drain progress", i)
		}
	}
	sub.closeClientTx()
	<-drainDone
	if got != total*len(chunk) {
		t.Fatalf("drained %d bytes, want %d", got, total*len(chunk))
	}
	if sub.internalErr.Load() || sub.aborted.Load() {
		t.Fatal("slow drain must not abort")
	}
}

// Per-connection budget shared by sub-streams; release on dequeue/abort wakes waiters.
func TestMuxConnBudget(t *testing.T) {
	setMuxStall(t, 2*time.Second)
	b := newMuxConnBudget()
	b.max = 128 << 10
	s1 := newMuxTCPSubSessionWithBudget(b)
	s2 := newMuxTCPSubSessionWithBudget(b)
	chunk := make([]byte, 64<<10)
	if !s1.enqueue(chunk) || !s1.enqueue(chunk) {
		t.Fatal("s1 enqueue within conn budget failed")
	}
	// An empty sub-stream always gets one frame (no starvation by siblings).
	if !s2.enqueue(chunk) {
		t.Fatal("s2 first frame must be admitted")
	}
	res := make(chan bool, 1)
	go func() { res <- s2.enqueue(chunk) }()
	select {
	case <-res:
		t.Fatal("s2 second frame should wait for connection budget")
	case <-time.After(80 * time.Millisecond):
	}
	s1.abort() // releases s1's 128 KiB
	select {
	case ok := <-res:
		if !ok {
			t.Fatal("s2 enqueue failed after budget freed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("s2 not woken by sibling release")
	}
	s2.abort()
	if u := b.used.Load(); u != 0 {
		t.Fatalf("connection budget leak: %d", u)
	}
}

func newMuxTestServer(t *testing.T) (*Server, *stats.UserEntry) {
	t.Helper()
	cfg := config.Default()
	cfg.BanPrivateIP = false
	aclEng := acl.NewEngine(false, "", "", "", nil)
	aclEng.SetPortAndPrivatePolicy("", false)
	tr := stats.NewTracker(cfg)
	users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 21, UUIDOrPass: "b831381d-6324-4d53-ad4f-8cda48b30811"}})
	srv, err := NewServer(cfg, &panel.NodeSpec{Protocol: "vless", ListenIP: "127.0.0.1", ServerPort: 0, Network: "tcp"}, tr, BuildUserIndexForProtocol("vless", users, 0), aclEng)
	if err != nil {
		t.Fatal(err)
	}
	return srv, users[0]
}

type frameLog struct {
	mu     sync.Mutex
	frames [][]byte
}

func (l *frameLog) write(b []byte) error {
	l.mu.Lock()
	l.frames = append(l.frames, append([]byte(nil), b...))
	l.mu.Unlock()
	return nil
}

func (l *frameLog) last() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.frames) == 0 {
		return nil
	}
	return l.frames[len(l.frames)-1]
}

func isMuxEndErr(f []byte) bool {
	return len(f) >= 6 && f[4] == 0x03 && f[5] == 0x02
}

// An internal abort (stalled queue) must be reported with End+Error, both before the dial
// completes and while relaying to a wedged target.
func TestMuxInternalAbortSendsEndError(t *testing.T) {
	srv, user := newMuxTestServer(t)

	t.Run("BeforeDial", func(t *testing.T) {
		sub := newMuxTCPSubSession()
		sub.abortWithError()
		_ = user.AcquireSubStream()
		var log frameLog
		done := make(chan struct{})
		go srv.runMuxTCPSubSession(1, "127.0.0.1", 9, user, sub, log.write, func() {}, func() { close(done) })
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("sub-session did not finish")
		}
		if !isMuxEndErr(log.last()) {
			t.Fatalf("expected End+Error frame, got %x", log.last())
		}
	})

	t.Run("WedgedTarget", func(t *testing.T) {
		setMuxStall(t, 100*time.Millisecond)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		var conns []net.Conn
		var cmu sync.Mutex
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				cmu.Lock()
				conns = append(conns, c) // never read: wedged target
				cmu.Unlock()
			}
		}()
		defer func() {
			cmu.Lock()
			for _, c := range conns {
				_ = c.Close()
			}
			cmu.Unlock()
		}()
		port := uint16(ln.Addr().(*net.TCPAddr).Port)

		sub := newMuxTCPSubSession()
		_ = user.AcquireSubStream()
		var log frameLog
		done := make(chan struct{})
		go srv.runMuxTCPSubSession(2, "127.0.0.1", port, user, sub, log.write, func() {}, func() { close(done) })
		chunk := make([]byte, 64<<10)
		aborted := false
		for i := 0; i < 4096; i++ { // up to 256 MiB; loopback buffers fill long before that
			if !sub.enqueue(chunk) {
				aborted = true
				break
			}
		}
		if !aborted {
			t.Fatal("enqueue never hit backpressure abort against a wedged target")
		}
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("sub-session did not finish after internal abort")
		}
		if !isMuxEndErr(log.last()) {
			t.Fatalf("expected End+Error frame after internal abort, got %x", log.last())
		}
	})
}

// No unconditional 60ms wait before dialing when the New frame carried no payload.
func TestMuxNoFirstPayloadDialsImmediately(t *testing.T) {
	srv, user := newMuxTestServer(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan time.Time, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- time.Now()
			go func() { _, _ = io.Copy(io.Discard, c); _ = c.Close() }()
		}
	}()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(portStr)

	best := time.Hour
	for i := 0; i < 3; i++ {
		sub := newMuxTCPSubSession()
		_ = user.AcquireSubStream()
		done := make(chan struct{})
		start := time.Now()
		go srv.runMuxTCPSubSession(uint16(10+i), "127.0.0.1", uint16(p), user, sub, func([]byte) error { return nil }, func() {}, func() { close(done) })
		select {
		case at := <-accepted:
			if d := at.Sub(start); d < best {
				best = d
			}
		case <-time.After(3 * time.Second):
			t.Fatal("no dial")
		}
		sub.abort()
		<-done
	}
	if best >= 50*time.Millisecond {
		t.Fatalf("dial delayed by first-payload wait: best=%v", best)
	}
}

// ---------------------------------------------------------------------------
// Hysteria2 UDP fragment reassembly (#15)
// ---------------------------------------------------------------------------

func TestHy2FragReassemblerMerge(t *testing.T) {
	r := newHy2FragReassembler()
	if _, _, done := r.add(1, 7, 1, 2, "", []byte("world")); done {
		t.Fatal("done too early")
	}
	addr, merged, done := r.add(1, 7, 0, 2, "1.2.3.4:53", []byte("hello "))
	if !done || addr != "1.2.3.4:53" || string(merged) != "hello world" {
		t.Fatalf("merge: done=%v addr=%q merged=%q", done, addr, merged)
	}
	if r.total != 0 || len(r.frags) != 0 {
		t.Fatalf("state not cleaned: total=%d n=%d", r.total, len(r.frags))
	}
}

func TestHy2FragReassemblerByteCapEvictsOldest(t *testing.T) {
	r := newHy2FragReassembler()
	part := make([]byte, 1200)
	// Many packets, each 255 fragments with one missing -> never complete.
	pkts := 0
	for pkt := uint16(0); pkt < 128; pkt++ {
		for f := uint8(0); f < 254; f++ {
			r.add(1, pkt, f, 255, "", part)
		}
		pkts++
		if r.total > hy2FragMaxBytes {
			t.Fatalf("buffered %d bytes > cap %d", r.total, hy2FragMaxBytes)
		}
	}
	sum := 0
	for _, fa := range r.frags {
		sum += fa.bytes
	}
	if sum != r.total {
		t.Fatalf("accounting mismatch: sum=%d total=%d", sum, r.total)
	}
	if _, ok := r.frags[uint64(1)<<32|0]; ok {
		t.Fatal("oldest packet should have been evicted")
	}
	if _, ok := r.frags[uint64(1)<<32|127]; !ok {
		t.Fatal("newest packet should be retained")
	}
}

func TestHy2FragReassemblerCountCapEvictsOldest(t *testing.T) {
	r := newHy2FragReassembler()
	base := time.Now()
	for pkt := uint16(0); pkt < hy2FragMaxPending; pkt++ {
		r.add(2, pkt, 0, 2, "", []byte{1})
		// Make creation order explicit and independent of clock resolution; pkt 5 is the oldest.
		age := time.Duration(hy2FragMaxPending-int(pkt)) * time.Millisecond
		if pkt == 5 {
			age = time.Second
		}
		r.frags[uint64(2)<<32|uint64(pkt)].created = base.Add(-age)
	}
	r.add(2, 9999, 0, 2, "", []byte{1})
	if len(r.frags) != hy2FragMaxPending {
		t.Fatalf("pending=%d want %d", len(r.frags), hy2FragMaxPending)
	}
	if _, ok := r.frags[uint64(2)<<32|5]; ok {
		t.Fatal("oldest entry (pkt 5) should have been evicted")
	}
	if _, ok := r.frags[uint64(2)<<32|9999]; !ok {
		t.Fatal("new entry missing")
	}
}

func TestHy2FragReassemblerRejectsOversizedPacket(t *testing.T) {
	r := newHy2FragReassembler()
	part := make([]byte, 1400)
	for f := uint8(0); f < 60; f++ { // 60 x 1400 = 84000 > 65535
		r.add(3, 1, f, 61, "", part)
	}
	if r.total > hy2FragMaxPacket {
		t.Fatalf("oversized reassembly buffered %d bytes", r.total)
	}
}
