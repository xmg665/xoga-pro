package protocol

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/panel"
	"github.com/xmg665/xoga/internal/stats"
)

// ---------------------------------------------------------------------------
// Fix 1: AnyTLS session-budget eviction after peer cmdFIN & per-stream stall timer
// ---------------------------------------------------------------------------

func TestR3AnyTLSEvictAfterPeerFINAndPerStreamStallTimer(t *testing.T) {
	t.Run("EvictPeerFINWedgedStreamsNotHealthy", func(t *testing.T) {
		setAnyTLSTimers(t, 80*time.Millisecond, 15*time.Millisecond)
		sess := newTestAnyTLSSession(t)

		// 32 streams receive cmdSYN + 256 KiB cmdPSH + cmdFIN into wedged targets:
		// finFromPeer removes them from sess.streams and sets peerEOF=true while their
		// 8 MiB remains buffered in sess.rxBuffered.
		nWedged := anytlsSessionRxBudget / anytlsStreamRxCap
		wedged := make([]*anytlsStream, 0, nWedged)
		for i := 0; i < nWedged; i++ {
			id := uint32(i + 1)
			st := mustOpen(t, sess, id)
			st.pushRx(make([]byte, anytlsStreamRxCap))
			sess.finFromPeer(id)
			if sess.getStream(id) != nil {
				t.Fatalf("stream %d still in sess.streams after finFromPeer", id)
			}
			wedged = append(wedged, st)
		}
		if got := sess.rxBuffered.Load(); got != anytlsSessionRxBudget {
			t.Fatalf("rxBuffered after finFromPeer = %d, want %d", got, anytlsSessionRxBudget)
		}

		// Healthy stream arrives and needs 32 KiB of session budget: evictLargestStreamsFor
		// must scan liveStreams, evict one peer-FIN'd wedged stream, and keep healthy alive.
		healthy := mustOpen(t, sess, 9001)
		want := fillPattern(32<<10, 0x42)
		done := pushAsync(healthy, want)
		expectDone(t, done, "healthy stream unblocked by evicting peer-FIN'd wedged stream")

		if healthy.localClose || healthy.peerEOF {
			t.Fatal("healthy stream was killed instead of evicting peer-FIN'd wedged stream")
		}
		got := make([]byte, len(want))
		if _, err := io.ReadFull(healthy, got); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("healthy stream read mismatch: err=%v", err)
		}

		// Evicting an already peer-EOF'd stream must NOT emit a duplicate/spurious cmdFIN.
		select {
		case f := <-sess.ctrlCh:
			t.Fatalf("unexpected control frame after evicting peer-EOF stream: cmd=%d sid=%d", f.cmd, f.streamID)
		default:
		}

		// Locally closing remaining streams removes them from liveStreams and returns all budget.
		_ = healthy.Close()
		for _, st := range wedged {
			_ = st.Close()
		}
		sess.streamsMu.RLock()
		remLive := len(sess.liveStreams)
		sess.streamsMu.RUnlock()
		if remLive != 0 {
			t.Fatalf("liveStreams not empty after Close: %d remaining", remLive)
		}
		if rem := sess.rxBuffered.Load(); rem != 0 {
			t.Fatalf("rxBuffered leak after Close: %d", rem)
		}
	})

	t.Run("SiblingDrainDoesNotPostponePerStreamCapStall", func(t *testing.T) {
		setAnyTLSTimers(t, 100*time.Millisecond, 15*time.Millisecond)
		sess := newTestAnyTLSSession(t)

		wedged := mustOpen(t, sess, 1)
		wedged.pushRx(make([]byte, anytlsStreamRxCap))

		sibling := mustOpen(t, sess, 2)
		sibling.pushRx(make([]byte, 64<<10))

		stopTrickle := make(chan struct{})
		var trickleWG sync.WaitGroup
		trickleWG.Add(1)
		go func() {
			defer trickleWG.Done()
			var tiny [64]byte
			tk := time.NewTicker(15 * time.Millisecond)
			defer tk.Stop()
			for {
				select {
				case <-stopTrickle:
					return
				case <-tk.C:
					_, _ = sibling.Read(tiny[:])
				}
			}
		}()

		start := time.Now()
		done := pushAsync(wedged, make([]byte, 1024))
		expectDone(t, done, "wedged per-stream cap stall kill")
		elapsed := time.Since(start)
		close(stopTrickle)
		trickleWG.Wait()

		if elapsed >= 350*time.Millisecond {
			t.Fatalf("sibling drains postponed per-stream stall kill: took %v (stall=100ms)", elapsed)
		}
		if !wedged.localClose {
			t.Fatal("expected wedged stream to be aborted on per-stream cap stall")
		}
		_ = sibling.Close()
	})

	t.Run("TrickleDrainDoesNotPostponeSessionBudgetEviction", func(t *testing.T) {
		setAnyTLSTimers(t, 100*time.Millisecond, 15*time.Millisecond)
		sess := newTestAnyTLSSession(t)

		nFull := anytlsSessionRxBudget / anytlsStreamRxCap
		streams := make([]*anytlsStream, 0, nFull)
		for i := 0; i < nFull; i++ {
			st := mustOpen(t, sess, uint32(i+1))
			st.pushRx(make([]byte, anytlsStreamRxCap))
			streams = append(streams, st)
		}
		trickle := streams[nFull-1]

		stopTrickle := make(chan struct{})
		var trickleWG sync.WaitGroup
		trickleWG.Add(1)
		go func() {
			defer trickleWG.Done()
			var tiny [64]byte
			tk := time.NewTicker(15 * time.Millisecond)
			defer tk.Stop()
			for {
				select {
				case <-stopTrickle:
					return
				case <-tk.C:
					// Drains only 64 B per tick (<< 32 KiB needed by healthy).
					_, _ = trickle.Read(tiny[:])
				}
			}
		}()

		healthy := mustOpen(t, sess, 9900)
		want := fillPattern(32<<10, 0x7A)
		start := time.Now()
		done := pushAsync(healthy, want)
		expectDone(t, done, "session budget eviction despite tiny sibling trickle")
		elapsed := time.Since(start)
		close(stopTrickle)
		trickleWG.Wait()

		if elapsed >= 350*time.Millisecond {
			t.Fatalf("tiny trickle drains postponed evictLargestStreamsFor: took %v (stall=100ms)", elapsed)
		}
		if healthy.localClose || healthy.rxBuf.Len() != len(want) {
			t.Fatalf("healthy stream state invalid: closed=%v buffered=%d", healthy.localClose, healthy.rxBuf.Len())
		}
		_ = healthy.Close()
		for _, st := range streams {
			_ = st.Close()
		}
	})
}

// ---------------------------------------------------------------------------
// Fix 2: Mux.Cool enqueue sibling wakeup timer reset & no spurious End(sid, false)
// ---------------------------------------------------------------------------

func TestR3MuxCoolEnqueueTimerAndNoSpuriousEndOnAbort(t *testing.T) {
	t.Run("PerStreamCapIgnoresSiblingConnSpaceWakeups", func(t *testing.T) {
		setMuxStall(t, 100*time.Millisecond)
		b := newMuxConnBudget()
		wedged := newMuxTCPSubSessionWithBudget(b)
		sibling := newMuxTCPSubSessionWithBudget(b)

		chunk := make([]byte, 64<<10)
		for wedged.queued.Load()+int64(len(chunk)) <= muxSubMaxQueuedBytes {
			if !wedged.enqueue(chunk) {
				t.Fatal("setup enqueue on wedged failed")
			}
		}

		stopSibling := make(chan struct{})
		var sibWG sync.WaitGroup
		sibWG.Add(1)
		go func() {
			defer sibWG.Done()
			small := make([]byte, 1024)
			tk := time.NewTicker(15 * time.Millisecond)
			defer tk.Stop()
			for {
				select {
				case <-stopSibling:
					return
				case <-tk.C:
					if sibling.enqueue(small) {
						_, _ = sibling.dequeue()
					}
				}
			}
		}()

		start := time.Now()
		ok := wedged.enqueue(chunk)
		elapsed := time.Since(start)
		close(stopSibling)
		sibWG.Wait()
		sibling.abort()

		if ok {
			t.Fatal("wedged enqueue beyond per-stream cap should fail")
		}
		if elapsed >= 320*time.Millisecond {
			t.Fatalf("sibling connSpace wakeups reset wedged stall timer: took %v (stall=100ms)", elapsed)
		}
		if !wedged.aborted.Load() || !wedged.internalErr.Load() {
			t.Fatal("expected wedged sub-session to abort with internalErr")
		}
	})

	t.Run("ConnBudgetTrickleDoesNotPostponeEviction", func(t *testing.T) {
		setMuxStall(t, 100*time.Millisecond)
		b := newMuxConnBudget()
		b.max = 256 << 10

		wedged := newMuxTCPSubSessionWithBudget(b)
		trickle := newMuxTCPSubSessionWithBudget(b)
		healthy := newMuxTCPSubSessionWithBudget(b)

		// wedged holds 240 KiB, trickle holds 16 x 1 KiB = 16 KiB => total 256 KiB == b.max.
		if !wedged.enqueue(make([]byte, 240<<10)) {
			t.Fatal("wedged setup failed")
		}
		for i := 0; i < 16; i++ {
			if !trickle.enqueue(make([]byte, 1024)) {
				t.Fatal("trickle setup failed")
			}
		}

		// First frame into empty healthy queue succeeds (used=272 KiB); second 32 KiB frame needs >=48 KiB freed.
		if !healthy.enqueue(make([]byte, 16<<10)) {
			t.Fatal("healthy first frame failed")
		}

		stopTrickle := make(chan struct{})
		var trWG sync.WaitGroup
		trWG.Add(1)
		go func() {
			defer trWG.Done()
			tk := time.NewTicker(15 * time.Millisecond)
			defer tk.Stop()
			for {
				select {
				case <-stopTrickle:
					return
				case <-tk.C:
					_, ok := trickle.dequeue()
					if !ok {
						return
					}
				}
			}
		}()

		start := time.Now()
		ok := healthy.enqueue(make([]byte, 32<<10))
		elapsed := time.Since(start)
		close(stopTrickle)
		trickle.closeClientTx()
		trWG.Wait()

		if !ok {
			t.Fatal("healthy second frame should succeed after evicting wedged sibling")
		}
		if elapsed >= 320*time.Millisecond {
			t.Fatalf("sibling trickle drains reset healthy stall timer: took %v (stall=100ms)", elapsed)
		}
		if !wedged.aborted.Load() || !wedged.internalErr.Load() {
			t.Fatal("expected wedged sibling to be evicted with internalErr")
		}
		healthy.abort()
		trickle.abort()
	})

	t.Run("AbortDoesNotEmitSpuriousDataOrCleanEndOnSIDReuse", func(t *testing.T) {
		echoTCP, _ := startEchoTCPAndUDP(t)

		// Backend #1 holds connection open until closed (simulating stream 1 aborted by client).
		holdLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer holdLn.Close()
		accepted1 := make(chan struct{}, 4)
		releaseHold := make(chan struct{})
		defer close(releaseHold)
		go func() {
			for {
				c, err := holdLn.Accept()
				if err != nil {
					return
				}
				select {
				case accepted1 <- struct{}{}:
				default:
				}
				go func(conn net.Conn) {
					defer conn.Close()
					<-releaseHold
				}(c)
			}
		}()
		holdPort := uint16(holdLn.Addr().(*net.TCPAddr).Port)

		// 1. Direct runMuxTCPSubSession check: client abort (internalErr=false) must emit 0 frames.
		srv, user := newMuxTestServer(t)
		sub := newMuxTCPSubSession()
		_ = user.AcquireSubStream()
		var directFrames frameLog
		done := make(chan struct{})
		go srv.runMuxTCPSubSession(7, "127.0.0.1", holdPort, user, sub, directFrames.write, nil, func() {
			close(done)
		})
		select {
		case <-accepted1:
		case <-time.After(2 * time.Second):
			t.Fatal("hold backend did not accept")
		}
		time.Sleep(15 * time.Millisecond) // ensure download loop is blocked inside remoteConn.Read
		sub.abort()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("runMuxTCPSubSession did not exit after sub.abort()")
		}
		directFrames.mu.Lock()
		nFrames := len(directFrames.frames)
		directFrames.mu.Unlock()
		if nFrames != 0 {
			t.Fatalf("client-initiated sub.abort() emitted %d spurious frame(s): last=%x", nFrames, directFrames.last())
		}

		// 2. End-to-end VLESS Mux SID reuse: abort sid=7 and immediately open new stream sid=7 -> echoTCP.
		vPort := freeLocalPort(t, "tcp")
		cfg := config.Default()
		cfg.BanPrivateIP = false
		cfg.ListenIP = "127.0.0.1"
		cfg.ListenPort = vPort
		aclEng := acl.NewEngine(false, "", "", "", nil)
		aclEng.SetPortAndPrivatePolicy("", false)
		tr := stats.NewTracker(cfg)
		users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{
			{ID: 301, UUIDOrPass: "b831381d-6324-4d53-ad4f-8cda48b30811", RemainBytes: -1},
		})
		muxSrv, err := NewServer(cfg, &panel.NodeSpec{
			Protocol: "vless", ListenIP: "127.0.0.1", ServerPort: vPort, Network: "tcp",
		}, tr, BuildUserIndexForProtocol("vless", users, 0), aclEng)
		if err != nil {
			t.Fatal(err)
		}
		if err := muxSrv.Start(); err != nil {
			t.Fatal(err)
		}
		defer muxSrv.Close()

		cli, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(vPort)))
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()

		var vhdr bytes.Buffer
		vhdr.WriteByte(0x00)
		vhdr.Write(users[0].UUIDBytes[:])
		vhdr.WriteByte(0x00)
		vhdr.WriteByte(0x03) // CmdMux
		vhdr.Write(encodeMuxClientTCPNew(7, [4]byte{127, 0, 0, 1}, holdPort, nil))
		if _, err := cli.Write(vhdr.Bytes()); err != nil {
			t.Fatal(err)
		}
		select {
		case <-accepted1:
		case <-time.After(2 * time.Second):
			t.Fatal("mux stream 1 did not dial hold backend")
		}
		time.Sleep(15 * time.Millisecond)

		// Send client End+Error for sid=7 and immediately reuse sid=7 for a new stream to echoTCP!
		var reuse bytes.Buffer
		reuse.Write(encodeMuxTCPEndFrame(7, true))
		reuse.Write(encodeMuxClientTCPNew(7, [4]byte{127, 0, 0, 1}, echoTCP, []byte("reuse-part-1:")))
		if _, err := cli.Write(reuse.Bytes()); err != nil {
			t.Fatal(err)
		}
		// Give old sid=7 goroutine time to unwind; if it emitted End(7, false) it would tear down new sid=7 on client!
		time.Sleep(40 * time.Millisecond)
		if _, err := cli.Write(encodeMuxClientTCPKeep(7, []byte("reuse-part-2"))); err != nil {
			t.Fatal(err)
		}

		_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
		var respHdr [2]byte
		if _, err := io.ReadFull(cli, respHdr[:]); err != nil {
			t.Fatal(err)
		}
		var echoed bytes.Buffer
		wantEcho := "reuse-part-1:reuse-part-2"
		for echoed.Len() < len(wantEcho) {
			var mlenBuf [2]byte
			if _, err := io.ReadFull(cli, mlenBuf[:]); err != nil {
				t.Fatalf("read mux frame len: %v", err)
			}
			mlen := int(binary.BigEndian.Uint16(mlenBuf[:]))
			mbuf := make([]byte, mlen)
			if _, err := io.ReadFull(cli, mbuf); err != nil {
				t.Fatal(err)
			}
			sid := binary.BigEndian.Uint16(mbuf[0:2])
			status := mbuf[2]
			opt := mbuf[3]
			if sid == 7 && status == 0x03 {
				t.Fatalf("received spurious End(sid=7, opt=0x%02x) from aborted previous sub-session!", opt)
			}
			if (opt & 0x01) != 0 {
				var dlenBuf [2]byte
				if _, err := io.ReadFull(cli, dlenBuf[:]); err != nil {
					t.Fatal(err)
				}
				data := make([]byte, binary.BigEndian.Uint16(dlenBuf[:]))
				if _, err := io.ReadFull(cli, data); err != nil {
					t.Fatal(err)
				}
				if sid == 7 {
					echoed.Write(data)
				}
			}
		}
		if echoed.String() != wantEcho {
			t.Fatalf("reused sid=7 echoed %q, want %q", echoed.String(), wantEcho)
		}
	})
}

// ---------------------------------------------------------------------------
// Fix 3: VMess scan guard & legacyRing lock-free HMAC-MD5 precomputation
// ---------------------------------------------------------------------------

type spoofedAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c *spoofedAddrConn) RemoteAddr() net.Addr { return c.remote }

func makeUUIDString(i int) string {
	var b [16]byte
	binary.BigEndian.PutUint64(b[0:8], uint64(0x55AA000000000000)+uint64(i))
	binary.BigEndian.PutUint64(b[8:16], splitMix64(uint64(i+1)))
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func buildLegacyVMessRequest(user *stats.UserEntry, alter bool, dstHost string, dstPort uint16, payload []byte) ([]byte, [16]byte, [16]byte) {
	var stamp [8]byte
	binary.BigEndian.PutUint64(stamp[:], uint64(time.Now().Unix()))
	id := user.UUIDBytes
	if alter {
		id = nextVMessAlterID(id)
	}
	auth := hmacMD5Stamp(id, stamp)
	cmdKey := vmessCmdKey(user.UUIDBytes)
	iv := md5.Sum(bytes.Repeat(stamp[:], 4))
	blk, _ := aes.NewCipher(cmdKey[:])

	header := make([]byte, 42)
	header[0] = 1
	_, _ = rand.Read(header[1:33])
	header[33] = 9
	header[35] = 5 // SecurityTypeNone rawStream for crisp test framing
	header[37] = 1 // TCP
	binary.BigEndian.PutUint16(header[38:40], dstPort)
	header[40] = 2
	header[41] = byte(len(dstHost))
	header = append(header, dstHost...)
	sum := fnv.New32a()
	_, _ = sum.Write(header)
	header = sum.Sum(header)

	reqKey, reqIV := [16]byte(header[17:33]), [16]byte(header[1:17])
	respKey := md5.Sum(reqKey[:])
	respIV := md5.Sum(reqIV[:])
	cipher.NewCFBEncrypter(blk, iv[:]).XORKeyStream(header, header)

	wire := make([]byte, 0, 16+len(header)+len(payload))
	wire = append(wire, auth[:]...)
	wire = append(wire, header...)
	wire = append(wire, payload...)
	return wire, respKey, respIV
}

func TestR3VMessScanGuardAndLockFreeLegacyRing(t *testing.T) {
	t.Run("VMessScanGuardLimitsAndLoopbackExemption", func(t *testing.T) {
		if vmessScan.rate != 500_000 || vmessScan.burst != 1_000_000 || vmessScan.failLimit != 32 || vmessScan.failWindow != 10 {
			t.Fatalf("unexpected default vmessScan params: rate=%v burst=%v failLimit=%d failWindow=%d",
				vmessScan.rate, vmessScan.burst, vmessScan.failLimit, vmessScan.failWindow)
		}

		g := newVMessScanGuard(500_000, 10_000, 32, 3600)
		src := netip.MustParseAddr("203.0.113.88")
		for i := 0; i < 32; i++ {
			if !g.begin(src, 100) {
				t.Fatalf("scan %d (<32) unexpectedly denied", i)
			}
			g.end(src, 100, false, 100)
		}
		if g.begin(src, 100) {
			t.Fatal("33rd failed scan from non-loopback IP must be rate-limited")
		}
		if !g.begin(netip.MustParseAddr("198.51.100.12"), 100) {
			t.Fatal("unrelated IP should still be admitted")
		}
		g.end(netip.MustParseAddr("198.51.100.12"), 1, true, 100)

		// Loopback and invalid/pipe addresses are exempt from per-IP failure cap.
		for _, exempt := range []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1"), {}} {
			for i := 0; i < 64; i++ {
				if !g.begin(exempt, 1) {
					t.Fatalf("exempt addr %v denied at iter %d", exempt, i)
				}
				g.end(exempt, 1, false, 1)
			}
		}

		// IPv6 /64 prefix aggregation.
		v6a := netip.MustParseAddr("2001:db8:abcd:ef01::1")
		v6b := netip.MustParseAddr("2001:db8:abcd:ef01:9999::2")
		for i := 0; i < 32; i++ {
			g.end(v6a, 1, false, 1)
		}
		if g.begin(v6b, 1) {
			t.Fatal("IPv6 /64 prefix should share per-source failure limit")
		}

		// Global token bucket exhaustion & recovery.
		g.charge(100_000)
		if g.begin(netip.MustParseAddr("127.0.0.1"), 100) {
			t.Fatal("exhausted global token bucket must reject scans")
		}
		g.charge(-100_000)
		if !g.begin(netip.MustParseAddr("127.0.0.1"), 100) {
			t.Fatal("global token bucket must admit after refund")
		}
	})

	t.Run("HandshakeGuardColdAEADAndLegacyFallback", func(t *testing.T) {
		cfg := config.Default()
		cfg.ApplyKV("vmess_auth_mode", "auto")
		cfg.ApplyKV("vmess_legacy_users", "300:1")
		tr := stats.NewTracker(cfg)

		const nUsers = 300 // > 256 triggers vmessScan on cold AEAD fallback
		specs := make([]stats.SyncUserSpec, nUsers)
		for i := 0; i < nUsers; i++ {
			specs[i] = stats.SyncUserSpec{ID: i + 1, UUIDOrPass: makeUUIDString(i), RemainBytes: -1}
		}
		users, _, _, _ := tr.ReconcileUsers(specs)
		idx := BuildUserIndexForProtocol("vmess", users, 0)

		srv, err := NewServer(cfg, &panel.NodeSpec{
			Protocol: "vmess", ListenIP: "127.0.0.1", ServerPort: 0, Network: "tcp",
		}, tr, idx, acl.NewEngine(false, "", "", "", nil))
		if err != nil {
			t.Fatal(err)
		}
		srv.legacy.refresh(idx, time.Now().Unix())

		savedGuard := vmessScan
		vmessScan = newVMessScanGuard(500_000, 1_000_000, 32, 3600)
		t.Cleanup(func() { vmessScan = savedGuard })

		// 1. 40 legitimate legacy alterID=1 handshakes on a >256-user node from a non-loopback IP
		// must NOT increment per-IP failed scan count even though cold AEAD scan misses first!
		legitIP := &net.TCPAddr{IP: net.ParseIP("198.51.100.55"), Port: 40000}
		legacyUser := users[299] // ID=300
		for i := 0; i < 40; i++ {
			wire, _, _ := buildLegacyVMessRequest(legacyUser, true, "example.com", 80, nil)
			c1, c2 := net.Pipe()
			go func() {
				_, _ = c2.Write(wire)
				_ = c2.Close()
			}()
			vmConn, gotUser, _, _, _, reason := srv.handshakeVMess(&spoofedAddrConn{Conn: c1, remote: legitIP})
			if vmConn != nil {
				_ = vmConn.Close()
			}
			_ = c1.Close()
			if reason != "" || gotUser == nil || gotUser.ID != 300 {
				t.Fatalf("legit legacy handshake #%d failed: reason=%q", i+1, reason)
			}
		}

		// 2. Attacker from 203.0.113.99 sending 32 garbage probes hits both >256 cold AEAD scan
		// and readLegacyVMessHeader, recording exactly 1 failure per probe -> 33rd probe is blocked!
		attackerAddr := &net.TCPAddr{IP: net.ParseIP("203.0.113.99"), Port: 50000}
		attackerIP := netip.MustParseAddr("203.0.113.99")
		for i := 0; i < 32; i++ {
			if !vmessScan.begin(attackerIP, 0) {
				t.Fatalf("attacker IP blocked prematurely before 32 failures (at i=%d)", i)
			}
			vmessScan.charge(0, 0) // undo no-op check
			c1, c2 := net.Pipe()
			go func(iter int) {
				var probe [16]byte
				binary.BigEndian.PutUint64(probe[:8], uint64(0xDEAD0000+iter))
				_, _ = c2.Write(probe[:])
				_ = c2.Close()
			}(i)
			_, _, _, _, _, reason := srv.handshakeVMess(&spoofedAddrConn{Conn: c1, remote: attackerAddr})
			_ = c1.Close()
			if reason == "" {
				t.Fatal("garbage probe unexpectedly matched")
			}
		}
		if vmessScan.begin(attackerIP, 1) {
			t.Fatal("attacker IP must be blocked by vmessScan after 32 failed handshakes")
		}
		// Valid alterID=1 handshake from blocked attackerIP is now denied before scanning!
		{
			wire, _, _ := buildLegacyVMessRequest(legacyUser, true, "example.com", 80, nil)
			c1, c2 := net.Pipe()
			go func() {
				_, _ = c2.Write(wire)
				_ = c2.Close()
			}()
			vmConn, _, _, _, _, reason := srv.handshakeVMess(&spoofedAddrConn{Conn: c1, remote: attackerAddr})
			if vmConn != nil {
				_ = vmConn.Close()
			}
			_ = c1.Close()
			if reason == "" {
				t.Fatal("expected blocked attackerIP to skip readLegacyVMessHeader scan")
			}
		}

		// 3. Exhaust global vmessScan budget: hot/IP-hinted AEAD user and O(1) auto-ring primary legacy
		// user STILL succeed, while unhinted cold AEAD user and alterID scan are rejected!
		hotIdx := 10
		hotEntry := &idx.VMessUsers[hotIdx]
		srv.hotRing.Promote(hotIdx)

		vmessScan.charge(math.MaxInt32)
		defer vmessScan.charge(-math.MaxInt32)

		// O(1) auto-mode primary legacy user succeeds while vmessScan is exhausted.
		{
			wire, _, _ := buildLegacyVMessRequest(users[50], false, "example.com", 80, nil)
			c1, c2 := net.Pipe()
			go func() {
				_, _ = c2.Write(wire)
				_ = c2.Close()
			}()
			vmConn, gotUser, _, _, _, reason := srv.handshakeVMess(c1)
			if vmConn != nil {
				_ = vmConn.Close()
			}
			_ = c1.Close()
			if reason != "" || gotUser == nil || gotUser.ID != 51 {
				t.Fatalf("auto legacyRing O(1) user failed under exhausted vmessScan: reason=%q", reason)
			}
		}

		// Hot-ring AEAD user succeeds while vmessScan is exhausted.
		makeAEADWire := func(u *VMessUserEntry) []byte {
			var reqKey, reqIV, rand4, authID [16]byte
			var connNonce [8]byte
			_, _ = rand.Read(reqKey[:])
			_, _ = rand.Read(reqIV[:])
			_, _ = rand.Read(rand4[:])
			_, _ = rand.Read(connNonce[:])
			u.AuthBlock.Encrypt(authID[:], makeAuthIDPlain(rand4[:4]))
			var cmdPlain bytes.Buffer
			cmdPlain.WriteByte(0x01)
			cmdPlain.Write(reqIV[:])
			cmdPlain.Write(reqKey[:])
			cmdPlain.WriteByte(0x21)
			cmdPlain.WriteByte(0x01)
			cmdPlain.WriteByte(0x05)
			cmdPlain.WriteByte(0x00)
			cmdPlain.WriteByte(0x01)
			_ = binary.Write(&cmdPlain, binary.BigEndian, uint16(80))
			cmdPlain.Write([]byte{0x01, 127, 0, 0, 1})
			appendFNV1a32(&cmdPlain)
			return sealVMessReqHeader(u.CmdKey, authID, connNonce, cmdPlain.Bytes())
		}
		{
			wire := makeAEADWire(hotEntry)
			c1, c2 := net.Pipe()
			go func() {
				_, _ = c2.Write(wire)
				_ = c2.Close()
			}()
			vmConn, gotUser, _, _, _, reason := srv.handshakeVMess(c1)
			if vmConn != nil {
				_ = vmConn.Close()
			}
			_ = c1.Close()
			if reason != "" || gotUser == nil || gotUser.ID != hotEntry.User.ID {
				t.Fatalf("hotRing AEAD user failed under exhausted vmessScan: reason=%q", reason)
			}
		}

		// Cold unhinted AEAD user #250 is rejected while vmessScan is exhausted.
		{
			wire := makeAEADWire(&idx.VMessUsers[250])
			c1, c2 := net.Pipe()
			go func() {
				_, _ = c2.Write(wire)
				_ = c2.Close()
			}()
			vmConn, _, _, _, _, reason := srv.handshakeVMess(c1)
			if vmConn != nil {
				_ = vmConn.Close()
			}
			_ = c1.Close()
			if reason == "" {
				t.Fatal("cold AEAD user scan should be skipped while global vmessScan budget is exhausted")
			}
		}
	})

	t.Run("LegacyRingOffLockHMACPrecomputation", func(t *testing.T) {
		const nInitial = 200
		const nChurn = 1500
		cfg := config.Default()
		tr := stats.NewTracker(cfg)

		initSpecs := make([]stats.SyncUserSpec, nInitial)
		for i := 0; i < nInitial; i++ {
			initSpecs[i] = stats.SyncUserSpec{ID: i + 1, UUIDOrPass: makeUUIDString(i), RemainBytes: -1}
		}
		initUsers, _, _, _ := tr.ReconcileUsers(initSpecs)
		initIdx := BuildUserIndexForProtocol("vmess", initUsers, 0)

		var ring legacyRing
		now := time.Now().Unix()

		initUUIDs := make([][16]byte, nInitial)
		for i, u := range initUsers {
			initUUIDs[i] = u.UUIDBytes
		}

		// 1. Prove advance() full 241s rebuild runs HMAC precomputation while r.mu.RLock() is held!
		ring.applyUUIDDiff(initUUIDs, nil)
		ring.mu.RLock()
		rebuildDone := make(chan time.Duration, 1)
		go func() {
			ring.advance(now)
			rebuildDone <- 0
		}()
		// Give advance() time to finish off-lock 200*241 = 48,200 HMAC-MD5s while we hold RLock.
		time.Sleep(60 * time.Millisecond)
		unlockAt := time.Now()
		ring.mu.RUnlock()
		select {
		case <-rebuildDone:
			postUnlock := time.Since(unlockAt)
			if postUnlock > 100*time.Millisecond {
				t.Fatalf("advance rebuild held Lock too long after RUnlock: %v", postUnlock)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("advance rebuild deadlocked")
		}

		// 2. Prove applyUUIDDiff (single batch <=256) precomputes HMACs while r.mu.RLock() is held!
		extraBatch := make([][16]byte, 200)
		for i := range extraBatch {
			binary.BigEndian.PutUint64(extraBatch[i][:8], uint64(0x99000000+i))
		}
		ring.mu.RLock()
		diffDone := make(chan struct{})
		go func() {
			ring.applyUUIDDiff(extraBatch, nil)
			close(diffDone)
		}()
		time.Sleep(60 * time.Millisecond)
		unlockAt = time.Now()
		ring.mu.RUnlock()
		select {
		case <-diffDone:
			if postUnlock := time.Since(unlockAt); postUnlock > 100*time.Millisecond {
				t.Fatalf("applyUUIDDiff held Lock too long after RUnlock: %v", postUnlock)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("applyUUIDDiff deadlocked")
		}

		// 3. Concurrent lookups during multi-batch 1,500-UUID add/remove churn (~360k HMACs each way).
		churnUUIDs := make([][16]byte, nChurn)
		for i := range churnUUIDs {
			binary.BigEndian.PutUint64(churnUUIDs[i][:8], uint64(0xCC000000+i))
			binary.BigEndian.PutUint64(churnUUIDs[i][8:], uint64(i*31+7))
		}

		var stamp [8]byte
		binary.BigEndian.PutUint64(stamp[:], uint64(now))
		targetAuth := hmacMD5Stamp(initUsers[0].UUIDBytes, stamp)

		stopLookups := make(chan struct{})
		var lookupCount atomic.Int64
		var rwg sync.WaitGroup
		for g := 0; g < 6; g++ {
			rwg.Add(1)
			go func() {
				defer rwg.Done()
				for {
					select {
					case <-stopLookups:
						return
					default:
						entry, _, ok := ring.lookup(initIdx, targetAuth)
						if !ok || entry.User.ID != 1 {
							t.Errorf("concurrent lookup failed during applyUUIDDiff: ok=%v", ok)
							return
						}
						lookupCount.Add(1)
					}
				}
			}()
		}

		ring.applyUUIDDiff(churnUUIDs, extraBatch)
		ring.applyUUIDDiff(nil, churnUUIDs)
		close(stopLookups)
		rwg.Wait()

		if lookupCount.Load() == 0 {
			t.Fatal("expected concurrent lookups to execute during applyUUIDDiff")
		}
		// Verify removed churnUUIDs are gone and retained initUsers still match across window.
		removedAuth := hmacMD5Stamp(churnUUIDs[0], stamp)
		ring.mu.RLock()
		_, stillIndexed := ring.uuidToIdx[churnUUIDs[0]]
		ring.mu.RUnlock()
		if stillIndexed {
			t.Fatal("removed UUID remained in uuidToIdx")
		}
		if _, _, ok := ring.lookup(initIdx, removedAuth); ok {
			t.Fatal("removed UUID unexpectedly matched")
		}
		if e, _, ok := ring.lookup(initIdx, targetAuth); !ok || e.User.ID != 1 {
			t.Fatal("retained UUID lost after applyUUIDDiff churn")
		}
	})
}
