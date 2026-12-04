package protocol

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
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

// Bug 1: replayFilter 2-step idle rotation race (>= 2*window) must block concurrent
// callers until both stale generations are cleared and active/rotateAt advance, so no
// freshly marked token is ever dropped into an immediately evicted generation.
func TestR2ReplayFilterIdleTwoStepRotationNoBypass(t *testing.T) {
	f := &replayFilter{genBits: 1 << 18, window: 120}
	staleTok := randToken(t, 16)
	if f.CheckAndMark(staleTok) {
		t.Fatal("initial stale token reported as replay")
	}

	const workers = 24
	const rounds = 25
	for r := 0; r < rounds; r++ {
		now := time.Now().Unix()
		// Force idle >= 2*window so next CheckAndMark executes steps == 2.
		f.rotateAt.Store(now - 200)

		toks := make([][]byte, workers)
		for i := range toks {
			toks[i] = randToken(t, 16)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		errs := make(chan error, workers)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(tok []byte) {
				defer wg.Done()
				<-start
				if f.CheckAndMark(tok) {
					errs <- errors.New("fresh post-idle token falsely marked as replay")
				}
			}(toks[i])
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}

		for i, tok := range toks {
			if !f.CheckAndMark(tok) {
				t.Fatalf("round %d worker %d: freshly marked token lost across 2-step idle rotation (replay bypass)", r, i)
			}
		}
		if r == 0 && f.CheckAndMark(staleTok) {
			t.Fatal("stale token survived >= 2*window idle rotation")
		}
	}
}

// Bug 2a: ssScanGuard reserves min(maxCost, burst) upfront and clamps negative debt to -burst
// so concurrent TCP handshakes cannot drive tokens to -M*N.
func TestR2SSScanGuardBurstReservationAndDebtClamp(t *testing.T) {
	g := newSSScanGuard(1000, 1000, 1000, 3600)
	lo := netip.MustParseAddr("127.0.0.1")

	const callers = 100
	const maxCost = 250 // burst=1000 => at most 4 concurrent reservations may pass upfront
	start := make(chan struct{})
	var admitted atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if g.begin(lo, maxCost) {
				admitted.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	got := int(admitted.Load())
	if got < 1 || got > 5 {
		t.Fatalf("expected ~4 concurrent scans admitted by upfront reservation, got %d", got)
	}
	// Each admitted scan matched on the 1st user (tried=1), refunding unused (250 - 1) tokens.
	for i := 0; i < got; i++ {
		g.end(lo, 1, true, maxCost)
	}
	g.mu.Lock()
	tokAfterRefund := g.tokens
	g.mu.Unlock()
	if tokAfterRefund < 990 {
		t.Fatalf("expected unused reservation refund to restore tokens near 1000, got %v", tokAfterRefund)
	}

	// Huge trial count (> burst) must clamp debt at -burst rather than unbounded -M*N.
	if !g.begin(lo, 100_000) {
		t.Fatal("expected single scan to start when bucket is full")
	}
	g.end(lo, 100_000, false, 100_000)
	g.mu.Lock()
	debt := g.tokens
	g.mu.Unlock()
	if debt < -g.burst {
		t.Fatalf("tokens dropped below -burst (%v < %v)", debt, -g.burst)
	}
}

// Bug 2b: non-EIH SS2022 TCP must cache and consult s.ipHints so known client IPs
// authenticate in O(1) and keep working when ssScan budget is exhausted.
func TestR2SS2022TCPIPHintsBypassScanBudget(t *testing.T) {
	echoTCP, _ := startEchoTCPAndUDP(t)
	port := freeLocalPort(t, "tcp")

	cfg := config.Default()
	cfg.ListenIP = "127.0.0.1"
	cfg.ListenPort = port
	tr := stats.NewTracker(cfg)

	const cipherName = "2022-blake3-aes-128-gcm"
	users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{
		{ID: 1, UUIDOrPass: "11111111-1111-4111-8111-111111111111", RemainBytes: -1},
		{ID: 2, UUIDOrPass: "22222222-2222-4222-8222-222222222222", RemainBytes: -1},
		{ID: 3, UUIDOrPass: "33333333-3333-4333-8333-333333333333", RemainBytes: -1},
	})
	idx := BuildUserIndexForCipher("shadowsocks", cipherName, users)
	spec := &panel.NodeSpec{
		Protocol:   "shadowsocks",
		ListenIP:   "127.0.0.1",
		ServerPort: port,
		Network:    "tcp",
		Cipher:     cipherName,
	}
	srv, err := NewServer(cfg, spec, tr, idx, acl.NewEngine(false, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	cs := srv.ssSpec
	roundtripSS2022 := func(masterKey []byte, msg string, wait time.Duration) (string, error) {
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
		if err != nil {
			return "", err
		}
		defer c.Close()

		reqSalt := randToken(t, cs.saltSize)
		var subkey [32]byte
		deriveSSSubkey(cs, masterKey, reqSalt, subkey[:cs.keySize])
		reqAEAD, err := cs.makeAEAD(subkey[:cs.keySize])
		if err != nil {
			return "", err
		}

		var varPlain bytes.Buffer
		varPlain.WriteByte(0x01)
		varPlain.Write([]byte{127, 0, 0, 1})
		_ = binary.Write(&varPlain, binary.BigEndian, echoTCP)
		_ = binary.Write(&varPlain, binary.BigEndian, uint16(0)) // padLen = 0
		varPlain.WriteString(msg)

		var fixedPlain [11]byte
		fixedPlain[0] = 0x00
		binary.BigEndian.PutUint64(fixedPlain[1:9], uint64(time.Now().Unix()))
		binary.BigEndian.PutUint16(fixedPlain[9:11], uint16(varPlain.Len()))

		var n0, n1 [12]byte
		n1[0] = 1
		var wire bytes.Buffer
		wire.Write(reqSalt)
		wire.Write(reqAEAD.Seal(nil, n0[:], fixedPlain[:], nil))
		wire.Write(reqAEAD.Seal(nil, n1[:], varPlain.Bytes(), nil))
		if _, err := c.Write(wire.Bytes()); err != nil {
			return "", err
		}

		_ = c.SetReadDeadline(time.Now().Add(wait))
		srvSalt := make([]byte, cs.saltSize)
		if _, err := io.ReadFull(c, srvSalt); err != nil {
			return "", err
		}
		var respSubkey [32]byte
		deriveSSSubkey(cs, masterKey, srvSalt, respSubkey[:cs.keySize])
		respAEAD, err := cs.makeAEAD(respSubkey[:cs.keySize])
		if err != nil {
			return "", err
		}

		hdrPlainLen := 1 + 8 + cs.saltSize + 2
		hdrEnc := make([]byte, hdrPlainLen+16)
		if _, err := io.ReadFull(c, hdrEnc); err != nil {
			return "", err
		}
		hdrPlain, err := respAEAD.Open(nil, n0[:], hdrEnc, nil)
		if err != nil {
			return "", err
		}
		chunkLen := int(binary.BigEndian.Uint16(hdrPlain[9+cs.saltSize:]))
		chunkEnc := make([]byte, chunkLen+16)
		if _, err := io.ReadFull(c, chunkEnc); err != nil {
			return "", err
		}
		plain, err := respAEAD.Open(nil, n1[:], chunkEnc, nil)
		return string(plain), err
	}

	mk2 := idx.SSUsers[2].MasterKey
	mk1 := idx.SSUsers[1].MasterKey

	// 1st connection populates ipHints for 127.0.0.1 -> user index 2.
	if got, err := roundtripSS2022(mk2, "prime-hint", 2*time.Second); err != nil || got != "prime-hint" {
		t.Fatalf("initial SS2022 roundtrip failed: got=%q err=%v", got, err)
	}

	// Exhaust process-wide ssScan budget.
	ssScan.end(netip.Addr{}, math.MaxInt32, true)
	refunded := false
	refund := func() {
		if !refunded {
			refunded = true
			ssScan.end(netip.Addr{}, -math.MaxInt32, true)
		}
	}
	defer refund()

	// Hinted user 2 must still succeed in O(1) while scan budget is exhausted.
	if got, err := roundtripSS2022(mk2, "via-ip-hint", 2*time.Second); err != nil || got != "via-ip-hint" {
		t.Fatalf("IP-hinted SS2022 user failed when scan budget exhausted: got=%q err=%v", got, err)
	}

	// Unhinted user 1 on same IP misses hint and requires full scan -> must be rejected while exhausted.
	if got, err := roundtripSS2022(mk1, "blocked-scan", 250*time.Millisecond); err == nil {
		t.Fatalf("expected unhinted SS2022 scan to be rejected while budget exhausted, got %q", got)
	}

	refund()
	if got, err := roundtripSS2022(mk1, "after-refund", 2*time.Second); err != nil || got != "after-refund" {
		t.Fatalf("SS2022 scan after refund failed: got=%q err=%v", got, err)
	}
}

// Bug 2c & 2d: ssAEADStreamConn sticky readEOF + async SS UDP user lifetime accounting.
func TestR2SSAEADStreamStickyEOFAndAsyncUDPLifetime(t *testing.T) {
	// 1. Sticky readEOF on ssAEADStreamConn after 0-length EOF chunk while underlying pipe stays open.
	srvRaw, cliRaw := net.Pipe()
	defer srvRaw.Close()
	defer cliRaw.Close()

	cs, err := parseSSCipher("aes-128-gcm")
	if err != nil {
		t.Fatal(err)
	}
	subkey := randToken(t, cs.keySize)
	aead, err := cs.makeAEAD(subkey)
	if err != nil {
		t.Fatal(err)
	}
	ssConn := &ssAEADStreamConn{Conn: srvRaw, cs: cs, readAEAD: aead}
	defer ssConn.Close()

	var nonce [12]byte
	var wire bytes.Buffer
	msg := []byte("ss-payload-before-eof")
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(msg)))
	wire.Write(aead.Seal(nil, nonce[:], lb[:], nil))
	incNonce(&nonce)
	wire.Write(aead.Seal(nil, nonce[:], msg, nil))
	incNonce(&nonce)
	// 0-length EOF chunk header (cliRaw intentionally remains open afterwards!)
	lb = [2]byte{0, 0}
	wire.Write(aead.Seal(nil, nonce[:], lb[:], nil))

	go func() {
		_, _ = cliRaw.Write(wire.Bytes())
	}()

	buf := make([]byte, 64)
	n, err := ssConn.Read(buf)
	if err != nil || !bytes.Equal(buf[:n], msg) {
		t.Fatalf("1st Read got (%q, %v), want %q", buf[:n], err, msg)
	}
	if n, err = ssConn.Read(buf); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("2nd Read got (%d, %v), want (0, io.EOF)", n, err)
	}
	// 3rd Read must return (0, io.EOF) immediately instead of hanging on open cliRaw!
	doneCh := make(chan error, 1)
	go func() {
		_, rerr := ssConn.Read(buf)
		doneCh <- rerr
	}()
	select {
	case rerr := <-doneCh:
		if !errors.Is(rerr, io.EOF) {
			t.Fatalf("3rd Read got %v, want sticky io.EOF", rerr)
		}
	case <-time.After(150 * time.Millisecond):
		t.Fatal("ssAEADStreamConn.Read blocked after EOF instead of latching sticky readEOF")
	}

	// 2. Async SS UDP worker (domain target "localhost" -> asyncSem worker + pipeSSUDPReply)
	// must pin UserEntry lifetime across retirement and preserve upload/download accounting.
	_, echoUDP := startEchoTCPAndUDP(t)
	port := freeLocalPort(t, "tcp+udp")
	cfg := config.Default()
	cfg.ListenIP = "127.0.0.1"
	cfg.ListenPort = port
	tr := stats.NewTracker(cfg)
	users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{
		{ID: 88, UUIDOrPass: "ss-udp-async-secret", RemainBytes: -1},
	})
	idx := BuildUserIndexForCipher("shadowsocks", "aes-128-gcm", users)
	srv, err := NewServer(cfg, &panel.NodeSpec{
		Protocol: "shadowsocks", ListenIP: "127.0.0.1", ServerPort: port, Network: "tcp", Cipher: "aes-128-gcm",
	}, tr, idx, acl.NewEngine(false, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	srv.testUDPIdleOverride = 120 * time.Millisecond
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	cliPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cliPC.Close()

	mk := idx.SSUsers[0].MasterKey
	// ATYP=0x03 ("localhost") forces serveShadowsocksUDP onto the detached asyncSem worker path!
	buildDomainPkt := func(payload string) []byte {
		var plain bytes.Buffer
		plain.WriteByte(0x03)
		plain.WriteByte(byte(len("localhost")))
		plain.WriteString("localhost")
		_ = binary.Write(&plain, binary.BigEndian, echoUDP)
		plain.WriteString(payload)
		salt := randToken(t, srv.ssSpec.saltSize)
		var sub [32]byte
		deriveSSSubkey(srv.ssSpec, mk, salt, sub[:srv.ssSpec.keySize])
		pa, _ := srv.ssSpec.makeAEAD(sub[:srv.ssSpec.keySize])
		var zn [12]byte
		return append(salt, pa.Seal(nil, zn[:], plain.Bytes(), nil)...)
	}

	srvAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	c := &ssUDPTestClient{t: t, pc: cliPC, srv: srvAddr, cs: srv.ssSpec, echo: echoUDP}
	if got := c.roundtrip(mk, buildDomainPkt("async-udp-payload"), 2*time.Second); got != "async-udp-payload" {
		t.Fatalf("async domain SS UDP roundtrip got %q", got)
	}

	// Retire user while UDP reply session is still active, then verify traffic is harvested intact.
	newUsers, _, _, _ := tr.ReconcileUsers(nil)
	srv.UpdateUsers(BuildUserIndexForCipher("shadowsocks", "aes-128-gcm", newUsers))
	deltas := tr.HarvestTraffic(0)
	var up, down int64
	for _, d := range deltas {
		if d.UserID == 88 {
			up += d.Upload
			down += d.Download
		}
	}
	if up < int64(len("async-udp-payload")) || down < int64(len("async-udp-payload")) {
		t.Fatalf("expected retired SS UDP user traffic preserved, got up=%d down=%d", up, down)
	}
}

type fakeBufferedConn struct {
	net.Conn
	buffered    bool
	firstReadSz int
}

func (f *fakeBufferedConn) IsBufferedStream() bool { return f.buffered }

func (f *fakeBufferedConn) Read(p []byte) (int, error) {
	if f.firstReadSz == 0 {
		f.firstReadSz = len(p)
	}
	return f.Conn.Read(p)
}

// Bug 3a & 3c: vmessStreamConn sticky readEOF + atomic Read lock + IsBufferedStream() boolean value check.
func TestR2VMessStreamStickyEOFReadLockAndBufferedBool(t *testing.T) {
	// 1. AEAD VMess stream sticky readEOF + concurrent small-buffer Read ordering
	srvRaw, cliRaw := net.Pipe()
	defer srvRaw.Close()
	defer cliRaw.Close()

	var reqKey, reqIV [16]byte
	_, _ = rand.Read(reqKey[:])
	_, _ = rand.Read(reqIV[:])

	vc, err := newVMessStreamConn(srvRaw, srvRaw, reqKey, reqIV, 0x01, 0x01|0x04|0x08, 0x03, false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer vc.releaseReadBuf()

	encHelper, err := newVMessStreamConn(cliRaw, cliRaw, reqKey, reqIV, 0x01, 0x01|0x04|0x08, 0x03, false, false)
	if err != nil {
		t.Fatal(err)
	}
	aead, _ := makeVMessBodyAEAD(0x03, reqKey[:])
	var cCnt uint16
	buildAEADFrame := func(plain []byte) []byte {
		padLen := int(encHelper.nextMask(encHelper.readMask) % 64)
		mask := encHelper.nextMask(encHelper.readMask)
		var nonce [12]byte
		binary.BigEndian.PutUint16(nonce[0:2], cCnt)
		copy(nonce[2:12], reqIV[2:12])
		cCnt++
		sealed := aead.Seal(nil, nonce[:], plain, nil)
		var out bytes.Buffer
		var sz [2]byte
		binary.BigEndian.PutUint16(sz[:], uint16(len(sealed)+padLen)^mask)
		out.Write(sz[:])
		out.Write(sealed)
		if padLen > 0 {
			out.Write(make([]byte, padLen))
		}
		return out.Bytes()
	}

	wantStream := bytes.Repeat([]byte("0123456789abcdef"), 8)
	var wire bytes.Buffer
	wire.Write(buildAEADFrame(wantStream[:50]))
	wire.Write(buildAEADFrame(wantStream[50:]))
	wire.Write(buildAEADFrame(nil)) // AEAD padding-only EOF chunk; cliRaw stays open!

	go func() {
		_, _ = cliRaw.Write(wire.Bytes())
	}()

	// Concurrent readers with tiny buffers exercise leftover + readSingleChunkLocked under readMu.
	var totalBytes atomic.Int32
	var rwg sync.WaitGroup
	for g := 0; g < 4; g++ {
		rwg.Add(1)
		go func() {
			defer rwg.Done()
			small := make([]byte, 5)
			for {
				n, rerr := vc.Read(small)
				totalBytes.Add(int32(n))
				if errors.Is(rerr, io.EOF) {
					return
				}
				if rerr != nil {
					t.Errorf("unexpected Read error: %v", rerr)
					return
				}
			}
		}()
	}
	doneWait := make(chan struct{})
	go func() {
		rwg.Wait()
		close(doneWait)
	}()
	select {
	case <-doneWait:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("concurrent VMess Read hung at EOF instead of latching sticky readEOF")
	}
	if int(totalBytes.Load()) != len(wantStream) {
		t.Fatalf("read %d total bytes across concurrent readers, want %d", totalBytes.Load(), len(wantStream))
	}

	// Subsequent Read after EOF must still return (0, io.EOF) immediately.
	extra := make([]byte, 16)
	if n, err := vc.Read(extra); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("post-EOF VMess Read = (%d, %v), want (0, io.EOF)", n, err)
	}

	// 2. Non-AEAD VMess stream (SecurityTypeNone = 0x05) sticky readEOF on bare 0-length frame.
	s2, c2 := net.Pipe()
	defer s2.Close()
	defer c2.Close()
	vcNone, err := newVMessStreamConn(s2, s2, reqKey, reqIV, 0x01, 0x01, 0x05, false, false)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = c2.Write([]byte{0x00, 0x00}) // bare 2-byte EOF; c2 remains open
	}()
	if n, err := vcNone.Read(extra); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("non-AEAD 1st EOF Read = (%d, %v), want (0, io.EOF)", n, err)
	}
	doneNone := make(chan error, 1)
	go func() {
		_, rerr := vcNone.Read(extra)
		doneNone <- rerr
	}()
	select {
	case rerr := <-doneNone:
		if !errors.Is(rerr, io.EOF) {
			t.Fatalf("non-AEAD 2nd Read = %v, want sticky io.EOF", rerr)
		}
	case <-time.After(150 * time.Millisecond):
		t.Fatal("non-AEAD VMess Read hung after EOF")
	}

	// 3. handshakeVMess must check bs.IsBufferedStream() boolean value, not just interface presence.
	cfg := config.Default()
	tr := stats.NewTracker(cfg)
	users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 1, UUIDOrPass: "b831381d-6324-4d53-ad4f-8cda48b30811"}})
	srv, err := NewServer(cfg, &panel.NodeSpec{Protocol: "vmess", ListenIP: "127.0.0.1", ServerPort: 12345}, tr, BuildUserIndexForCipher("vmess", "", users), acl.NewEngine(false, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}

	checkBufWrap := func(isBuf bool) int {
		a, b := net.Pipe()
		defer a.Close()
		fc := &fakeBufferedConn{Conn: a, buffered: isBuf}
		go func() {
			_, _ = b.Write([]byte("short"))
			_ = b.Close()
		}()
		_, _, _, _, _, _ = srv.handshakeVMess(fc)
		return fc.firstReadSz
	}
	if sz := checkBufWrap(false); sz != 2048 {
		t.Fatalf("IsBufferedStream()==false was NOT wrapped in 2048B bufio.Reader (first Read len=%d)", sz)
	}
	if sz := checkBufWrap(true); sz != 16 {
		t.Fatalf("IsBufferedStream()==true was unexpectedly wrapped (first Read len=%d, want 16)", sz)
	}
}

// Bug 3b: handleVMessUDP (cmd == 0x02) must drop spoofed UDP sources before updating lastActive,
// refreshing deadlines, or billing AddDownload, and honor s.udpIdleDur + UnixNano precision.
func TestR2VMessUDPSourcePinningAndIdleTimeout(t *testing.T) {
	target, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	injector, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer injector.Close()

	stopInject := make(chan struct{})
	defer close(stopInject)
	go func() {
		buf := make([]byte, 2048)
		n, from, err := target.ReadFrom(buf)
		if err != nil {
			return
		}
		// Off-path attacker races a spoofed reply BEFORE the legitimate reply and keeps spamming.
		_, _ = injector.WriteTo([]byte("SPOOFED-NOT-BILLED"), from)
		time.Sleep(25 * time.Millisecond)
		_, _ = target.WriteTo(append([]byte("OK:"), buf[:n]...), from)
		ticker := time.NewTicker(30 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopInject:
				return
			case <-ticker.C:
				_, _ = injector.WriteTo([]byte("KEEPALIVE-SPOOF"), from)
			}
		}
	}()

	vPort := freeLocalPort(t, "tcp")
	cfg := config.Default()
	cfg.ListenIP = "127.0.0.1"
	cfg.ListenPort = vPort
	tr := stats.NewTracker(cfg)
	users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 55, UUIDOrPass: "b831381d-6324-4d53-ad4f-8cda48b30811", RemainBytes: -1}})
	idx := BuildUserIndexForCipher("vmess", "", users)
	srv, err := NewServer(cfg, &panel.NodeSpec{
		Protocol: "vmess", ListenIP: "127.0.0.1", ServerPort: vPort, Network: "tcp",
	}, tr, idx, acl.NewEngine(false, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	srv.testUDPIdleOverride = 180 * time.Millisecond
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(vPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	u := &idx.VMessUsers[0]
	var reqKey, reqIV, rand4, authID [16]byte
	var connNonce [8]byte
	_, _ = rand.Read(reqKey[:])
	_, _ = rand.Read(reqIV[:])
	_, _ = rand.Read(rand4[:])
	_, _ = rand.Read(connNonce[:])
	u.AuthBlock.Encrypt(authID[:], makeAuthIDPlain(rand4[:4]))

	dstPort := uint16(target.LocalAddr().(*net.UDPAddr).Port)
	var cmdPlain bytes.Buffer
	cmdPlain.WriteByte(0x01)
	cmdPlain.Write(reqIV[:])
	cmdPlain.Write(reqKey[:])
	cmdPlain.WriteByte(0x21)
	cmdPlain.WriteByte(0x01) // ChunkStream (no masking, SecurityTypeNone=0x05 for crisp framing)
	cmdPlain.WriteByte(0x05) // SecurityTypeNone
	cmdPlain.WriteByte(0x00)
	cmdPlain.WriteByte(0x02) // RequestCommandUDP
	_ = binary.Write(&cmdPlain, binary.BigEndian, dstPort)
	cmdPlain.Write([]byte{0x01, 127, 0, 0, 1})
	appendFNV1a32(&cmdPlain)

	var out bytes.Buffer
	out.Write(sealVMessReqHeader(u.CmdKey, authID, connNonce, cmdPlain.Bytes()))
	payload := []byte("dns-query")
	_ = binary.Write(&out, binary.BigEndian, uint16(len(payload)))
	out.Write(payload)
	if _, err := c.Write(out.Bytes()); err != nil {
		t.Fatal(err)
	}

	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	var respHdr [38]byte
	if _, err := io.ReadFull(c, respHdr[:]); err != nil {
		t.Fatalf("read VMess UDP resp header: %v", err)
	}
	var chunkLen [2]byte
	if _, err := io.ReadFull(c, chunkLen[:]); err != nil {
		t.Fatalf("read VMess UDP chunk len: %v", err)
	}
	gotUDP := make([]byte, binary.BigEndian.Uint16(chunkLen[:]))
	if _, err := io.ReadFull(c, gotUDP); err != nil {
		t.Fatal(err)
	}
	if string(gotUDP) != "OK:dns-query" {
		t.Fatalf("VMess UDP relayed %q, want %q (spoofed source was NOT dropped!)", gotUDP, "OK:dns-query")
	}

	// Despite spoofed packets arriving every 30ms, session must time out within ~180ms idle!
	_ = c.SetReadDeadline(time.Now().Add(900 * time.Millisecond))
	var tail [16]byte
	_, err = c.Read(tail[:])
	if err == nil {
		t.Fatalf("expected VMess UDP stream to close on idle despite spoofed packets, but Read succeeded")
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("spoofed UDP packets kept refreshing VMess UDP deadline past testUDPIdleOverride")
	}

	deltas := tr.HarvestTraffic(0)
	for _, d := range deltas {
		if d.UserID == 55 && d.Download != int64(len("OK:dns-query")) {
			t.Fatalf("user billed %d download bytes, want exact %d (spoofed packets must not be billed)", d.Download, len("OK:dns-query"))
		}
	}
}

type oneShotEOFReader struct {
	data []byte
	done bool
}

func (r *oneShotEOFReader) Read(p []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	if len(r.data) == 0 {
		r.done = true
		return n, io.EOF
	}
	return n, nil
}

// Bug 4: XTLS-Vision must NEVER leak partial initial header bytes matching userUUID on EOF/reset,
// and must accept exact 21B initHdr / 5B block headers returned together with io.EOF.
func TestR2VisionPartialInitHeaderNeverLeaksUUIDAndExactEOF(t *testing.T) {
	var userUUID [16]byte
	for i := range userUUID {
		userUUID[i] = byte(0xA0 + i)
	}

	var fullHdr [21]byte
	copy(fullHdr[:16], userUUID[:])
	fullHdr[16] = visionCmdEnd
	binary.BigEndian.PutUint16(fullHdr[17:19], 4)
	binary.BigEndian.PutUint16(fullHdr[19:21], 0)

	// 1. Every truncated length 1..20 matching userUUID on EOF or non-timeout error must return
	// (0, io.ErrUnexpectedEOF) and write 0 bytes into caller buffer!
	for cut := 1; cut < 21; cut++ {
		for _, retErr := range []error{io.EOF, errors.New("connection reset by peer")} {
			r := &errAfterBytesReader{data: append([]byte(nil), fullHdr[:cut]...), finalErr: retErr}
			c1, c2 := net.Pipe()
			vc := newVisionConn(c1, r, userUUID)
			dst := bytes.Repeat([]byte{0xFF}, 32)
			n, err := vc.Read(dst)
			_ = c1.Close()
			_ = c2.Close()
			if n != 0 || !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("cut=%d finalErr=%v: got (%d, %v), want (0, io.ErrUnexpectedEOF)", cut, retErr, n, err)
			}
			for _, b := range dst {
				if b != 0xFF {
					t.Fatalf("cut=%d: caller buffer was modified with leaked header bytes!", cut)
				}
			}
		}
	}

	// 2. End-to-end VLESS Vision server: truncated Vision initHdr must NOT dial or send UUID to backend!
	spyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer spyLn.Close()
	var spyLeaked atomic.Int32
	go func() {
		for {
			sc, err := spyLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				b, _ := io.ReadAll(conn)
				if len(b) > 0 {
					spyLeaked.Add(int32(len(b)))
				}
			}(sc)
		}
	}()
	spyPort := uint16(spyLn.Addr().(*net.TCPAddr).Port)

	vPort := freeLocalPort(t, "tcp")
	cfg := config.Default()
	cfg.ListenIP = "127.0.0.1"
	cfg.ListenPort = vPort
	tr := stats.NewTracker(cfg)
	users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 1, UUIDOrPass: "b831381d-6324-4d53-ad4f-8cda48b30811", RemainBytes: -1}})
	srv, err := NewServer(cfg, &panel.NodeSpec{
		Protocol: "vless", ListenIP: "127.0.0.1", ServerPort: vPort, Network: "tcp", Flow: FlowVision,
	}, tr, BuildUserIndexForProtocol("vless", users, 0), acl.NewEngine(false, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	cli, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(vPort)))
	if err != nil {
		t.Fatal(err)
	}
	addon := append([]byte{0x0a, byte(len(FlowVision))}, []byte(FlowVision)...)
	var req bytes.Buffer
	req.WriteByte(0x00)
	req.Write(users[0].UUIDBytes[:])
	req.WriteByte(byte(len(addon)))
	req.Write(addon)
	req.WriteByte(0x01)
	_ = binary.Write(&req, binary.BigEndian, spyPort)
	req.Write([]byte{0x01, 127, 0, 0, 1})
	// Send 12 bytes of Vision inner UUID then close immediately!
	req.Write(users[0].UUIDBytes[:12])
	_, _ = cli.Write(req.Bytes())
	_ = cli.Close()
	time.Sleep(120 * time.Millisecond)
	if leaked := spyLeaked.Load(); leaked != 0 {
		t.Fatalf("CRITICAL: Vision leaked %d cleartext UUID bytes to destination backend!", leaked)
	}

	// 3. Exact 21B initHdr and 5B secondary block header delivered with (needed, io.EOF) must succeed.
	var twoBlock bytes.Buffer
	twoBlock.Write(userUUID[:])
	twoBlock.WriteByte(visionCmdContinue)
	_ = binary.Write(&twoBlock, binary.BigEndian, uint16(5))
	_ = binary.Write(&twoBlock, binary.BigEndian, uint16(0))
	twoBlock.WriteString("hello")
	// Final 5-byte End block header with 0 content/pad delivered together with io.EOF!
	twoBlock.Write([]byte{visionCmdEnd, 0x00, 0x00, 0x00, 0x00})

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	vcOK := newVisionConn(c1, &oneShotEOFReader{data: twoBlock.Bytes()}, userUUID)
	gotAll, err := io.ReadAll(vcOK)
	if err != nil || string(gotAll) != "hello" {
		t.Fatalf("exact Vision header with io.EOF failed: got=%q err=%v", gotAll, err)
	}

	// Exact 21B empty End initHdr delivered in one (21, io.EOF) Read.
	var emptyEnd [21]byte
	copy(emptyEnd[:16], userUUID[:])
	emptyEnd[16] = visionCmdEnd
	vcEmpty := newVisionConn(c1, &oneShotEOFReader{data: emptyEnd[:]}, userUUID)
	gotEmpty, err := io.ReadAll(vcEmpty)
	if err != nil || len(gotEmpty) != 0 {
		t.Fatalf("21B empty Vision End with io.EOF failed: got=%q err=%v", gotEmpty, err)
	}
}

type errAfterBytesReader struct {
	data     []byte
	finalErr error
}

func (r *errAfterBytesReader) Read(p []byte) (int, error) {
	if len(r.data) > 0 {
		n := copy(p, r.data)
		r.data = r.data[n:]
		return n, nil
	}
	return 0, r.finalErr
}

// Bug 5: Official BLAKE3 multi-chunk test vectors (from BLAKE3-team/BLAKE3 test_vectors.json)
// verifying blake3Sum256, blake3Hash (XOF), blake3KeyedHash, and blake3DeriveKey from 0 B to 100 KB.
func TestR2BLAKE3OfficialMultiChunkVectors(t *testing.T) {
	const officialKey = "whats the Elvish word for friend"
	const officialCtx = "BLAKE3 2019-12-27 16:29:52 test vectors context"

	type vector struct {
		inputLen  int
		hash      string
		keyedHash string
		deriveKey string
	}
	vectors := []vector{
		{
			0,
			"af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262e00f03e7b69af26b7faaf09fcd333050338ddfe085b8cc869ca98b206c08243a26f5487789e8f660afe6c99ef9e0c52b92e7393024a80459cf91f476f9ffdbda7001c22e159b402631f277ca96f2defdf1078282314e763699a31c5363165421cce14d",
			"92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26b18171a2f22a4b94822c701f107153dba24918c4bae4d2945c20ece13387627d3b73cbf97b797d5e59948c7ef788f54372df45e45e4293c7dc18c1d41144a9758be58960856be1eabbe22c2653190de560ca3b2ac4aa692a9210694254c371e851bc8f",
			"2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d905630c8be290dfcf3e6842f13bddd573c098c3f17361f1f206b8cad9d088aa4a3f746752c6b0ce6a83b0da81d59649257cdf8eb3e9f7d4998e41021fac119deefb896224ac99f860011f73609e6e0e4540f93b273e56547dfd3aa1a035ba6689d89a0",
		},
		{
			1,
			"2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213c3a6cb8bf623e20cdb535f8d1a5ffb86342d9c0b64aca3bce1d31f60adfa137b",
			"6d7878dfff2f485635d39013278ae14f1454b8c0a3a2d34bc1ab38228a80c95b6568c0490609413006fbd428eb3fd14e7756d90f73a4725fad147f7bf70fd61c",
			"b3e2e340a117a499c6cf2398a19ee0d29cca2bb7404c73063382693bf66cb06c5827b91bf889b6b97c5477f535361caefca0b5d8c4746441c576171119331589",
		},
		{
			1023,
			"10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11a182d27a591b05592b15607500e1e8dd56bc6c7fc063715b7a1d737df5bad333",
			"c951ecdf03288d0fcc96ee3413563d8a6d3589547f2c2fb36d9786470f1b9d6e890316d2e6d8b8c25b0a5b2180f94fb1a158ef508c3cde45e2966bd796a696d3",
			"74a16c1c3d44368a86e1ca6df64be6a2f64cce8f09220787450722d85725dea59c413264404661e9e4d955409dfe4ad3aa487871bcd454ed12abfe2c2b1eb775",
		},
		{
			1024,
			"42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af71cf8107265ecdaf8505b95d8fcec83a98a6a96ea5109d2c179c47a387ffbb404",
			"75c46f6f3d9eb4f55ecaaee480db732e6c2105546f1e675003687c31719c7ba4a78bc838c72852d4f49c864acb7adafe2478e824afe51c8919d06168414c265f",
			"7356cd7720d5b66b6d0697eb3177d9f8d73a4a5c5e968896eb6a6896843027066c23b601d3ddfb391e90d5c8eccdef4ae2a264bce9e612ba15e2bc9d654af148",
		},
		{
			1025,
			"d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444f4c4a22b4b399155358a994e52bf255de60035742ec71bd08ac275a1b51cc6bf",
			"357dc55de0c7e382c900fd6e320acc04146be01db6a8ce7210b7189bd664ea69362396b77fdc0d2634a552970843722066c3c15902ae5097e00ff53f1e116f1c",
			"effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb5d31013a167509e9066273ab6e2123bc835b408b067d88f96addb550d96b6852",
		},
		{
			2048,
			"e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a9a60bf80001410ec9eea6698cd537939fad4749edd484cb541aced55cd9bf547",
			"879cf1fa2ea0e79126cb1063617a05b6ad9d0b696d0d757cf053439f60a99dd10173b961cd574288194b23ece278c330fbb8585485e74967f31352a8183aa782",
			"7b2945cb4fef70885cc5d78a87bf6f6207dd901ff239201351ffac04e1088a23e2c11a1ebffcea4d80447867b61badb1383d842d4e79645d48dd82ccba290769",
		},
		{
			2049,
			"5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b687952256303096de31d71d74103403822a2e0bc1eb193e7aecc9643a76b7bbc0c9f9c52e8783",
			"9f29700902f7c86e514ddc4df1e3049f258b2472b6dd5267f61bf13983b78dd5f9a88abfefdfa1e00b418971f2b39c64ca621e8eb37fceac57fd0c8fc8e117d4",
			"2ea477c5515cc3dd606512ee72bb3e0e758cfae7232826f35fb98ca1bcbdf27316d8e9e79081a80b046b60f6a263616f33ca464bd78d79fa18200d06c7fc9bff",
		},
		{
			3072,
			"b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd29a3f6b0b978d6608335c09dc94ccf682f9951cdfc501bfe47b9c9189a6fc7b40",
			"044a0e7b172a312dc02a4c9a818c036ffa2776368d7f528268d2e6b5df19177022f302d0529e4174cc507c463671217975e81dab02b8fdeb0d7ccc7568dd2257",
			"050df97f8c2ead654d9bb3ab8c9178edcd902a32f8495949feadcc1e0480c46b3604131bbd6e3ba573b6dd682fa0a63e5b165d39fc43a625d00207607a2bfeb6",
		},
		{
			3073,
			"7124b49501012f81cc7f11ca069ec9226cecb8a2c850cfe644e327d22d3e1cd39a27ae3b79d68d89da9bf25bc27139ae65a324918a5f9b7828181e52cf373c84",
			"68dede9bef00ba89e43f31a6825f4cf433389fedae75c04ee9f0cf16a427c95a96d6da3fe985054d3478865be9a092250839a697bbda74e279e8a9e69f0025e4",
			"72613c9ec9ff7e40f8f5c173784c532ad852e827dba2bf85b2ab4b76f7079081576288e552647a9d86481c2cae75c2dd4e7c5195fb9ada1ef50e9c5098c249d7",
		},
		{
			4096,
			"015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e9690289e9409ddb1b99768eafe1623da896faf7e1114bebeadc1be30829b6f8af70",
			"befc660aea2f1718884cd8deb9902811d332f4fc4a38cf7c7300d597a081bfc0bbb64a36edb564e01e4b4aaf3b060092a6b838bea44afebd2deb8298fa562b7b",
			"1e0d7f3db8c414c97c6307cbda6cd27ac3b030949da8e23be1a1a924ad2f25b9d78038f7b198596c6cc4a9ccf93223c08722d684f240ff6569075ed81591fd93",
		},
		{
			4097,
			"9b4052b38f1c5fc8b1f9ff7ac7b27cd242487b3d890d15c96a1c25b8aa0fb99505f91b0b5600a11251652eacfa9497b31cd3c409ce2e45cfe6c0a016967316c4",
			"00df940cd36bb9fa7cbbc3556744e0dbc8191401afe70520ba292ee3ca80abbc606db4976cfdd266ae0abf667d9481831ff12e0caa268e7d3e57260c0824115a",
			"aca51029626b55fda7117b42a7c211f8c6e9ba4fe5b7a8ca922f34299500ead8a897f66a400fed9198fd61dd2d58d382458e64e100128075fc54b860934e8de2",
		},
		{
			5120,
			"9cadc15fed8b5d854562b26a9536d9707cadeda9b143978f319ab34230535833acc61c8fdc114a2010ce8038c853e121e1544985133fccdd0a2d507e8e615e61",
			"2c493e48e9b9bf31e0553a22b23503c0a3388f035cece68eb438d22fa1943e209b4dc9209cd80ce7c1f7c9a744658e7e288465717ae6e56d5463d4f80cdb2ef5",
			"7a7acac8a02adcf3038d74cdd1d34527de8a0fcc0ee3399d1262397ce5817f6055d0cefd84d9d57fe792d65a278fd20384ac6c30fdb340092f1a74a92ace99c4",
		},
		{
			5121,
			"628bd2cb2004694adaab7bbd778a25df25c47b9d4155a55f8fbd79f2fe154cff96adaab0613a6146cdaabe498c3a94e529d3fc1da2bd08edf54ed64d40dcd677",
			"6ccf1c34753e7a044db80798ecd0782a8f76f33563accaddbfbb2e0ea4b2d0240d07e63f13667a8d1490e5e04f13eb617aea16a8c8a5aaed1ef6fbde1b0515e3",
			"b07f01e518e702f7ccb44a267e9e112d403a7b3f4883a47ffbed4b48339b3c341a0add0ac032ab5aaea1e4e5b004707ec5681ae0fcbe3796974c0b1cf31a1947",
		},
		{
			8192,
			"aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a635fe51a27db045a567c1ad51be5aa34c01c6651c4d9b5b5ac5d0fd58cf18dd61a",
			"dc9637c8845a770b4cbf76b8daec0eebf7dc2eac11498517f08d44c8fc00d58a4834464159dcbc12a0ba0c6d6eb41bac0ed6585cabfe0aca36a375e6c5480c22",
			"ad01d7ae4ad059b0d33baa3c01319dcf8088094d0359e5fd45d6aeaa8b2d0c3d4c9e58958553513b67f84f8eac653aeeb02ae1d5672dcecf91cd9985a0e67f45",
		},
		{
			8193,
			"bab6c09cb8ce8cf459261398d2e7aef35700bf488116ceb94a36d0f5f1b7bc3bb2282aa69be089359ea1154b9a9286c4a56af4de975a9aa4a5c497654914d279",
			"954a2a75420c8d6547e3ba5b98d963e6fa6491addc8c023189cc519821b4a1f5f03228648fd983aef045c2fa8290934b0866b615f585149587dda22990399653",
			"af1e0346e389b17c23200270a64aa4e1ead98c61695d917de7d5b00491c9b0f12f20a01d6d622edf3de026a4db4e4526225debb93c1237934d71c7340bb59161",
		},
		{
			16384,
			"f875d6646de28985646f34ee13be9a576fd515f76b5b0a26bb324735041ddde49d764c270176e53e97bdffa58d549073f2c660be0e81293767ed4e4929f9ad34",
			"9e9fc4eb7cf081ea7c47d1807790ed211bfec56aa25bb7037784c13c4b707b0df9e601b101e4cf63a404dfe50f2e1865bb12edc8fca166579ce0c70dba5a5c0f",
			"160e18b5878cd0df1c3af85eb25a0db5344d43a6fbd7a8ef4ed98d0714c3f7e160dc0b1f09caa35f2f417b9ef309dfe5ebd67f4c9507995a531374d099cf8ae3",
		},
		{
			31744,
			"62b6960e1a44bcc1eb1a611a8d6235b6b4b78f32e7abc4fb4c6cdcce94895c47860cc51f2b0c28a7b77304bd55fe73af663c02d3f52ea053ba43431ca5bab7bf",
			"efa53b389ab67c593dba624d898d0f7353ab99e4ac9d42302ee64cbf9939a4193a7258db2d9cd32a7a3ecfce46144114b15c2fcb68a618a976bd74515d47be08",
			"39772aef80e0ebe60596361e45b061e8f417429d529171b6764468c22928e28e9759adeb797a3fbf771b1bcea30150a020e317982bf0d6e7d14dd9f064bc1102",
		},
		{
			100000,
			"d93c23eedaf165a7e0be908ba86f1a7a520d568d2d13cde787c8580c5c72cc54902b765d0e69ff7f278ef2f8bb839b673f0db20afa0566c78965ad819674822fd11a507251555fc6daec7437074bc7b7307dfe122411b3676a932b5b0360d5ad495f8e7431d3d025fac5b4e955ce893a3504f2569f838eea47cf1bb21c4ae659db522f",
			"74c836d008247adebbc032d1bced2e71d19050b5c39fa03c43d4160ad8d170732f3b73e374a4500825c13d2c8c9384ce12c033adc49245ce42f50d5b48237397b8447bd414b0693bef98518db8a3494e6e8e3abc931f92f472d938f07eac97d1cc69b375426bce26c5e829b5b41cacbb5543544977749d503fa78309e7a158640e579c",
			"039c0c0d76eacefea9c8d042698bd012d3cef4091ed5c5a7e32a30e4d51718930a99481bb11214d9e9e79e58d11875a789447731a887aa77499843148d35b1752c6314af6d36559341bd6895c5ee0a452c99cb47a9b22dfe36042932fc9a423d245b91b6246c85e4b0d415cbece3e0545d6e242853da7f3dd1f9b0f146ec72706b8c28",
		},
	}

	input := make([]byte, 100000)
	for i := range input {
		input[i] = byte(i % 251)
	}
	var key32 [32]byte
	copy(key32[:], officialKey)

	for _, v := range vectors {
		in := input[:v.inputLen]

		// 1. Standard 32-byte blake3Sum256
		sum := blake3Sum256(in)
		if got := hex.EncodeToString(sum[:]); got != v.hash[:64] {
			t.Fatalf("blake3Sum256(len=%d) = %s, want %s", v.inputLen, got, v.hash[:64])
		}

		// 2. XOF output blake3Hash
		xofLen := len(v.hash) / 2
		xofOut := make([]byte, xofLen)
		blake3Hash("", in, xofOut)
		if got := hex.EncodeToString(xofOut); got != v.hash {
			t.Fatalf("blake3Hash XOF(len=%d) = %s, want %s", v.inputLen, got, v.hash)
		}

		// 3. Keyed hash XOF
		blake3KeyedHash(key32, in, xofOut)
		if got := hex.EncodeToString(xofOut); got != v.keyedHash {
			t.Fatalf("blake3KeyedHash(len=%d) = %s, want %s", v.inputLen, got, v.keyedHash)
		}

		// 4. DeriveKey XOF (both single-chunk and multi-chunk keyMaterial)
		blake3DeriveKey(officialCtx, in, xofOut)
		if got := hex.EncodeToString(xofOut); got != v.deriveKey {
			t.Fatalf("blake3DeriveKey(len=%d) = %s, want %s", v.inputLen, got, v.deriveKey)
		}
	}
}
