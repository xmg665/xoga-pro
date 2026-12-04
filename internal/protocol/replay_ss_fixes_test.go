package protocol

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/panel"
	"github.com/xmg665/xoga/internal/stats"
)

func randToken(t testing.TB, n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// #1: the handshake filter must keep a negligible false-positive rate at realistic load and
// detect every replay inside the window.
func TestReplayFilterFalsePositiveRateAndDetection(t *testing.T) {
	var f replayFilter
	const n = 250_000 // ≈ 1000 handshakes/s for one 250s generation
	tokens := make([][]byte, 0, 4096)
	fp := 0
	for i := 0; i < n; i++ {
		tok := randToken(t, 16)
		if f.CheckAndMark(tok) {
			fp++
		}
		if i%64 == 0 {
			tokens = append(tokens, tok)
		}
	}
	// Theoretical rate at this load is ~1e-7; allow generous slack while still catching the old
	// 1 Mbit / k=4 filter (≈ 2.5% here, i.e. ~6000 false positives).
	if fp > 5 {
		t.Fatalf("too many false positives: %d / %d", fp, n)
	}
	for i, tok := range tokens {
		if !f.CheckAndMark(tok) {
			t.Fatalf("replayed token %d not detected", i)
		}
	}
	if f.Hits() != uint64(len(tokens)+fp) {
		t.Fatalf("Hits()=%d want %d", f.Hits(), len(tokens)+fp)
	}
}

// #1: a token stays detectable for at least one full window (active + previous generation)
// and is forgotten after two rotations; long idle periods clear both generations.
func TestReplayFilterRotationRetention(t *testing.T) {
	var f replayFilter
	tok := randToken(t, 32)
	if f.CheckAndMark(tok) {
		t.Fatal("fresh token reported as replay")
	}
	now := time.Now().Unix()

	f.rotateAt.Store(now) // window elapsed once
	f.rotate(f.state, now, false)
	if !f.CheckAndMark(tok) {
		t.Fatal("token must survive one rotation (previous generation)")
	}
	// The check above re-marked tok in the new active generation; rotate twice more.
	for i := 0; i < 2; i++ {
		f.rotateAt.Store(now)
		f.rotate(f.state, now, false)
	}
	if f.CheckAndMark(tok) {
		t.Fatal("token must be forgotten after two rotations")
	}

	// Idle for more than a whole window: both probed generations are cleared at once.
	tok2 := randToken(t, 16)
	_ = f.CheckAndMark(tok2)
	f.rotateAt.Store(now - replayWindowSecs - 1)
	f.rotate(f.state, now, false)
	if f.CheckAndMark(tok2) {
		t.Fatal("stale generations must be cleared after an idle period longer than the window")
	}
}

// #1: count-triggered rotation bounds the FP rate of a filter that sees far more tokens than it
// was sized for (per-packet UDP salts).
func TestReplayFilterCountRotationBoundsFalsePositives(t *testing.T) {
	f := &replayFilter{genBits: 1 << 14, window: 3600, genTokens: 256}
	fp := 0
	const n = 20_000
	for i := 0; i < n; i++ {
		if f.CheckAndMark(randToken(t, 16)) {
			fp++
		}
	}
	// Without count rotation 20k tokens in 16 Kbit would saturate the filter (FP → 100%).
	if fp > n/100 {
		t.Fatalf("count rotation did not bound FP rate: %d / %d", fp, n)
	}
	tok := randToken(t, 16)
	_ = f.CheckAndMark(tok)
	if !f.CheckAndMark(tok) {
		t.Fatal("immediate replay not detected")
	}
}

func TestReplayFilterConcurrentRace(t *testing.T) {
	f := &replayFilter{genBits: 1 << 12, window: 3600, genTokens: 64}
	done := make(chan struct{})
	for g := 0; g < 8; g++ {
		go func() {
			defer func() { done <- struct{}{} }()
			for i := 0; i < 2000; i++ {
				tok := randToken(t, 16)
				_ = f.CheckAndMark(tok)
				_ = f.CheckAndMark(tok)
			}
		}()
	}
	for g := 0; g < 8; g++ {
		<-done
	}
	tok := randToken(t, 16)
	if f.CheckAndMark(tok) || !f.CheckAndMark(tok) {
		t.Fatal("filter inconsistent after concurrent rotations")
	}
}

func BenchmarkReplayFilterCheckAndMark(b *testing.B) {
	var f replayFilter
	toks := make([][]byte, 1024)
	for i := range toks {
		toks[i] = randToken(b, 16)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		f.CheckAndMark(toks[i&1023])
	}
}

// #6: per-source failure limit, loopback exemption, IPv6 /64 aggregation and global trial budget.
func TestSSScanGuardLimits(t *testing.T) {
	g := newSSScanGuard(1000, 1000, 3, 3600)
	src := netip.MustParseAddr("203.0.113.7")
	for i := 0; i < 3; i++ {
		if !g.begin(src) {
			t.Fatalf("scan %d unexpectedly denied", i)
		}
		g.end(src, 1, false)
	}
	if g.begin(src) {
		t.Fatal("source must be limited after failLimit failed scans")
	}
	if !g.begin(netip.MustParseAddr("198.51.100.9")) {
		t.Fatal("other sources must not be limited")
	}
	lo := netip.MustParseAddr("127.0.0.1")
	for i := 0; i < 10; i++ {
		if !g.begin(lo) {
			t.Fatal("loopback must be exempt from the per-source limit")
		}
		g.end(lo, 1, false)
	}

	v6a := netip.MustParseAddr("2001:db8:1:2::1")
	v6b := netip.MustParseAddr("2001:db8:1:2:ffff::9")
	for i := 0; i < 3; i++ {
		g.end(v6a, 1, false)
	}
	if g.begin(v6b) {
		t.Fatal("IPv6 sources must be aggregated per /64")
	}

	// Global budget: charging more trials than the burst blocks further scans until refilled.
	other := netip.MustParseAddr("192.0.2.1")
	g.end(other, 5000, true)
	if g.begin(other) {
		t.Fatal("exhausted global budget must deny full scans")
	}
	g.end(other, -5000, true) // refund
	if !g.begin(other) {
		t.Fatal("budget must recover after refund")
	}

	// Refill over time.
	g2 := newSSScanGuard(1e6, 10, 100, 3600)
	g2.end(other, 10, true)
	time.Sleep(5 * time.Millisecond)
	if !g2.begin(other) {
		t.Fatal("budget must refill over time")
	}
}

type ssUDPTestClient struct {
	t    *testing.T
	pc   net.PacketConn
	srv  *net.UDPAddr
	cs   ssCipherSpec
	echo uint16
}

func (c *ssUDPTestClient) packet(mk []byte, payload string) []byte {
	var plain bytes.Buffer
	plain.WriteByte(0x01)
	plain.Write([]byte{127, 0, 0, 1})
	_ = binary.Write(&plain, binary.BigEndian, c.echo)
	plain.WriteString(payload)
	salt := randToken(c.t, c.cs.saltSize)
	var sub [32]byte
	deriveSSSubkey(c.cs, mk, salt, sub[:c.cs.keySize])
	aead, _ := c.cs.makeAEAD(sub[:c.cs.keySize])
	var zn [12]byte
	return append(salt, aead.Seal(nil, zn[:], plain.Bytes(), nil)...)
}

// roundtrip sends pkt and returns the decrypted echoed payload, or "" if nothing arrived.
func (c *ssUDPTestClient) roundtrip(mk, pkt []byte, wait time.Duration) string {
	if _, err := c.pc.WriteTo(pkt, c.srv); err != nil {
		c.t.Fatal(err)
	}
	buf := make([]byte, 4096)
	_ = c.pc.SetReadDeadline(time.Now().Add(wait))
	n, _, err := c.pc.ReadFrom(buf)
	if err != nil {
		return ""
	}
	salt := buf[:c.cs.saltSize]
	var sub [32]byte
	deriveSSSubkey(c.cs, mk, salt, sub[:c.cs.keySize])
	aead, _ := c.cs.makeAEAD(sub[:c.cs.keySize])
	var zn [12]byte
	plain, err := aead.Open(nil, zn[:], buf[c.cs.saltSize:n], nil)
	if err != nil {
		c.t.Fatalf("decrypt reply: %v", err)
	}
	r := bytes.NewReader(plain)
	if _, _, err := parseSOCKS5Addr(r); err != nil {
		c.t.Fatal(err)
	}
	rest, _ := io.ReadAll(r)
	return string(rest)
}

// #1 + #6: SS UDP salts go to a dedicated filter (the shared handshake filter is never touched),
// UDP replays are still dropped, and users with an IP hint keep working while the global scan
// budget is exhausted, whereas un-hinted full scans are refused.
func TestSSUDPDedicatedReplayFilterAndScanBudget(t *testing.T) {
	_, echoUDP := startEchoTCPAndUDP(t)
	port := freeLocalPort(t, "tcp+udp")
	cfg := config.Default()
	cfg.ListenIP = "127.0.0.1"
	cfg.ListenPort = port
	tr := stats.NewTracker(cfg)
	passes := []string{"ss-scan-a", "ss-scan-b", "ss-scan-c"}
	specs := make([]stats.SyncUserSpec, len(passes))
	for i, p := range passes {
		specs[i] = stats.SyncUserSpec{ID: 600 + i, UUIDOrPass: p, RemainBytes: -1}
	}
	users, _, _, _ := tr.ReconcileUsers(specs)
	spec := &panel.NodeSpec{Protocol: "shadowsocks", ListenIP: "127.0.0.1", ServerPort: port, Network: "tcp", Cipher: "aes-128-gcm"}
	srv, err := NewServer(cfg, spec, tr, BuildUserIndexForCipher("shadowsocks", "aes-128-gcm", users), acl.NewEngine(false, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if srv.udpConn == nil {
		t.Fatal("SS UDP listener not started")
	}
	cliPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cliPC.Close()
	c := &ssUDPTestClient{t: t, pc: cliPC, srv: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}, cs: srv.ssSpec, echo: echoUDP}
	mkC := deriveSSKeyExact(passes[2], c.cs.keySize, false)
	mkB := deriveSSKeyExact(passes[1], c.cs.keySize, false)

	pkt := c.packet(mkC, "first")
	if got := c.roundtrip(mkC, pkt, 3*time.Second); got != "first" {
		t.Fatalf("first SS UDP roundtrip: got %q", got)
	}
	if got := c.roundtrip(mkC, pkt, 300*time.Millisecond); got != "" {
		t.Fatalf("replayed SS UDP packet must be dropped, got %q", got)
	}
	if srv.replay.state != nil {
		t.Fatal("SS UDP salts must not be recorded in the shared handshake replay filter")
	}

	// Exhaust the process-wide scan budget (refunded afterwards).
	const drain = math.MaxInt32
	ssScan.end(netip.Addr{}, drain, true)
	refunded := false
	refund := func() {
		if !refunded {
			refunded = true
			ssScan.end(netip.Addr{}, -drain, true)
		}
	}
	defer refund()

	if got := c.roundtrip(mkC, c.packet(mkC, "hinted"), 3*time.Second); got != "hinted" {
		t.Fatalf("IP-hinted user must bypass the exhausted scan budget, got %q", got)
	}
	if got := c.roundtrip(mkB, c.packet(mkB, "unhinted"), 300*time.Millisecond); got != "" {
		t.Fatalf("full scan must be refused while the budget is exhausted, got %q", got)
	}
	refund()
	if got := c.roundtrip(mkB, c.packet(mkB, "recovered"), 3*time.Second); got != "recovered" {
		t.Fatalf("full scan must work once budget is available, got %q", got)
	}
}

func startVLESSTestServer(t *testing.T, flow string) (*Server, []*stats.UserEntry, int) {
	t.Helper()
	cfg := config.Default()
	tr := stats.NewTracker(cfg)
	users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 700, UUIDOrPass: "3f1d2c4b-5a69-4e7d-8c1b-2a3b4c5d6e7f", RemainBytes: -1}})
	port := freeTCPPort(t)
	spec := &panel.NodeSpec{Protocol: "vless", ListenIP: "127.0.0.1", ServerPort: port, Network: "tcp", Flow: flow}
	srv, err := NewServer(cfg, spec, tr, BuildUserIndexForProtocol("vless", users, 0), acl.NewEngine(false, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	return srv, users, port
}

func dialVLESSUDP(t *testing.T, port int, uuid [16]byte, flow string, dstPort uint16) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	var req bytes.Buffer
	req.WriteByte(0x00)
	req.Write(uuid[:])
	if flow == "" {
		req.WriteByte(0x00)
	} else {
		req.WriteByte(byte(2 + len(flow)))
		req.WriteByte(0x0a)
		req.WriteByte(byte(len(flow)))
		req.WriteString(flow)
	}
	req.WriteByte(0x02) // cmd UDP
	_ = binary.Write(&req, binary.BigEndian, dstPort)
	req.WriteByte(0x01)
	req.Write([]byte{127, 0, 0, 1})
	if _, err := conn.Write(req.Bytes()); err != nil {
		t.Fatal(err)
	}
	return conn
}

func vlessUDPSend(t *testing.T, conn net.Conn, p []byte) {
	t.Helper()
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(p)))
	if _, err := conn.Write(append(lb[:], p...)); err != nil {
		t.Fatal(err)
	}
}

func vlessUDPRecv(conn net.Conn, wait time.Duration) ([]byte, error) {
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	var lb [2]byte
	if _, err := io.ReadFull(conn, lb[:]); err != nil {
		return nil, err
	}
	p := make([]byte, binary.BigEndian.Uint16(lb[:]))
	_, err := io.ReadFull(conn, p)
	return p, err
}

// #13: on a direct route VLESS cmd 0x02 must drop datagrams that do not come from the target.
func TestVLESSUDPDropsRepliesFromOtherSources(t *testing.T) {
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
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := target.ReadFrom(buf)
			if err != nil {
				return
			}
			// Off-path attacker races the real reply from a different port.
			_, _ = injector.WriteTo([]byte("SPOOFED"), from)
			time.Sleep(50 * time.Millisecond)
			_, _ = target.WriteTo(append([]byte("ECHO:"), buf[:n]...), from)
		}
	}()

	_, users, port := startVLESSTestServer(t, "")
	conn := dialVLESSUDP(t, port, users[0].UUIDBytes, "", uint16(target.LocalAddr().(*net.UDPAddr).Port))
	vlessUDPSend(t, conn, []byte("ping"))

	var hdr [2]byte
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr != [2]byte{} {
		t.Fatalf("VLESS response header: %x %v", hdr, err)
	}
	got, err := vlessUDPRecv(conn, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "ECHO:ping" {
		t.Fatalf("first relayed datagram = %q, want ECHO:ping (spoofed source must be dropped)", got)
	}
}

func TestVLESSUDPSourceMatches(t *testing.T) {
	want := netip.MustParseAddrPort("192.0.2.1:53")
	cases := []struct {
		src string
		ok  bool
	}{
		{"192.0.2.1:53", true},
		{"[::ffff:192.0.2.1]:53", true},
		{"192.0.2.1:54", false},
		{"192.0.2.2:53", false},
	}
	for _, c := range cases {
		if got := vlessUDPSourceMatches(netip.MustParseAddrPort(c.src), want); got != c.ok {
			t.Errorf("src %s: got %v want %v", c.src, got, c.ok)
		}
	}
	if !vlessUDPSourceMatches(netip.MustParseAddrPort("[2001:db8::1]:443"), netip.MustParseAddrPort("[2001:db8::1]:443")) {
		t.Error("IPv6 source must match")
	}
}

// Low: a Vision-only node must reject cmd 0x02 UDP requests without the Vision flow, like it does
// for TCP and Mux, while still serving UDP when the flow is present.
func TestVLESSVisionOnlyNodeRejectsFlowlessUDP(t *testing.T) {
	_, echoUDP := startEchoTCPAndUDP(t)
	_, users, port := startVLESSTestServer(t, FlowVision)

	conn := dialVLESSUDP(t, port, users[0].UUIDBytes, "", echoUDP)
	vlessUDPSend(t, conn, []byte("downgrade"))
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var one [1]byte
	if n, err := conn.Read(one[:]); n != 0 || !errors.Is(err, io.EOF) && !isConnReset(err) {
		t.Fatalf("flow-less UDP on Vision-only node must be closed, got n=%d err=%v", n, err)
	}

	conn2 := dialVLESSUDP(t, port, users[0].UUIDBytes, FlowVision, echoUDP)
	vlessUDPSend(t, conn2, []byte("vision-udp"))
	var hdr [2]byte
	_ = conn2.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(conn2, hdr[:]); err != nil {
		t.Fatal(err)
	}
	got, err := vlessUDPRecv(conn2, 3*time.Second)
	if err != nil || string(got) != "vision-udp" {
		t.Fatalf("Vision UDP echo: got %q err=%v", got, err)
	}
}

func isConnReset(err error) bool {
	var ne *net.OpError
	return errors.As(err, &ne) && !ne.Timeout()
}
