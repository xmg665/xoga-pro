package protocol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/dns"
	"github.com/xmg665/xoga/internal/panel"
	"github.com/xmg665/xoga/internal/stats"
)

// startCountingDNSServer launches a minimal authoritative UDP DNS server mapping all A queries
// to replyIP (with 60s TTL) and counting every received DNS query.
func startCountingDNSServer(t *testing.T, replyIP [4]byte) (addr string, queries *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	var cnt atomic.Int32

	go func() {
		buf := make([]byte, 1500)
		for {
			n, cli, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			cnt.Add(1)
			// Find end of QNAME + QTYPE(2) + QCLASS(2)
			pos := 12
			for pos < n && buf[pos] != 0 {
				l := int(buf[pos])
				if l == 0 || pos+1+l > n {
					pos = n
					break
				}
				pos += 1 + l
			}
			if pos+5 > n {
				continue
			}
			qtype := binary.BigEndian.Uint16(buf[pos+1 : pos+3])
			qEnd := pos + 5

			resp := make([]byte, 0, qEnd+16)
			resp = append(resp, buf[0], buf[1]) // ID
			resp = append(resp, 0x81, 0x80)     // QR=1, RD=1, RA=1, NOERROR
			resp = append(resp, 0x00, 0x01)     // QDCOUNT=1
			if qtype == 1 {                     // A record
				resp = append(resp, 0x00, 0x01) // ANCOUNT=1
			} else {
				resp = append(resp, 0x00, 0x00) // NODATA for AAAA
			}
			resp = append(resp, 0x00, 0x00, 0x00, 0x00) // NSCOUNT, ARCOUNT
			resp = append(resp, buf[12:qEnd]...)
			if qtype == 1 {
				resp = append(resp, 0xc0, 0x0c)             // Name pointer to offset 12
				resp = append(resp, 0x00, 0x01, 0x00, 0x01) // TYPE A, CLASS IN
				resp = append(resp, 0x00, 0x00, 0x00, 0x3c) // TTL = 60s
				resp = append(resp, 0x00, 0x04)             // RDLENGTH = 4
				resp = append(resp, replyIP[:]...)
			}
			_, _ = pc.WriteTo(resp, cli)
		}
	}()

	return pc.LocalAddr().String(), &cnt
}

// startBlackholeDNSServer opens a UDP socket that counts queries and never replies.
func startBlackholeDNSServer(t *testing.T) (addr string, queries *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	var cnt atomic.Int32
	go func() {
		buf := make([]byte, 1500)
		for {
			_, _, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			cnt.Add(1)
		}
	}()
	return pc.LocalAddr().String(), &cnt
}

func sumHarvestedForUser(tr *stats.Tracker, uid int) (up, down int64) {
	for _, d := range tr.HarvestTraffic(0) {
		if d.UserID == uid {
			up += d.Upload
			down += d.Download
		}
	}
	return up, down
}

func encodeMuxClientTCPNew(sid uint16, ip4 [4]byte, port uint16, payload []byte) []byte {
	// meta: sid(2) | status=0x01 New(1) | opt(1) | net=0x01 TCP(1) | port(2) | atyp=0x01(1) | ip4(4) => 12B
	opt := byte(0x00)
	if len(payload) > 0 {
		opt = 0x01
	}
	var out bytes.Buffer
	_ = binary.Write(&out, binary.BigEndian, uint16(12))
	_ = binary.Write(&out, binary.BigEndian, sid)
	out.WriteByte(0x01) // New
	out.WriteByte(opt)
	out.WriteByte(0x01) // TCP
	_ = binary.Write(&out, binary.BigEndian, port)
	out.WriteByte(0x01) // IPv4
	out.Write(ip4[:])
	if len(payload) > 0 {
		_ = binary.Write(&out, binary.BigEndian, uint16(len(payload)))
		out.Write(payload)
	}
	return out.Bytes()
}

func encodeMuxClientTCPKeep(sid uint16, payload []byte) []byte {
	var out bytes.Buffer
	_ = binary.Write(&out, binary.BigEndian, uint16(4))
	_ = binary.Write(&out, binary.BigEndian, sid)
	out.WriteByte(0x02) // Keep
	out.WriteByte(0x01) // OptionData
	_ = binary.Write(&out, binary.BigEndian, uint16(len(payload)))
	out.Write(payload)
	return out.Bytes()
}

func encodeXUDPClientDomainFrame(sid uint16, status byte, domain string, port uint16, payload []byte) []byte {
	var meta bytes.Buffer
	_ = binary.Write(&meta, binary.BigEndian, sid)
	meta.WriteByte(status)
	meta.WriteByte(0x01) // OptionData
	if domain != "" {
		meta.WriteByte(0x02) // UDP
		_ = binary.Write(&meta, binary.BigEndian, port)
		meta.WriteByte(0x02) // Domain
		meta.WriteByte(byte(len(domain)))
		meta.WriteString(domain)
	}
	var out bytes.Buffer
	_ = binary.Write(&out, binary.BigEndian, uint16(meta.Len()))
	out.Write(meta.Bytes())
	_ = binary.Write(&out, binary.BigEndian, uint16(len(payload)))
	out.Write(payload)
	return out.Bytes()
}

// ---------------------------------------------------------------------------
// Bug 1 + Bug 2: VLESS handleVLESSMux connection budget wiring + victim eviction
// ---------------------------------------------------------------------------

func TestVLESSMuxWiresConnBudgetAndEvictsLargestWedgedSubStream(t *testing.T) {
	setMuxStall(t, 60*time.Millisecond)

	echoTCP, _ := startEchoTCPAndUDP(t)

	// SOCKS5 server #1: stalls forever (for wedged sub-streams sid 1..16).
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	releaseSOCKS := make(chan struct{})
	t.Cleanup(func() {
		close(releaseSOCKS)
		_ = socksLn.Close()
	})
	go func() {
		for {
			c, err := socksLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				<-releaseSOCKS
			}(c)
		}
	}()
	socksPort := socksLn.Addr().(*net.TCPAddr).Port

	// SOCKS5 server #2: delays CONNECT handshake by 120ms (> 60ms muxEnqueueStall) and then
	// relays to echoTCP so sid=100 has p2 queued while p3 hits muxConnBudget stall!
	slowSocksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = slowSocksLn.Close() })
	go func() {
		for {
			c, err := slowSocksLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var g [2]byte
				if _, err := io.ReadFull(conn, g[:]); err != nil {
					return
				}
				_, _ = io.CopyN(io.Discard, conn, int64(g[1]))
				_, _ = conn.Write([]byte{0x05, 0x00})
				var h [4]byte
				if _, err := io.ReadFull(conn, h[:]); err != nil {
					return
				}
				switch h[3] {
				case 0x01:
					_, _ = io.CopyN(io.Discard, conn, 6)
				case 0x03:
					var dl [1]byte
					_, _ = io.ReadFull(conn, dl[:])
					_, _ = io.CopyN(io.Discard, conn, int64(dl[0])+2)
				case 0x04:
					_, _ = io.CopyN(io.Discard, conn, 18)
				}
				time.Sleep(120 * time.Millisecond)
				up, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(echoTCP))))
				if err != nil {
					return
				}
				defer up.Close()
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				go func() { _, _ = io.Copy(up, conn) }()
				_, _ = io.Copy(conn, up)
			}(c)
		}
	}()
	slowSocksPort := slowSocksLn.Addr().(*net.TCPAddr).Port

	cfg := config.Default()
	cfg.BanPrivateIP = false
	aclEng := acl.NewEngine(false, "", "", "", []acl.DynamicRoute{
		{
			Matches:     []string{"198.51.100.1"},
			Action:      "proxy",
			ActionValue: "socks5://127.0.0.1:" + strconv.Itoa(socksPort),
		},
		{
			Matches:     []string{"198.51.100.2"},
			Action:      "proxy",
			ActionValue: "socks5://127.0.0.1:" + strconv.Itoa(slowSocksPort),
		},
	})
	aclEng.SetPortAndPrivatePolicy("", false)

	vPort := freeLocalPort(t, "tcp")
	cfg.ListenIP = "127.0.0.1"
	cfg.ListenPort = vPort
	tr := stats.NewTracker(cfg)
	users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{
		{ID: 101, UUIDOrPass: "b831381d-6324-4d53-ad4f-8cda48b30811", RemainBytes: -1},
	})
	spec := &panel.NodeSpec{
		Protocol:   "vless",
		ListenIP:   "127.0.0.1",
		ServerPort: vPort,
		Network:    "tcp",
	}
	srv, err := NewServer(cfg, spec, tr, BuildUserIndexForProtocol("vless", users, 0), aclEng)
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
	defer cli.Close()

	// Send VLESS Cmd=0x03 (Mux) header
	var vhdr bytes.Buffer
	vhdr.WriteByte(0x00)
	vhdr.Write(users[0].UUIDBytes[:])
	vhdr.WriteByte(0x00) // addonLen=0
	vhdr.WriteByte(0x03) // CmdMux
	if _, err := cli.Write(vhdr.Bytes()); err != nil {
		t.Fatal(err)
	}

	// Read frames emitted by server in background: track End+Error frames and echoed data for sid=100.
	var rxMu sync.Mutex
	endErrSIDs := make(map[uint16]bool)
	var sid100Echo bytes.Buffer
	sid100Done := make(chan struct{}, 1)

	go func() {
		var respHdr [2]byte
		if _, err := io.ReadFull(cli, respHdr[:]); err != nil {
			return
		}
		var mlenBuf [2]byte
		var mbuf [512]byte
		for {
			if _, err := io.ReadFull(cli, mlenBuf[:]); err != nil {
				return
			}
			mlen := int(binary.BigEndian.Uint16(mlenBuf[:]))
			if mlen < 4 || mlen > len(mbuf) {
				return
			}
			if _, err := io.ReadFull(cli, mbuf[:mlen]); err != nil {
				return
			}
			sid := binary.BigEndian.Uint16(mbuf[0:2])
			st := mbuf[2]
			opt := mbuf[3]
			var data []byte
			if (opt & 0x01) != 0 {
				var dlenBuf [2]byte
				if _, err := io.ReadFull(cli, dlenBuf[:]); err != nil {
					return
				}
				dlen := int(binary.BigEndian.Uint16(dlenBuf[:]))
				data = make([]byte, dlen)
				if _, err := io.ReadFull(cli, data); err != nil {
					return
				}
			}
			rxMu.Lock()
			if st == 0x03 && (opt&0x02) != 0 {
				endErrSIDs[sid] = true
			}
			if sid == 100 && len(data) > 0 {
				sid100Echo.Write(data)
				select {
				case sid100Done <- struct{}{}:
				default:
				}
			}
			rxMu.Unlock()
		}
	}()

	// Fill the 8 MiB muxConnBudget across 16 wedged sub-streams (sid 1..16), each queuing
	// EXACTLY 512 KiB in txCh (below per-sub-stream overflow, so without muxConnBudget wired
	// NONE of them would ever abort!).
	// Note: send New without payload so runMuxTCPSubSession enters DialOutbound with firstChunk=nil,
	// then send 16 x 32 KiB Keep frames = 512 KiB queued in sub.txCh per stream (16 * 512 KiB = 8 MiB).
	chunk32K := bytes.Repeat([]byte("W"), 32<<10)
	for sid := uint16(1); sid <= 16; sid++ {
		if _, err := cli.Write(encodeMuxClientTCPNew(sid, [4]byte{198, 51, 100, 1}, 80, nil)); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(30 * time.Millisecond) // let runMuxTCPSubSession enter DialOutbound so txCh stays full
	for sid := uint16(1); sid <= 16; sid++ {
		for f := 0; f < 16; f++ {
			if _, err := cli.Write(encodeMuxClientTCPKeep(sid, chunk32K)); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Open healthy sub-stream sid=100 to 198.51.100.1? Wait: if sid=100 dials echoTCP (127.0.0.1),
	// to ensure sid=100 hits muxConnBudget on its 2nd frame before its upload writer drains Frame 1,
	// send New + Keep1 + Keep2 in one coalesced Write! Wait: New's payload may be consumed as firstChunk,
	// so send New(p1) + Keep(p2) + Keep(p3) in a single Write so enqueue(p2) sets q=len(p2)>0 and
	// enqueue(p3) immediately hits muxConnBudget == 8 MiB while sid=100 is still dialing!
	p1 := bytes.Repeat([]byte("A"), 8192)
	p2 := bytes.Repeat([]byte("B"), 8192)
	p3 := bytes.Repeat([]byte("C"), 8192)
	var burst bytes.Buffer
	burst.Write(encodeMuxClientTCPNew(100, [4]byte{198, 51, 100, 2}, echoTCP, p1))
	burst.Write(encodeMuxClientTCPKeep(100, p2))
	burst.Write(encodeMuxClientTCPKeep(100, p3))
	if _, err := cli.Write(burst.Bytes()); err != nil {
		t.Fatal(err)
	}

	wantTotal := len(p1) + len(p2) + len(p3)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rxMu.Lock()
		gotLen := sid100Echo.Len()
		healthyKilled := endErrSIDs[100]
		rxMu.Unlock()
		if healthyKilled {
			t.Fatal("healthy sub-stream sid=100 was killed by connection-budget stall instead of wedged sibling")
		}
		if gotLen >= wantTotal {
			break
		}
		select {
		case <-sid100Done:
		case <-time.After(20 * time.Millisecond):
		}
	}

	rxMu.Lock()
	gotEcho := sid100Echo.Bytes()
	evictedWedged := 0
	for sid := uint16(1); sid <= 16; sid++ {
		if endErrSIDs[sid] {
			evictedWedged++
		}
	}
	healthyKilled := endErrSIDs[100]
	rxMu.Unlock()

	if healthyKilled {
		t.Fatal("healthy sub-stream sid=100 received End+Error")
	}
	wantEcho := append(append(append([]byte(nil), p1...), p2...), p3...)
	if !bytes.Equal(gotEcho, wantEcho) {
		t.Fatalf("healthy sub-stream echo mismatch: got %d bytes, want %d bytes", len(gotEcho), len(wantEcho))
	}
	if evictedWedged == 0 {
		t.Fatal("expected muxConnBudget in handleVLESSMux to evict at least one 512 KiB wedged sub-stream with End+Error")
	}
}

// ---------------------------------------------------------------------------
// Bug 1: Detached goroutine byte-accounting lifetime (Mux TCP & VLESS XUDP)
// ---------------------------------------------------------------------------

func TestDetachedGoroutineAsyncByteAccountingRetainsRetiredUser(t *testing.T) {
	t.Run("MuxTCPUploadWriterAfterSubStreamRelease", func(t *testing.T) {
		srv, user := newMuxTestServer(t)
		tr := srv.tracker

		// Backend immediately sends EOF on its write half so runMuxTCPSubSession's download loop
		// finishes and calls ReleaseSubStream() BEFORE the rate-limited upload writer finishes!
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.CloseWrite() // immediate EOF to runMuxTCPSubSession download loop!
			}
			_, _ = io.Copy(io.Discard, c)
		}()
		port := uint16(ln.Addr().(*net.TCPAddr).Port)

		// At 100 KB/s (25 KB GCRA burst), a 40 KB firstChunk sleeps ~150ms in ul.Wait(40000)
		// BEFORE calling user.AddUpload(40000), outliving runMuxTCPSubSession + ReleaseSubStream()!
		user.UpdateLimits(100_000, 0, 0, false)

		sub := newMuxTCPSubSession()
		payload := bytes.Repeat([]byte("U"), 40_000)
		sub.enqueue(payload)
		sub.closeClientTx()

		if err := user.AcquireSubStream(); err != nil {
			t.Fatal(err)
		}
		subDone := make(chan struct{})
		go srv.runMuxTCPSubSession(7, "127.0.0.1", port, user, sub, func([]byte) error { return nil }, nil, func() {
			close(subDone)
		})

		// Wait for runMuxTCPSubSession (and user.ReleaseSubStream()) to return while upload writer is still in ul.Wait.
		select {
		case <-subDone:
		case <-time.After(3 * time.Second):
			t.Fatal("runMuxTCPSubSession did not return after remote EOF")
		}

		tr.ReconcileUsers(nil)
		// Harvest while upload writer is still sleeping in ul.Wait: without AcquireAsyncWork(),
		// HarvestTraffic would observe activeSessions()==0 and drop the retired entry right here!
		up1, _ := sumHarvestedForUser(tr, user.ID)

		time.Sleep(220 * time.Millisecond) // let ul.Wait(40000) finish -> user.AddUpload(40000) -> ReleaseAsyncWork()
		up2, _ := sumHarvestedForUser(tr, user.ID)
		if up1+up2 != 40_000 {
			t.Fatalf("retired user upload bytes lost when upload writer outlived ReleaseSubStream: harvested %d+%d=%d, want 40000",
				up1, up2, up1+up2)
		}
	})

	t.Run("VLESSXUDPReplyReaderAfterMuxSessionRelease", func(t *testing.T) {
		vPort := freeLocalPort(t, "tcp")
		cfg := config.Default()
		cfg.BanPrivateIP = false
		cfg.ListenIP = "127.0.0.1"
		cfg.ListenPort = vPort
		aclEng := acl.NewEngine(false, "", "", "", nil)
		aclEng.SetPortAndPrivatePolicy("", false)

		tr := stats.NewTracker(cfg)
		users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{
			{ID: 202, UUIDOrPass: "b831381d-6324-4d53-ad4f-8cda48b30811", SpeedLimit: 100_000, RemainBytes: -1},
		})
		user := users[0]

		srv, err := NewServer(cfg, &panel.NodeSpec{
			Protocol: "vless", ListenIP: "127.0.0.1", ServerPort: vPort, Network: "tcp",
		}, tr, BuildUserIndexForProtocol("vless", users, 0), aclEng)
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		// UDP backend sends one 40 KB reply (~150ms sleep in XUDP reader's ul.Wait(40000)).
		udpBack, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer udpBack.Close()
		sentReply := make(chan struct{})
		go func() {
			buf := make([]byte, 2048)
			_, raddr, err := udpBack.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpBack.WriteTo(bytes.Repeat([]byte("R"), 40_000), raddr)
			close(sentReply)
		}()
		udpPort := uint16(udpBack.LocalAddr().(*net.UDPAddr).Port)

		cli, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(vPort)))
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()

		var req bytes.Buffer
		req.WriteByte(0x00)
		req.Write(user.UUIDBytes[:])
		req.WriteByte(0x00)
		req.WriteByte(0x03) // CmdMux
		var meta bytes.Buffer
		_ = binary.Write(&meta, binary.BigEndian, uint16(1))
		meta.WriteByte(0x01) // New
		meta.WriteByte(0x01) // OptionData
		meta.WriteByte(0x02) // UDP
		_ = binary.Write(&meta, binary.BigEndian, udpPort)
		meta.WriteByte(0x01) // IPv4
		meta.Write([]byte{127, 0, 0, 1})
		_ = binary.Write(&req, binary.BigEndian, uint16(meta.Len()))
		req.Write(meta.Bytes())
		_ = binary.Write(&req, binary.BigEndian, uint16(4))
		req.WriteString("ping")
		if _, err := cli.Write(req.Bytes()); err != nil {
			t.Fatal(err)
		}

		// Wait until UDP backend sent the 40 KB reply and XUDP reader entered ul.Wait(40000),
		// then close cli so handleVLESSMux exits and calls ReleaseMuxSession BEFORE ul.Wait finishes!
		select {
		case <-sentReply:
		case <-time.After(3 * time.Second):
			t.Fatal("udp backend never received ping")
		}
		time.Sleep(25 * time.Millisecond)
		_ = cli.Close()
		time.Sleep(20 * time.Millisecond) // let handleVLESSMux unwind and call ReleaseMuxSession

		tr.ReconcileUsers(nil)
		_, down1 := sumHarvestedForUser(tr, user.ID)
		time.Sleep(220 * time.Millisecond) // let XUDP reply reader finish ul.Wait(40000) + AddDownload
		_, down2 := sumHarvestedForUser(tr, user.ID)
		if down1+down2 != 40_000 {
			t.Fatalf("retired user XUDP download bytes lost: got %d+%d=%d, want 40000", down1, down2, down1+down2)
		}
	})
}

// ---------------------------------------------------------------------------
// Bug 2: Session-budget stall victim selection (AnyTLS & MuxCool unit tests)
// ---------------------------------------------------------------------------

func TestAnyTLSSessionBudgetStallEvictsLargestStreamNotHealthy(t *testing.T) {
	setAnyTLSTimers(t, 80*time.Millisecond, 15*time.Millisecond)

	t.Run("SingleLargestEvictionAllowsZeroBufferedHealthyStream", func(t *testing.T) {
		sess := newTestAnyTLSSession(t)
		nWedged := anytlsSessionRxBudget / anytlsStreamRxCap // 32 x 256 KiB = 8 MiB
		wedged := make([]*anytlsStream, 0, nWedged)
		for i := 0; i < nWedged; i++ {
			st := mustOpen(t, sess, uint32(i+1))
			st.pushRx(make([]byte, anytlsStreamRxCap))
			wedged = append(wedged, st)
		}

		healthy := mustOpen(t, sess, 9001)
		want := fillPattern(16384, 0x33)
		done := pushAsync(healthy, want)
		expectDone(t, done, "healthy stream unblocked by evicting wedged sibling")

		if healthy.localClose || healthy.peerEOF {
			t.Fatal("healthy stream with 0 buffered bytes must NOT be killed")
		}
		got := make([]byte, len(want))
		if _, err := io.ReadFull(healthy, got); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("healthy stream read mismatch: err=%v", err)
		}

		// Exactly 1 wedged stream should have been killed and FIN'd.
		select {
		case f := <-sess.ctrlCh:
			if f.cmd != anytlsCmdFIN || f.streamID == 9001 {
				t.Fatalf("unexpected control frame: cmd=%d sid=%d", f.cmd, f.streamID)
			}
		default:
			t.Fatal("expected cmdFIN for evicted wedged stream")
		}
		// A second healthy stream immediately afterwards must ALSO succeed without stalling!
		healthy2 := mustOpen(t, sess, 9002)
		want2 := fillPattern(8192, 0x77)
		start := time.Now()
		healthy2.pushRx(want2)
		if el := time.Since(start); el >= 50*time.Millisecond {
			t.Fatalf("second healthy stream stalled (%v) despite freed session budget", el)
		}
		for _, st := range append(wedged, healthy, healthy2) {
			_ = st.Close()
		}
	})

	t.Run("MultiStreamEvictionUntilEnoughBudgetFreed", func(t *testing.T) {
		sess := newTestAnyTLSSession(t)
		// 256 streams x 32 KiB = 8 MiB; healthy stream needs 48 KiB -> must evict 2 streams (64 KiB freed).
		const perWedged = 32 << 10
		count := anytlsSessionRxBudget / perWedged
		for i := 0; i < count; i++ {
			st := mustOpen(t, sess, uint32(i+1))
			st.pushRx(make([]byte, perWedged))
		}
		healthy := mustOpen(t, sess, 9999)
		payload := fillPattern(48<<10, 0x55)
		expectDone(t, pushAsync(healthy, payload), "multi-evict")
		if healthy.localClose || healthy.peerEOF || healthy.rxBuf.Len() != len(payload) {
			t.Fatalf("healthy stream state invalid: closed=%v len=%d", healthy.localClose, healthy.rxBuf.Len())
		}
		fins := 0
		for {
			select {
			case f := <-sess.ctrlCh:
				if f.cmd == anytlsCmdFIN {
					if f.streamID == 9999 {
						t.Fatal("healthy stream must not receive FIN")
					}
					fins++
				}
			default:
				goto checked
			}
		}
	checked:
		if fins != 2 {
			t.Fatalf("expected exactly 2 wedged streams evicted to free >=48 KiB, got %d", fins)
		}
		sess.closeAllStreams()
	})
}

func TestMuxConnBudgetStallEvictsLargestSubSessionNotHealthy(t *testing.T) {
	setMuxStall(t, 80*time.Millisecond)

	b := newMuxConnBudget()
	b.max = 256 << 10

	var endFrames frameLog
	wedged := newMuxTCPSubSessionWithBudget(b)
	wedged.setErrorAbortHook(func() {
		wedged.sendEndFrame(11, true, endFrames.write)
	})
	// Queue 256 KiB on wedged (fills b.max while staying <= 512 KiB per-sub-stream cap).
	for i := 0; i < 4; i++ {
		if !wedged.enqueue(make([]byte, 64<<10)) {
			t.Fatal("wedged setup enqueue failed")
		}
	}

	healthy := newMuxTCPSubSessionWithBudget(b)
	healthy.setErrorAbortHook(func() {
		healthy.sendEndFrame(22, true, endFrames.write)
	})
	f1 := fillPattern(32<<10, 0x11)
	f2 := fillPattern(32<<10, 0x22)
	// First frame into empty sub-stream is admitted immediately; second frame stalls on b.max.
	if !healthy.enqueue(f1) {
		t.Fatal("healthy first frame failed")
	}
	if !healthy.enqueue(f2) {
		t.Fatal("healthy second frame should succeed after evicting larger wedged sibling")
	}
	if healthy.aborted.Load() || healthy.internalErr.Load() {
		t.Fatal("healthy sub-session was aborted")
	}
	if !wedged.aborted.Load() || !wedged.internalErr.Load() {
		t.Fatal("expected wedged sub-session holding 256 KiB to be aborted with internalErr")
	}
	last := endFrames.last()
	if !isMuxEndErr(last) || binary.BigEndian.Uint16(last[2:4]) != 11 {
		t.Fatalf("expected End+Error frame for wedged sid=11, got %x", last)
	}

	got1, ok1 := healthy.dequeue()
	got2, ok2 := healthy.dequeue()
	if !ok1 || !ok2 || !bytes.Equal(got1, f1) || !bytes.Equal(got2, f2) {
		t.Fatal("healthy sub-session payload corrupted")
	}
	healthy.abort()
	if u := b.used.Load(); u != 0 {
		t.Fatalf("muxConnBudget leak: %d", u)
	}
}

// ---------------------------------------------------------------------------
// Bug 3: AnyTLS UoT isConnect reply source pinning & single resolution
// ---------------------------------------------------------------------------

func TestAnyTLSUoTConnectSourcePinningAndSingleResolve(t *testing.T) {
	dnsAddr, dnsQueries := startCountingDNSServer(t, [4]byte{127, 0, 0, 1})

	// Real UDP target that records the proxy's outbound UDP socket address and echoes payloads.
	realUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer realUDP.Close()
	realPort := uint16(realUDP.LocalAddr().(*net.UDPAddr).Port)

	proxyOutAddrCh := make(chan net.Addr, 8)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := realUDP.ReadFrom(buf)
			if err != nil {
				return
			}
			select {
			case proxyOutAddrCh <- addr:
			default:
			}
			_, _ = realUDP.WriteTo(buf[:n], addr)
		}
	}()

	spoofUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer spoofUDP.Close()

	anyPort := freeLocalPort(t, "tcp")
	cfg := config.Default()
	cfg.BanPrivateIP = false
	cfg.ListenIP = "127.0.0.1"
	cfg.ListenPort = anyPort
	cfg.CertMode = "self"
	aclEng := acl.NewEngine(false, "", "", "", nil)
	aclEng.SetPortAndPrivatePolicy("", false)

	tr := stats.NewTracker(cfg)
	pass := "anytls-uot-connect-secret"
	users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{
		{ID: 303, UUIDOrPass: pass, RemainBytes: -1},
	})
	// Use a resolver whose upstream is our counting DNS server; also swap dnsRes after stream
	// creation to a blackhole resolver to prove packets 2..5 do NOT re-resolve fixedHost!
	res1 := dns.NewResolver("", "", []string{dnsAddr}, "ipv4_only")
	srv, err := NewServer(cfg, &panel.NodeSpec{
		Protocol: "anytls", ListenIP: "127.0.0.1", ServerPort: anyPort, Network: "tcp", TLSMode: 1, ServerName: "localhost",
	}, tr, BuildUserIndexForProtocol("anytls", users, 0), aclEng, res1)
	if err != nil {
		t.Fatal(err)
	}
	srv.testUDPIdleOverride = 250 * time.Millisecond
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	c, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(anyPort)), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	var wire bytes.Buffer
	h := sha256.Sum256([]byte(pass))
	wire.Write(h[:])
	_ = binary.Write(&wire, binary.BigEndian, uint16(0)) // pad0 = 0
	writeAnyFrame := func(buf *bytes.Buffer, cmd byte, sid uint32, data []byte) {
		var hdr [7]byte
		hdr[0] = cmd
		binary.BigEndian.PutUint32(hdr[1:5], sid)
		binary.BigEndian.PutUint16(hdr[5:7], uint16(len(data)))
		buf.Write(hdr[:])
		buf.Write(data)
	}
	writeAnyFrame(&wire, anytlsCmdSettings, 0, []byte("v=2"))
	writeAnyFrame(&wire, anytlsCmdSYN, 1, nil)

	// Stream 1: SOCKS5 dest = sp.v2.udp-over-tcp.arpa:0, UoT v2 header: isConnect=1 + fixed target "uot-fixed.test:realPort"
	var uotInit bytes.Buffer
	uotInit.WriteByte(0x03)
	uotInit.WriteByte(byte(len(uotMagicV2)))
	uotInit.WriteString(uotMagicV2)
	_ = binary.Write(&uotInit, binary.BigEndian, uint16(0))
	uotInit.WriteByte(0x01) // isConnect = 1
	targetHost := "uot-fixed.test"
	uotInit.WriteByte(0x03)
	uotInit.WriteByte(byte(len(targetHost)))
	uotInit.WriteString(targetHost)
	_ = binary.Write(&uotInit, binary.BigEndian, realPort)
	// First connected UoT packet: [len(2B) | "pkt-0"]
	msg0 := []byte("pkt-0")
	_ = binary.Write(&uotInit, binary.BigEndian, uint16(len(msg0)))
	uotInit.Write(msg0)
	writeAnyFrame(&wire, anytlsCmdPSH, 1, uotInit.Bytes())

	if _, err := c.Write(wire.Bytes()); err != nil {
		t.Fatal(err)
	}

	var proxyOutAddr net.Addr
	select {
	case proxyOutAddr = <-proxyOutAddrCh:
	case <-time.After(3 * time.Second):
		t.Fatal("real UDP target never received packet 0")
	}
	if q := dnsQueries.Load(); q != 1 {
		t.Fatalf("expected 1 initial DNS query for fixedHost, got %d", q)
	}

	// Swap ACL atomically via UpdateACL to block uot-fixed.test: because UoT isConnect resolves
	// fixedHost + ACL ONCE at stream start, packets 1..4 must STILL be delivered without re-resolving!
	blockACL := acl.NewEngine(false, "", "", "", []acl.DynamicRoute{
		{Matches: []string{"uot-fixed.test"}, Action: "block"},
	})
	srv.UpdateACL(blockACL)

	// Inject 10 spoofed 1000-byte UDP packets from spoofUDP directly to proxyOutAddr!
	spoofPayload := bytes.Repeat([]byte("S"), 1000)
	for i := 0; i < 10; i++ {
		if _, err := spoofUDP.WriteTo(spoofPayload, proxyOutAddr); err != nil {
			t.Fatal(err)
		}
	}

	// Send 4 more valid connected UoT packets ("pkt-1" .. "pkt-4")
	var more bytes.Buffer
	for i := 1; i <= 4; i++ {
		m := []byte("pkt-" + strconv.Itoa(i))
		var p bytes.Buffer
		_ = binary.Write(&p, binary.BigEndian, uint16(len(m)))
		p.Write(m)
		writeAnyFrame(&more, anytlsCmdPSH, 1, p.Bytes())
	}
	if _, err := c.Write(more.Bytes()); err != nil {
		t.Fatal(err)
	}

	// Read AnyTLS stream 1 data until we get all 5 echoed packets (5 * (2 + 5) = 35 bytes),
	// then keep injecting spoofed packets every 40ms and verify the stream STILL closes on the
	// 250ms idle deadline (spoofed packets must NOT refresh deadlines!).
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	var streamRx bytes.Buffer
	gotFIN := false
	stopSpoof := make(chan struct{})
	defer close(stopSpoof)
	spoofStarted := false

	for !gotFIN {
		var fh [7]byte
		if _, err := io.ReadFull(c, fh[:]); err != nil {
			t.Fatalf("read anytls frame waiting for echoes/idle FIN: %v", err)
		}
		cmd := fh[0]
		sid := binary.BigEndian.Uint32(fh[1:5])
		dlen := int(binary.BigEndian.Uint16(fh[5:7]))
		var data []byte
		if dlen > 0 {
			data = make([]byte, dlen)
			if _, err := io.ReadFull(c, data); err != nil {
				t.Fatal(err)
			}
		}
		if cmd == anytlsCmdPSH && sid == 1 {
			streamRx.Write(data)
			if streamRx.Len() >= 35 && !spoofStarted {
				spoofStarted = true
				go func() {
					tk := time.NewTicker(40 * time.Millisecond)
					defer tk.Stop()
					for {
						select {
						case <-stopSpoof:
							return
						case <-tk.C:
							_, _ = spoofUDP.WriteTo(spoofPayload, proxyOutAddr)
						}
					}
				}()
			}
		} else if cmd == anytlsCmdFIN && sid == 1 {
			gotFIN = true
		}
	}

	if streamRx.Len() != 35 {
		t.Fatalf("expected exactly 35 bytes (5 valid echoes, 0 spoofed packets), got %d bytes (%x)", streamRx.Len(), streamRx.Bytes())
	}
	if q := dnsQueries.Load(); q != 1 {
		t.Fatalf("UoT isConnect re-queried DNS on subsequent packets: %d queries, want 1", q)
	}
	_, downBytes := sumHarvestedForUser(tr, 303)
	// Valid download payload is 5 * 5 = 25 bytes; spoofed was >10,000 bytes!
	if downBytes != 25 {
		t.Fatalf("expected user download billed for 25 valid bytes only (no spoofed bytes), got %d", downBytes)
	}
}

// ---------------------------------------------------------------------------
// Bug 4: Per-connection UDP domain resolution cache & 2s inline DNS timeout
// ---------------------------------------------------------------------------

func TestPerConnUDPDomainCacheUnitAndEndToEnd(t *testing.T) {
	if udpInlineResolveTimeout != 2*time.Second {
		t.Fatalf("expected default udpInlineResolveTimeout == 2s, got %v", udpInlineResolveTimeout)
	}

	t.Run("CacheBoundsNegativeTTLAndACLInvalidation", func(t *testing.T) {
		oldPos, oldNeg, oldTO := udpTargetCachePosTTL, udpTargetCacheNegTTL, udpInlineResolveTimeout
		udpTargetCachePosTTL = 5 * time.Second
		udpTargetCacheNegTTL = 80 * time.Millisecond
		udpInlineResolveTimeout = 120 * time.Millisecond
		t.Cleanup(func() {
			udpTargetCachePosTTL, udpTargetCacheNegTTL, udpInlineResolveTimeout = oldPos, oldNeg, oldTO
		})

		dnsAddr, dnsCnt := startCountingDNSServer(t, [4]byte{127, 0, 0, 1})
		bhAddr, bhCnt := startBlackholeDNSServer(t)

		cfg := config.Default()
		cfg.BanPrivateIP = false
		aclEng := acl.NewEngine(false, "", "", "", nil)
		aclEng.SetPortAndPrivatePolicy("", false)
		tr := stats.NewTracker(cfg)
		srv, err := NewServer(cfg, &panel.NodeSpec{Protocol: "vless", ListenIP: "127.0.0.1", ServerPort: 0}, tr, nil, aclEng,
			dns.NewResolver("", "", []string{dnsAddr}, "ipv4_only"))
		if err != nil {
			t.Fatal(err)
		}

		var cache udpTargetCache
		// 1. Resolve domain once -> cached positively; swap dnsRes to blackhole -> 20 more lookups hit cache in 0ms!
		addr1, _, err := srv.resolveUDPTargetCached(context.Background(), &cache, "game.example.test", 9000)
		if err != nil || addr1.Port != 9000 || dnsCnt.Load() != 1 {
			t.Fatalf("initial resolve failed: addr=%v err=%v cnt=%d", addr1, err, dnsCnt.Load())
		}
		srv.dnsRes = dns.NewResolver("", "", []string{bhAddr}, "ipv4_only")
		for i := 0; i < 20; i++ {
			addrN, _, err := srv.resolveUDPTargetCached(context.Background(), &cache, "game.example.test", 9000)
			if err != nil || addrN.String() != addr1.String() {
				t.Fatalf("cached lookup %d failed: %v", i, err)
			}
		}
		if bhCnt.Load() != 0 {
			t.Fatalf("positive cache missed: blackhole DNS got %d queries", bhCnt.Load())
		}

		// 2. Blackholed domain times out at udpInlineResolveTimeout (120ms, NOT 4s!) and negative-caches!
		start := time.Now()
		_, _, err = srv.resolveUDPTargetCached(context.Background(), &cache, "dead.example.test", 53)
		el1 := time.Since(start)
		if err == nil || el1 > 500*time.Millisecond {
			t.Fatalf("expected ~120ms inline DNS timeout error, got err=%v elapsed=%v", err, el1)
		}
		start2 := time.Now()
		for i := 0; i < 10; i++ {
			if _, _, err := srv.resolveUDPTargetCached(context.Background(), &cache, "dead.example.test", 53); err == nil {
				t.Fatal("expected cached negative error")
			}
		}
		if el2 := time.Since(start2); el2 > 25*time.Millisecond {
			t.Fatalf("negative cache did not prevent repeat stalls: %v", el2)
		}

		// 3. Capacity bound: inserting 100 distinct (host, port) pairs keeps len(cache.entries) <= 64.
		srv.dnsRes = dns.NewResolver("", "", []string{dnsAddr}, "ipv4_only")
		for i := 0; i < 100; i++ {
			_, _, _ = srv.resolveUDPTargetCached(context.Background(), &cache, "h"+strconv.Itoa(i)+".example.test", uint16(1000+i))
		}
		if len(cache.entries) > udpTargetCacheMaxEntries {
			t.Fatalf("cache exceeded max entries: got %d > %d", len(cache.entries), udpTargetCacheMaxEntries)
		}

		// 4. Hot ACL update invalidates cached positive entry immediately.
		blockACL := acl.NewEngine(false, "", "", "", []acl.DynamicRoute{
			{Matches: []string{"example.test"}, Action: "block"},
		})
		srv.UpdateACL(blockACL)
		if _, _, err := srv.resolveUDPTargetCached(context.Background(), &cache, "h99.example.test", 1099); !errors.Is(err, errUDPTargetBlocked) {
			t.Fatalf("expected errUDPTargetBlocked after UpdateACL, got %v", err)
		}
	})

	t.Run("EndToEndProtocolsUsePerConnCache", func(t *testing.T) {
		oldTO := udpInlineResolveTimeout
		udpInlineResolveTimeout = 80 * time.Millisecond
		t.Cleanup(func() { udpInlineResolveTimeout = oldTO })

		_, echoUDP := startEchoTCPAndUDP(t)
		// Selective DNS server: resolves "*.ok.test" -> 127.0.0.1 immediately, blackholes "*.bh.test"
		// (never replies, so dns.Resolver singleflight stays in-flight for 4s while per-conn
		// udpTargetCache negatively caches "*.bh.test" after the 80ms inline timeout!).
		dnsPC, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = dnsPC.Close() })
		dnsAddr := dnsPC.LocalAddr().String()
		go func() {
			buf := make([]byte, 1500)
			for {
				n, cli, err := dnsPC.ReadFrom(buf)
				if err != nil {
					return
				}
				if n < 17 {
					continue
				}
				pos := 12
				var labels []string
				for pos < n && buf[pos] != 0 {
					l := int(buf[pos])
					if pos+1+l > n {
						pos = n
						break
					}
					labels = append(labels, strings.ToLower(string(buf[pos+1:pos+1+l])))
					pos += 1 + l
				}
				if pos+5 > n {
					continue
				}
				qname := strings.Join(labels, ".")
				if strings.HasSuffix(qname, ".bh.test") {
					continue // blackhole!
				}
				qtype := binary.BigEndian.Uint16(buf[pos+1 : pos+3])
				qEnd := pos + 5
				resp := make([]byte, 0, qEnd+16)
				resp = append(resp, buf[0], buf[1], 0x81, 0x80, 0x00, 0x01)
				if qtype == 1 {
					resp = append(resp, 0x00, 0x01)
				} else {
					resp = append(resp, 0x00, 0x00)
				}
				resp = append(resp, 0x00, 0x00, 0x00, 0x00)
				resp = append(resp, buf[12:qEnd]...)
				if qtype == 1 {
					resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 127, 0, 0, 1)
				}
				_, _ = dnsPC.WriteTo(resp, cli)
			}
		}()

		// Across all 4 UDP protocols: Packet 1 to "*.bh.test" times out after 80ms; then a burst of
		// 15 more packets to "*.bh.test" + 1 packet to "*.ok.test" MUST echo "*.ok.test" in <250ms
		// (without per-conn negative caching, 15 * 80ms = 1.2s+ stall!).
		t.Run("VLESS_XUDP", func(t *testing.T) {
			vPort := freeLocalPort(t, "tcp")
			cfg := config.Default()
			cfg.BanPrivateIP = false
			cfg.ListenIP = "127.0.0.1"
			cfg.ListenPort = vPort
			aclEng := acl.NewEngine(false, "", "", "", nil)
			aclEng.SetPortAndPrivatePolicy("", false)
			tr := stats.NewTracker(cfg)
			users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 1, UUIDOrPass: "b831381d-6324-4d53-ad4f-8cda48b30811"}})
			srv, err := NewServer(cfg, &panel.NodeSpec{Protocol: "vless", ListenIP: "127.0.0.1", ServerPort: vPort, Network: "tcp"},
				tr, BuildUserIndexForProtocol("vless", users, 0), aclEng, dns.NewResolver("", "", []string{dnsAddr}, "ipv4_only"))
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
			defer cli.Close()
			var hdr bytes.Buffer
			hdr.WriteByte(0x00)
			hdr.Write(users[0].UUIDBytes[:])
			hdr.WriteByte(0x00)
			hdr.WriteByte(0x03)
			hdr.Write(encodeXUDPClientDomainFrame(1, 0x01, "xudp.bh.test", echoUDP, []byte("bh")))
			hdr.Write(encodeXUDPClientDomainFrame(2, 0x01, "xudp.ok.test", echoUDP, []byte("p1")))
			if _, err := cli.Write(hdr.Bytes()); err != nil {
				t.Fatal(err)
			}
			_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
			var respHdr [2 + 2 + 12 + 2 + 2]byte
			if _, err := io.ReadFull(cli, respHdr[:]); err != nil {
				t.Fatal(err)
			}

			start := time.Now()
			var burst bytes.Buffer
			for i := 0; i < 15; i++ {
				burst.Write(encodeXUDPClientDomainFrame(1, 0x02, "xudp.bh.test", echoUDP, []byte("bh")))
			}
			burst.Write(encodeXUDPClientDomainFrame(2, 0x02, "xudp.ok.test", echoUDP, []byte("p2")))
			if _, err := cli.Write(burst.Bytes()); err != nil {
				t.Fatal(err)
			}
			var frame2 [2 + 12 + 2 + 2]byte
			if _, err := io.ReadFull(cli, frame2[:]); err != nil || string(frame2[len(frame2)-2:]) != "p2" {
				t.Fatalf("cached XUDP packet 2 failed: err=%v tail=%q", err, frame2[len(frame2)-2:])
			}
			if el := time.Since(start); el > 350*time.Millisecond {
				t.Fatalf("VLESS XUDP per-conn cache did not bypass 15x blackholed lookups: %v", el)
			}
		})

		t.Run("Trojan_UDP", func(t *testing.T) {
			tPort := freeLocalPort(t, "tcp")
			cfg := config.Default()
			cfg.BanPrivateIP = false
			cfg.ForceCloseSSL = true
			cfg.ListenIP = "127.0.0.1"
			cfg.ListenPort = tPort
			aclEng := acl.NewEngine(false, "", "", "", nil)
			aclEng.SetPortAndPrivatePolicy("", false)
			tr := stats.NewTracker(cfg)
			users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 2, UUIDOrPass: "trojan-udp-pass"}})
			srv, err := NewServer(cfg, &panel.NodeSpec{Protocol: "trojan", ListenIP: "127.0.0.1", ServerPort: tPort, Network: "tcp"},
				tr, BuildUserIndexForProtocol("trojan", users, 0), aclEng, dns.NewResolver("", "", []string{dnsAddr}, "ipv4_only"))
			if err != nil {
				t.Fatal(err)
			}
			if err := srv.Start(); err != nil {
				t.Fatal(err)
			}
			defer srv.Close()

			cli, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tPort)))
			if err != nil {
				t.Fatal(err)
			}
			defer cli.Close()

			makeTrojanPkt := func(dom string, pay []byte) []byte {
				var b bytes.Buffer
				b.WriteByte(0x03)
				b.WriteByte(byte(len(dom)))
				b.WriteString(dom)
				_ = binary.Write(&b, binary.BigEndian, echoUDP)
				_ = binary.Write(&b, binary.BigEndian, uint16(len(pay)))
				b.WriteString("\r\n")
				b.Write(pay)
				return b.Bytes()
			}
			var handshake bytes.Buffer
			handshake.Write(users[0].TrojanHash[:])
			handshake.WriteString("\r\n")
			handshake.WriteByte(0x03)
			handshake.Write([]byte{0x01, 0, 0, 0, 0, 0, 0})
			handshake.WriteString("\r\n")
			handshake.Write(makeTrojanPkt("trojan.bh.test", []byte("bh")))
			handshake.Write(makeTrojanPkt("trojan.ok.test", []byte("t1")))
			if _, err := cli.Write(handshake.Bytes()); err != nil {
				t.Fatal(err)
			}
			_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
			var reply1 [1 + 4 + 2 + 2 + 2 + 2]byte
			if _, err := io.ReadFull(cli, reply1[:]); err != nil {
				t.Fatal(err)
			}

			start := time.Now()
			var burst bytes.Buffer
			for i := 0; i < 15; i++ {
				burst.Write(makeTrojanPkt("trojan.bh.test", []byte("bh")))
			}
			burst.Write(makeTrojanPkt("trojan.ok.test", []byte("t2")))
			if _, err := cli.Write(burst.Bytes()); err != nil {
				t.Fatal(err)
			}
			var reply2 [1 + 4 + 2 + 2 + 2 + 2]byte
			if _, err := io.ReadFull(cli, reply2[:]); err != nil || string(reply2[len(reply2)-2:]) != "t2" {
				t.Fatalf("cached Trojan UDP packet 2 failed: err=%v", err)
			}
			if el := time.Since(start); el > 350*time.Millisecond {
				t.Fatalf("Trojan UDP per-conn cache did not bypass 15x blackholed lookups: %v", el)
			}
		})

		t.Run("Hysteria2_UDP", func(t *testing.T) {
			hy2Port := freeLocalPort(t, "udp")
			cfg := config.Default()
			cfg.BanPrivateIP = false
			cfg.ListenIP = "127.0.0.1"
			cfg.ListenPort = hy2Port
			cfg.CertMode = "self"
			aclEng := acl.NewEngine(false, "", "", "", nil)
			aclEng.SetPortAndPrivatePolicy("", false)
			tr := stats.NewTracker(cfg)
			secret := "hy2-cache-secret"
			users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 3, UUIDOrPass: secret}})
			srv, err := NewServer(cfg, &panel.NodeSpec{
				Protocol: "hysteria2", ListenIP: "127.0.0.1", ServerPort: hy2Port, Network: "quic", TLSMode: 1, ServerName: "localhost",
			}, tr, BuildUserIndexForProtocol("hysteria2", users, 0), aclEng, dns.NewResolver("", "", []string{dnsAddr}, "ipv4_only"))
			if err != nil {
				t.Fatal(err)
			}
			if err := srv.Start(); err != nil {
				t.Fatal(err)
			}
			defer srv.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			qconn, err := quic.DialAddr(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(hy2Port)), &tls.Config{
				InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3},
			}, &quic.Config{EnableDatagrams: true})
			if err != nil {
				t.Fatal(err)
			}
			defer qconn.CloseWithError(0, "")

			cc := (&http3.Transport{}).NewClientConn(qconn)
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://hysteria/auth", nil)
			req.Header.Set("Hysteria-Auth", secret)
			resp, err := cc.RoundTrip(req)
			if err != nil || resp.StatusCode != hy2StatusAuthOK {
				t.Fatalf("hy2 auth: %v", err)
			}
			_ = resp.Body.Close()

			bhDom := net.JoinHostPort("hy2.bh.test", strconv.Itoa(int(echoUDP)))
			okDom := net.JoinHostPort("hy2.ok.test", strconv.Itoa(int(echoUDP)))
			_ = qconn.SendDatagram(encodeHy2UDPMessage(1, 1, 0, 1, bhDom, []byte("bh")))
			if err := qconn.SendDatagram(encodeHy2UDPMessage(1, 2, 0, 1, okDom, []byte("h1"))); err != nil {
				t.Fatal(err)
			}
			if _, err := qconn.ReceiveDatagram(ctx); err != nil {
				t.Fatal(err)
			}

			start := time.Now()
			for i := 0; i < 15; i++ {
				_ = qconn.SendDatagram(encodeHy2UDPMessage(1, uint16(10+i), 0, 1, bhDom, []byte("bh")))
			}
			if err := qconn.SendDatagram(encodeHy2UDPMessage(1, 99, 0, 1, okDom, []byte("h2"))); err != nil {
				t.Fatal(err)
			}
			dg2, err := qconn.ReceiveDatagram(ctx)
			if err != nil {
				t.Fatal(err)
			}
			_, _, _, _, _, got, err := parseHy2UDPMessage(dg2)
			if err != nil || string(got) != "h2" {
				t.Fatalf("cached Hy2 UDP packet 2 failed: got=%q err=%v", got, err)
			}
			if el := time.Since(start); el > 350*time.Millisecond {
				t.Fatalf("Hysteria2 UDP per-conn cache did not bypass 15x blackholed lookups: %v", el)
			}
		})

		t.Run("AnyTLS_PacketModeUoT", func(t *testing.T) {
			aPort := freeLocalPort(t, "tcp")
			cfg := config.Default()
			cfg.BanPrivateIP = false
			cfg.ListenIP = "127.0.0.1"
			cfg.ListenPort = aPort
			cfg.CertMode = "self"
			aclEng := acl.NewEngine(false, "", "", "", nil)
			aclEng.SetPortAndPrivatePolicy("", false)
			tr := stats.NewTracker(cfg)
			pass := "anytls-uot-pkt-secret"
			users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 4, UUIDOrPass: pass}})
			srv, err := NewServer(cfg, &panel.NodeSpec{
				Protocol: "anytls", ListenIP: "127.0.0.1", ServerPort: aPort, Network: "tcp", TLSMode: 1, ServerName: "localhost",
			}, tr, BuildUserIndexForProtocol("anytls", users, 0), aclEng, dns.NewResolver("", "", []string{dnsAddr}, "ipv4_only"))
			if err != nil {
				t.Fatal(err)
			}
			if err := srv.Start(); err != nil {
				t.Fatal(err)
			}
			defer srv.Close()

			c, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(aPort)), &tls.Config{InsecureSkipVerify: true})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()

			writeAny := func(buf *bytes.Buffer, cmd byte, sid uint32, data []byte) {
				var hdr [7]byte
				hdr[0] = cmd
				binary.BigEndian.PutUint32(hdr[1:5], sid)
				binary.BigEndian.PutUint16(hdr[5:7], uint16(len(data)))
				buf.Write(hdr[:])
				buf.Write(data)
			}
			makeUoTPkt := func(dom string, pay []byte) []byte {
				var b bytes.Buffer
				b.WriteByte(0x02)
				b.WriteByte(byte(len(dom)))
				b.WriteString(dom)
				_ = binary.Write(&b, binary.BigEndian, echoUDP)
				_ = binary.Write(&b, binary.BigEndian, uint16(len(pay)))
				b.Write(pay)
				return b.Bytes()
			}

			var initBuf bytes.Buffer
			sum := sha256.Sum256([]byte(pass))
			initBuf.Write(sum[:])
			_ = binary.Write(&initBuf, binary.BigEndian, uint16(0))
			writeAny(&initBuf, anytlsCmdSettings, 0, []byte("v=2"))
			writeAny(&initBuf, anytlsCmdSYN, 1, nil)

			var s1 bytes.Buffer
			s1.WriteByte(0x03)
			s1.WriteByte(byte(len(uotMagicLegacy)))
			s1.WriteString(uotMagicLegacy)
			_ = binary.Write(&s1, binary.BigEndian, uint16(0))
			s1.Write(makeUoTPkt("uot.bh.test", []byte("bh")))
			s1.Write(makeUoTPkt("uot.ok.test", []byte("u1")))
			writeAny(&initBuf, anytlsCmdPSH, 1, s1.Bytes())
			if _, err := c.Write(initBuf.Bytes()); err != nil {
				t.Fatal(err)
			}

			readUoTEcho := func() string {
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				for {
					var fh [7]byte
					if _, err := io.ReadFull(c, fh[:]); err != nil {
						t.Fatalf("read anytls frame: %v", err)
					}
					dlen := int(binary.BigEndian.Uint16(fh[5:7]))
					data := make([]byte, dlen)
					if dlen > 0 {
						if _, err := io.ReadFull(c, data); err != nil {
							t.Fatal(err)
						}
					}
					if fh[0] == anytlsCmdPSH && binary.BigEndian.Uint32(fh[1:5]) == 1 && len(data) >= 11 {
						return string(data[9:])
					}
				}
			}
			if got := readUoTEcho(); got != "u1" {
				t.Fatalf("got %q, want u1", got)
			}

			start := time.Now()
			var pkt2 bytes.Buffer
			for i := 0; i < 15; i++ {
				writeAny(&pkt2, anytlsCmdPSH, 1, makeUoTPkt("uot.bh.test", []byte("bh")))
			}
			writeAny(&pkt2, anytlsCmdPSH, 1, makeUoTPkt("uot.ok.test", []byte("u2")))
			if _, err := c.Write(pkt2.Bytes()); err != nil {
				t.Fatal(err)
			}
			if got := readUoTEcho(); got != "u2" {
				t.Fatalf("cached AnyTLS UoT packet 2 failed: got=%q", got)
			}
			if el := time.Since(start); el > 350*time.Millisecond {
				t.Fatalf("AnyTLS packet-mode UoT per-conn cache did not bypass 15x blackholed lookups: %v", el)
			}
		})
	})
}

// ---------------------------------------------------------------------------
// Bug 5: Hysteria2 /auth brute-force protection (per-conn >=3 & per-IP/subnet)
// ---------------------------------------------------------------------------

func TestHysteria2AuthBruteForceProtection(t *testing.T) {
	t.Run("ClosesQUICConnAfterThreeFailedAuthsAndAllowsNormalRetry", func(t *testing.T) {
		hy2Port := freeLocalPort(t, "udp")
		cfg := config.Default()
		cfg.ListenIP = "127.0.0.1"
		cfg.ListenPort = hy2Port
		cfg.CertMode = "self"
		tr := stats.NewTracker(cfg)
		secret := "hy2-real-password"
		users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 501, UUIDOrPass: secret}})
		srv, err := NewServer(cfg, &panel.NodeSpec{
			Protocol: "hysteria2", ListenIP: "127.0.0.1", ServerPort: hy2Port, Network: "quic", TLSMode: 1, ServerName: "localhost",
		}, tr, BuildUserIndexForProtocol("hysteria2", users, 0), acl.NewEngine(false, "", "", "", nil))
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		dialHy2 := func() (*quic.Conn, *http3.ClientConn) {
			qc, err := quic.DialAddr(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(hy2Port)), &tls.Config{
				InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3},
			}, &quic.Config{EnableDatagrams: true})
			if err != nil {
				t.Fatal(err)
			}
			return qc, (&http3.Transport{}).NewClientConn(qc)
		}

		// Connection 1: 3 wrong passwords -> QUIC connection MUST be closed with HTTP/3 ApplicationError!
		qc1, cc1 := dialHy2()
		defer qc1.CloseWithError(0, "")
		for i := 1; i <= 3; i++ {
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://hysteria/auth", nil)
			req.Header.Set("Hysteria-Auth", "wrong-"+strconv.Itoa(i))
			resp, rerr := cc1.RoundTrip(req)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if i < 3 {
				if rerr != nil || resp.StatusCode != http.StatusNotFound {
					t.Fatalf("attempt %d: expected 404 on open conn, got resp=%v err=%v", i, resp, rerr)
				}
				if qc1.Context().Err() != nil {
					t.Fatalf("attempt %d: conn closed prematurely before 3rd failure", i)
				}
			}
		}

		select {
		case <-qc1.Context().Done():
			var appErr *quic.ApplicationError
			if !errors.As(context.Cause(qc1.Context()), &appErr) {
				t.Fatalf("expected QUIC ApplicationError on 3rd failed /auth, got %T: %v", context.Cause(qc1.Context()), context.Cause(qc1.Context()))
			}
		case <-time.After(time.Second):
			t.Fatal("QUIC connection stayed open after 3 failed /auth attempts")
		}

		// A 4th /auth stream on qc1 with the REAL password must fail because qc1 is already closed.
		req4, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://hysteria/auth", nil)
		req4.Header.Set("Hysteria-Auth", secret)
		if resp, err := cc1.RoundTrip(req4); err == nil {
			_ = resp.Body.Close()
			t.Fatalf("expected 4th /auth on closed QUIC conn to fail, got status=%d", resp.StatusCode)
		}

		// Connection 2: 2 wrong attempts (<3) followed by valid password on loopback still succeeds!
		qc2, cc2 := dialHy2()
		defer qc2.CloseWithError(0, "")
		for i := 0; i < 2; i++ {
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://hysteria/auth", nil)
			req.Header.Set("Hysteria-Auth", "typo-"+strconv.Itoa(i))
			resp, err := cc2.RoundTrip(req)
			if err != nil || resp.StatusCode != http.StatusNotFound {
				t.Fatalf("expected 404, got resp=%v err=%v", resp, err)
			}
			_ = resp.Body.Close()
		}
		okReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://hysteria/auth", nil)
		okReq.Header.Set("Hysteria-Auth", secret)
		okResp, err := cc2.RoundTrip(okReq)
		if err != nil || okResp.StatusCode != hy2StatusAuthOK {
			t.Fatalf("expected 233 HyOK on 3rd attempt when valid, got resp=%v err=%v", okResp, err)
		}
		_ = okResp.Body.Close()
	})

	t.Run("PerIPAndIPv6Slash64RateLimiterBlocksFloodAndRecoversAfterWindow", func(t *testing.T) {
		oldWin, oldMax := hy2AuthFailWindow, hy2MaxIPAuthFailures
		hy2AuthFailWindow = 250 * time.Millisecond
		hy2MaxIPAuthFailures = 20
		t.Cleanup(func() {
			hy2AuthFailWindow, hy2MaxIPAuthFailures = oldWin, oldMax
		})

		hy2Port := freeLocalPort(t, "udp")
		cfg := config.Default()
		cfg.ListenIP = "127.0.0.1"
		cfg.ListenPort = hy2Port
		cfg.CertMode = "self"
		tr := stats.NewTracker(cfg)
		secret := "hy2-flood-target-secret"
		users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 502, UUIDOrPass: secret}})
		srv, err := NewServer(cfg, &panel.NodeSpec{
			Protocol: "hysteria2", ListenIP: "127.0.0.1", ServerPort: hy2Port, Network: "quic", TLSMode: 1, ServerName: "localhost",
		}, tr, BuildUserIndexForProtocol("hysteria2", users, 0), acl.NewEngine(false, "", "", "", nil))
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()

		// Exhaust 20 failed /auth attempts across 7 QUIC connections from 127.0.0.1.
		for cIdx := 0; cIdx < 7; cIdx++ {
			qc, err := quic.DialAddr(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(hy2Port)), &tls.Config{
				InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3},
			}, &quic.Config{})
			if err != nil {
				t.Fatal(err)
			}
			cc := (&http3.Transport{}).NewClientConn(qc)
			for a := 0; a < 3; a++ {
				req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://hysteria/auth", nil)
				req.Header.Set("Hysteria-Auth", "brute-"+strconv.Itoa(cIdx*3+a))
				if resp, rerr := cc.RoundTrip(req); resp != nil && rerr == nil {
					_ = resp.Body.Close()
				}
			}
			_ = qc.CloseWithError(0, "")
		}

		// Immediately open an 8th QUIC connection and present EVEN THE VALID PASSWORD:
		// per-IP limiter must block it and close the QUIC connection!
		qcBlocked, err := quic.DialAddr(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(hy2Port)), &tls.Config{
			InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3},
		}, &quic.Config{})
		if err != nil {
			t.Fatal(err)
		}
		defer qcBlocked.CloseWithError(0, "")
		ccBlocked := (&http3.Transport{}).NewClientConn(qcBlocked)
		reqBlocked, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://hysteria/auth", nil)
		reqBlocked.Header.Set("Hysteria-Auth", secret)
		respBlocked, errBlocked := ccBlocked.RoundTrip(reqBlocked)
		if respBlocked != nil {
			_ = respBlocked.Body.Close()
			if respBlocked.StatusCode == hy2StatusAuthOK {
				t.Fatal("expected per-IP rate limiter to reject /auth during lockout window, got 233 HyOK")
			}
		}
		_ = errBlocked
		select {
		case <-qcBlocked.Context().Done():
		case <-time.After(time.Second):
			t.Fatal("expected IP-rate-limited QUIC connection to be closed")
		}

		// After the 250ms window expires, legitimate auth succeeds again!
		time.Sleep(300 * time.Millisecond)
		qcRecovered, err := quic.DialAddr(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(hy2Port)), &tls.Config{
			InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3},
		}, &quic.Config{})
		if err != nil {
			t.Fatal(err)
		}
		defer qcRecovered.CloseWithError(0, "")
		ccRecovered := (&http3.Transport{}).NewClientConn(qcRecovered)
		reqOK, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://hysteria/auth", nil)
		reqOK.Header.Set("Hysteria-Auth", secret)
		respOK, err := ccRecovered.RoundTrip(reqOK)
		if err != nil || respOK.StatusCode != hy2StatusAuthOK {
			t.Fatalf("expected recovery after window expiry, got resp=%v err=%v", respOK, err)
		}
		_ = respOK.Body.Close()

		// Also verify IPv6 /64 bucketing + concurrent sharded safety:
		// 20 distinct IPv6 host addresses within 2001:db8:cafe:1234::/64 share ONE bucket!
		var lim hy2AuthFailLimiter
		now := time.Now()
		for i := 1; i <= 20; i++ {
			ip := netip.MustParseAddr("2001:db8:cafe:1234::" + strconv.FormatInt(int64(i), 16))
			blocked := lim.recordFailure(srv, ip, now)
			if i < 20 && blocked {
				t.Fatalf("blocked prematurely at %d/20", i)
			}
			if i == 20 && !blocked {
				t.Fatal("expected 20th failure across IPv6 /64 hosts to trigger block")
			}
		}
		if !lim.isBlocked(srv, netip.MustParseAddr("2001:db8:cafe:1234:dead:beef:1111:2222"), now) {
			t.Fatal("expected another host in same IPv6 /64 to be blocked")
		}
		if lim.isBlocked(srv, netip.MustParseAddr("2001:db8:cafe:9999::1"), now) {
			t.Fatal("different IPv6 /64 must not be blocked")
		}

		// Concurrent stress under -race across 32 goroutines and 2000 random subnets (tests bounded eviction).
		var wg sync.WaitGroup
		for g := 0; g < 32; g++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				for j := 0; j < 80; j++ {
					ip := netip.AddrFrom4([4]byte{10, byte(id), byte(j >> 8), byte(j)})
					lim.recordFailure(srv, ip, now)
					_ = lim.isBlocked(srv, ip, now)
				}
			}(g)
		}
		wg.Wait()
		_ = strings.TrimSpace("")
	})
}
