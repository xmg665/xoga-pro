package protocol

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/panel"
	"github.com/xmg665/xoga/internal/relay"
	"github.com/xmg665/xoga/internal/sniff"
	"github.com/xmg665/xoga/internal/stats"
)

func reserveFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func startLocalTCPEcho(t *testing.T, onPeer func(net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if onPeer != nil {
					onPeer(conn)
				}
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func writeMaskedClientWSFrame(w io.Writer, opcode byte, payload []byte) error {
	var mask [4]byte
	_, _ = rand.Read(mask[:])
	var hdr []byte
	hdr = append(hdr, 0x80|(opcode&0x0F))
	n := len(payload)
	switch {
	case n < 126:
		hdr = append(hdr, 0x80|byte(n))
	case n <= 65535:
		hdr = append(hdr, 0x80|126, byte(n>>8), byte(n))
	default:
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		hdr = append(hdr, 0x80|127)
		hdr = append(hdr, ext[:]...)
	}
	hdr = append(hdr, mask[:]...)
	masked := make([]byte, len(payload))
	for i := range payload {
		masked[i] = payload[i] ^ mask[i&3]
	}
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	_, err := w.Write(masked)
	return err
}

func readUnmaskedServerWSFrame(br *bufio.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, err
	}
	plen := int(hdr[1] & 0x7F)
	if plen == 126 {
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return nil, err
		}
		plen = int(binary.BigEndian.Uint16(ext[:]))
	} else if plen == 127 {
		var ext [8]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return nil, err
		}
		plen = int(binary.BigEndian.Uint64(ext[:]))
	}
	out := make([]byte, plen)
	_, err := io.ReadFull(br, out)
	return out, err
}

// Bug 2 (server.go:502): When Network == "ws", Server must negotiate ALPN "http/1.1" even when
// clients/CDNs offer ["h2", "http/1.1"], while non-WS TLS nodes still advertise "h2" first.
func TestR2WSSServerNegotiatesHTTP11ALPNWhenClientOffersH2(t *testing.T) {
	echoPort := startLocalTCPEcho(t, nil)
	const uuidStr = "b831381d-6324-4d53-ad4f-8cda48b30811"
	u := stats.NewUserEntry(1, uuidStr, 0, 0, 0, false)
	idx := BuildUserIndexForProtocol("vless", []*stats.UserEntry{u}, 0)

	aclEng := acl.NewEngine(false, "", "", "", nil)

	// 1. WSS inbound: client offers ["h2", "http/1.1"] -> must negotiate "http/1.1" and pass VLESS+WS traffic.
	wssPort := reserveFreeTCPPort(t)
	cfg := config.Default()
	cfg.NodeID = 901
	cfg.ListenIP = "127.0.0.1"
	cfg.ListenPort = wssPort
	cfg.BanPrivateIP = false
	cfg.DomainSniff = false

	spec := &panel.NodeSpec{
		Protocol:   "vless",
		ServerPort: wssPort,
		Network:    "ws",
		WSPath:     "/vless-ws",
		TLSMode:    1,
		ServerName: "wss.example.com",
	}
	tracker := stats.NewTracker(cfg)
	srv, err := NewServer(cfg, spec, tracker, idx, aclEng)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	tlsConn, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", wssPort), &tls.Config{
		ServerName:         "wss.example.com",
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
	})
	if err != nil {
		t.Fatalf("tls.Dial WSS: %v", err)
	}
	defer tlsConn.Close()

	if gotALPN := tlsConn.ConnectionState().NegotiatedProtocol; gotALPN != "http/1.1" {
		t.Fatalf("WSS NegotiatedProtocol = %q, want \"http/1.1\"", gotALPN)
	}

	wsKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	upgradeReq := fmt.Sprintf("GET /vless-ws HTTP/1.1\r\nHost: wss.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", wsKey)
	if _, err := tlsConn.Write([]byte(upgradeReq)); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(tlsConn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101") {
		t.Fatalf("expected HTTP 101 Switching Protocols, got %q (err=%v)", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}

	// Send VLESS request + payload over WS binary frame: [ver=0][UUID:16][addonLen=0][cmd=1][port:2][atyp=1][127.0.0.1][msg]
	var vlessPkt bytes.Buffer
	vlessPkt.WriteByte(0x00)
	vlessPkt.Write(u.UUIDBytes[:])
	vlessPkt.WriteByte(0x00)
	vlessPkt.WriteByte(0x01)
	_ = binary.Write(&vlessPkt, binary.BigEndian, uint16(echoPort))
	vlessPkt.WriteByte(0x01) // IPv4
	vlessPkt.Write([]byte{127, 0, 0, 1})
	const msg = "wss-alpn-http11-roundtrip"
	vlessPkt.WriteString(msg)

	if err := writeMaskedClientWSFrame(tlsConn, 0x2, vlessPkt.Bytes()); err != nil {
		t.Fatal(err)
	}

	_ = tlsConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var respAccum bytes.Buffer
	// First 2 bytes of VLESS response header ([0x00, 0x00]) + echoed msg
	for respAccum.Len() < 2+len(msg) {
		frame, err := readUnmaskedServerWSFrame(br)
		if err != nil {
			t.Fatalf("read WSS VLESS response frame: %v", err)
		}
		respAccum.Write(frame)
	}
	if got := string(respAccum.Bytes()[2:]); got != msg {
		t.Fatalf("WSS VLESS echo = %q, want %q", got, msg)
	}

	// 2. Non-WS TLS inbound preserves default ["h2", "http/1.1"] preference.
	tcpPort := reserveFreeTCPPort(t)
	cfgTCP := config.Default()
	cfgTCP.NodeID = 902
	cfgTCP.ListenIP = "127.0.0.1"
	cfgTCP.ListenPort = tcpPort
	specTCP := &panel.NodeSpec{
		Protocol:   "vless",
		ServerPort: tcpPort,
		Network:    "tcp",
		TLSMode:    1,
		ServerName: "tcp.example.com",
	}
	srvTCP, err := NewServer(cfgTCP, specTCP, tracker, idx, aclEng)
	if err != nil {
		t.Fatal(err)
	}
	if err := srvTCP.Start(); err != nil {
		t.Fatal(err)
	}
	defer srvTCP.Close()

	tlsTCP, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", tcpPort), &tls.Config{
		ServerName:         "tcp.example.com",
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tlsTCP.Close()
	if gotALPN := tlsTCP.ConnectionState().NegotiatedProtocol; gotALPN != "h2" {
		t.Fatalf("non-WS TLS NegotiatedProtocol = %q, want \"h2\"", gotALPN)
	}
}

func buildFragmentedTLSClientHello(sni string, padLen int, recChunkSize int) [][]byte {
	var ext bytes.Buffer
	if padLen > 0 {
		_ = binary.Write(&ext, binary.BigEndian, uint16(21)) // padding extension
		_ = binary.Write(&ext, binary.BigEndian, uint16(padLen))
		ext.Write(make([]byte, padLen))
	}
	// server_name extension at the very end so SNI only appears in the final TLS records
	sniEntryLen := 1 + 2 + len(sni)
	sniListLen := 2 + sniEntryLen
	_ = binary.Write(&ext, binary.BigEndian, uint16(0x0000))
	_ = binary.Write(&ext, binary.BigEndian, uint16(sniListLen))
	_ = binary.Write(&ext, binary.BigEndian, uint16(sniEntryLen))
	ext.WriteByte(0x00)
	_ = binary.Write(&ext, binary.BigEndian, uint16(len(sni)))
	ext.WriteString(sni)

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})
	body.Write(make([]byte, 32))
	body.WriteByte(0x00)
	body.Write([]byte{0x00, 0x02, 0x13, 0x01})
	body.Write([]byte{0x01, 0x00})
	_ = binary.Write(&body, binary.BigEndian, uint16(ext.Len()))
	body.Write(ext.Bytes())

	b := body.Bytes()
	hs := make([]byte, 4+len(b))
	hs[0] = 0x01
	hs[1] = byte(len(b) >> 16)
	hs[2] = byte(len(b) >> 8)
	hs[3] = byte(len(b))
	copy(hs[4:], b)

	var records [][]byte
	for len(hs) > 0 {
		n := min(recChunkSize, len(hs))
		rec := make([]byte, 5+n)
		rec[0] = 0x16
		rec[1] = 0x03
		rec[2] = 0x01
		binary.BigEndian.PutUint16(rec[3:5], uint16(n))
		copy(rec[5:], hs[:n])
		records = append(records, rec)
		hs = hs[n:]
	}
	return records
}

// Bug 4A & 4B (sniff.go + server.go): ClientHelloIncomplete detects incomplete multi-record
// ClientHellos, and peekInitialPayloadWithTimeout reassembles >8 fragmented TLS records.
func TestR2SniffClientHelloIncompleteAndMultiRecordPeek(t *testing.T) {
	const sni = "xray-fragment.example.com"
	records := buildFragmentedTLSClientHello(sni, 300, 20) // ~20 separate TLS handshake records
	if len(records) < 15 {
		t.Fatalf("expected >=15 TLS records, got %d", len(records))
	}

	var full bytes.Buffer
	for i, r := range records {
		if i > 0 {
			if !sniff.ClientHelloIncomplete(full.Bytes()) {
				t.Fatalf("expected ClientHelloIncomplete=true after %d/%d records", i, len(records))
			}
		}
		full.Write(r)
	}
	if sniff.ClientHelloIncomplete(full.Bytes()) {
		t.Fatal("expected ClientHelloIncomplete=false once full ClientHello arrived")
	}

	// Edge cases for ClientHelloIncomplete:
	if sniff.ClientHelloIncomplete(nil) || sniff.ClientHelloIncomplete([]byte("GET / HTTP/1.1\r\n")) {
		t.Fatal("non-TLS input reported incomplete")
	}
	if !sniff.ClientHelloIncomplete([]byte{0x16}) || !sniff.ClientHelloIncomplete([]byte{0x16, 0x03}) {
		t.Fatal("partial TLS handshake record header must report incomplete")
	}
	if sniff.ClientHelloIncomplete([]byte{0x16, 0x99, 0x01, 0x00, 0x05}) {
		t.Fatal("invalid TLS major version must report false")
	}
	// 1-byte records for handshake header (< 4 handshake bytes accumulated):
	oneByteRecs := append([]byte{0x16, 0x03, 0x01, 0x00, 0x01, 0x01}, []byte{0x16, 0x03, 0x01, 0x00, 0x01, 0x00}...)
	if !sniff.ClientHelloIncomplete(oneByteRecs) {
		t.Fatal("<4 accumulated ClientHello handshake bytes must report incomplete")
	}
	// Non-ClientHello handshake type (0x02 ServerHello) -> false:
	if sniff.ClientHelloIncomplete([]byte{0x16, 0x03, 0x03, 0x00, 0x10, 0x02, 0x00, 0x00, 0x50}) {
		t.Fatal("ServerHello (0x02) must report false")
	}
	// Non-handshake second record (0x17 ApplicationData) -> false:
	badCont := append([]byte(nil), records[0]...)
	badCont = append(badCont, 0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5)
	if sniff.ClientHelloIncomplete(badCont) {
		t.Fatal("non-handshake continuation record must report false")
	}

	// Verify peekInitialPayloadWithTimeout reassembles 20 separate TLS record writes (> old 8-attempt cap)!
	srvConn, cliConn := net.Pipe()
	defer srvConn.Close()
	defer cliConn.Close()

	go func() {
		for _, rec := range records {
			_, _ = cliConn.Write(rec)
			time.Sleep(2 * time.Millisecond)
		}
	}()

	srv := &Server{}
	peeked, err := srv.peekInitialPayloadWithTimeout(srvConn, 500*time.Millisecond)
	if err != nil {
		t.Fatalf("peekInitialPayloadWithTimeout error: %v", err)
	}
	if !bytes.Equal(peeked, full.Bytes()) {
		t.Fatalf("peeked %d bytes, want %d bytes", len(peeked), full.Len())
	}
	if res := sniff.Inspect(peeked); res.Protocol != "tls" || res.Domain != sni {
		t.Fatalf("sniff.Inspect(peeked) = %+v, want tls/%s", res, sni)
	}
}

// Bug 4C (server.go): Per-Server ProxyProtocolTrustedCIDRs overrides process default, fails closed
// to ::/128 when all entries are invalid, and leaves SetDefaultProxyProtocolTrustedCIDRs working when unset.
func TestR2PerServerProxyProtocolTrustedCIDRs(t *testing.T) {
	echoPort := startLocalTCPEcho(t, nil)
	const uuidStr = "b831381d-6324-4d53-ad4f-8cda48b30811"

	sendVLESSWithProxyHeader := func(t *testing.T, port int, spoofIP string) error {
		t.Helper()
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 2*time.Second)
		if err != nil {
			return err
		}
		defer c.Close()

		var u [16]byte
		uEntry := stats.NewUserEntry(1, uuidStr, 0, 1, 0, true)
		u = uEntry.UUIDBytes

		var buf bytes.Buffer
		fmt.Fprintf(&buf, "PROXY TCP4 %s 127.0.0.1 45678 %d\r\n", spoofIP, port)
		buf.WriteByte(0x00)
		buf.Write(u[:])
		buf.WriteByte(0x00)
		buf.WriteByte(0x01)
		_ = binary.Write(&buf, binary.BigEndian, uint16(echoPort))
		buf.WriteByte(0x01)
		buf.Write([]byte{127, 0, 0, 1})
		buf.WriteString("pp-ping")

		if _, err := c.Write(buf.Bytes()); err != nil {
			return err
		}
		_ = c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		resp := make([]byte, 2+len("pp-ping"))
		if _, err := io.ReadFull(c, resp); err != nil {
			return err
		}
		if string(resp[2:]) != "pp-ping" {
			return fmt.Errorf("unexpected echo %q", resp[2:])
		}
		return nil
	}

	startPPServer := func(t *testing.T, cidrs []string, forcePP bool) (*Server, *stats.UserEntry, int) {
		t.Helper()
		port := reserveFreeTCPPort(t)
		cfg := config.Default()
		cfg.NodeID = 910
		cfg.ListenIP = "127.0.0.1"
		cfg.ListenPort = port
		cfg.ForceCloseSSL = true
		cfg.ProxyProtocol = true
		cfg.ForceProxyProtocol = forcePP
		cfg.ProxyProtocolTrustedCIDRs = cidrs
		cfg.BanPrivateIP = false
		cfg.DomainSniff = false

		u := stats.NewUserEntry(1, uuidStr, 0, 5, 0, true)
		idx := BuildUserIndexForProtocol("vless", []*stats.UserEntry{u}, 0)
		aclEng := acl.NewEngine(false, "", "", "", nil)
		spec := &panel.NodeSpec{
			Protocol:   "vless",
			ServerPort: port,
			Network:    "tcp",
		}
		srv, err := NewServer(cfg, spec, stats.NewTracker(cfg), idx, aclEng)
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(srv.Close)
		return srv, u, port
	}

	t.Run("PerServerAllowlistOverridesGlobalDefault", func(t *testing.T) {
		// Global default blocks 127.0.0.1, but per-server config explicitly trusts 127.0.0.1/32!
		relay.SetDefaultProxyProtocolTrustedCIDRs([]netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")})
		defer relay.SetDefaultProxyProtocolTrustedCIDRs(nil)

		_, u, port := startPPServer(t, []string{"127.0.0.1/32"}, true)
		if err := sendVLESSWithProxyHeader(t, port, "198.51.100.88"); err != nil {
			t.Fatalf("trusted per-server peer failed: %v", err)
		}
		alive := u.SnapshotAliveIPs(60)
		if len(alive) != 1 || alive[0] != "198.51.100.88" {
			t.Fatalf("expected recorded client IP 198.51.100.88, got %v", alive)
		}
	})

	t.Run("AllInvalidEntriesFailClosed", func(t *testing.T) {
		relay.SetDefaultProxyProtocolTrustedCIDRs(nil)
		// Non-empty but 100% invalid entries must fail closed to ::/128 (never trust 127.0.0.1).
		_, _, port := startPPServer(t, []string{"invalid-cidr", "999.0.0.1/99"}, true)
		if err := sendVLESSWithProxyHeader(t, port, "198.51.100.99"); err == nil {
			t.Fatal("expected connection to be rejected when all proxy_protocol_trusted_cidrs entries are invalid")
		}
	})

	t.Run("EmptyConfigPreservesProcessDefaultAllowlist", func(t *testing.T) {
		// Global default blocks 127.0.0.1; empty cfg.ProxyProtocolTrustedCIDRs leaves TrustedCIDRsConfigured=false.
		relay.SetDefaultProxyProtocolTrustedCIDRs([]netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")})
		defer relay.SetDefaultProxyProtocolTrustedCIDRs(nil)

		srv, _, port := startPPServer(t, nil, true)
		if srv.proxyProtoTrustedConfigured {
			t.Fatal("expected proxyProtoTrustedConfigured=false when ProxyProtocolTrustedCIDRs is empty")
		}
		if err := sendVLESSWithProxyHeader(t, port, "198.51.100.77"); err == nil {
			t.Fatal("expected process-wide SetDefaultProxyProtocolTrustedCIDRs to reject untrusted 127.0.0.1")
		}
	})
}

// Bug 4D (server.go): UpdateUsers must clear s.ipHints whenever the user set/order changes so
// stale slot indices from removed or reordered users are flushed immediately.
func TestR2UpdateUsersResetsIPHintsOnUserSetChange(t *testing.T) {
	u1 := stats.NewUserEntry(1, "b831381d-6324-4d53-ad4f-8cda48b30811", 0, 0, 0, false)
	u2 := stats.NewUserEntry(2, "c942492e-7435-4e64-be50-9deb59c41922", 0, 0, 0, false)

	idx1 := BuildUserIndexForProtocol("vmess", []*stats.UserEntry{u1, u2}, 0)
	cfg := config.Default()
	spec := &panel.NodeSpec{Protocol: "vmess", ServerPort: 10000}
	srv, err := NewServer(cfg, spec, stats.NewTracker(cfg), idx1, acl.NewEngine(false, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}

	clientIP := netip.MustParseAddr("198.51.100.42")
	srv.ipHints.Store(clientIP, 1)
	if got, ok := srv.ipHints.Lookup(clientIP); !ok || got != 1 {
		t.Fatalf("initial ipHints.Lookup = (%d, %v), want (1, true)", got, ok)
	}

	// Updating with the exact same user list preserves valid hints.
	idxSame := BuildUserIndexForProtocol("vmess", []*stats.UserEntry{u1, u2}, 0)
	srv.UpdateUsers(idxSame)
	if got, ok := srv.ipHints.Lookup(clientIP); !ok || got != 1 {
		t.Fatalf("ipHints cleared on unchanged user list: (%d, %v)", got, ok)
	}

	// Reordering users ([u2, u1]) must flush stale slot hints immediately.
	idxReordered := BuildUserIndexForProtocol("vmess", []*stats.UserEntry{u2, u1}, 0)
	srv.UpdateUsers(idxReordered)
	if got, ok := srv.ipHints.Lookup(clientIP); ok {
		t.Fatalf("expected ipHints to be flushed on user reorder, still got idx=%d", got)
	}

	// Re-populate and verify user removal ([u2]) also flushes ipHints immediately.
	srv.ipHints.Store(clientIP, 1)
	idxRemoved := BuildUserIndexForProtocol("vmess", []*stats.UserEntry{u2}, 0)
	srv.UpdateUsers(idxRemoved)
	if got, ok := srv.ipHints.Lookup(clientIP); ok {
		t.Fatalf("expected ipHints to be flushed on user removal, still got idx=%d", got)
	}
}
