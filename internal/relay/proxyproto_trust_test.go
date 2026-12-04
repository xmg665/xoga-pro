package relay

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// startPPListener starts a ProxyProtoListener on loopback and returns a function that dials it,
// writes payload, and returns the accepted server-side conn.
func startPPListener(t *testing.T, ln *ProxyProtoListener) func(payload []byte) net.Conn {
	t.Helper()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln.Listener = raw
	t.Cleanup(func() { _ = raw.Close() })
	return func(payload []byte) net.Conn {
		cli, err := net.Dial("tcp", raw.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cli.Close() })
		if _, err := cli.Write(payload); err != nil {
			t.Fatal(err)
		}
		srv, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = srv.Close() })
		return srv
	}
}

func readN(t *testing.T, c net.Conn, n int) (string, error) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, n)
	_, err := io.ReadFull(c, buf)
	return string(buf), err
}

func TestProxyProtoTrustedCIDRs(t *testing.T) {
	trustedLoop := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	untrusted := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	hdr := []byte("PROXY TCP4 198.51.100.7 127.0.0.1 40000 443\r\nHELLO")

	t.Run("TrustedPeerHeaderParsed", func(t *testing.T) {
		dial := startPPListener(t, &ProxyProtoListener{TrustedCIDRs: trustedLoop})
		c := dial(hdr)
		if got, err := readN(t, c, 5); err != nil || got != "HELLO" {
			t.Fatalf("payload = %q err=%v", got, err)
		}
		if ip := c.RemoteAddr().(*net.TCPAddr).IP.String(); ip != "198.51.100.7" {
			t.Fatalf("remote = %s, want 198.51.100.7", ip)
		}
	})

	t.Run("UntrustedPeerTreatedAsRaw", func(t *testing.T) {
		dial := startPPListener(t, &ProxyProtoListener{TrustedCIDRs: untrusted})
		c := dial(hdr)
		got, err := readN(t, c, len(hdr))
		if err != nil || got != string(hdr) {
			t.Fatalf("untrusted peer must get raw stream, got %q err=%v", got, err)
		}
		if ip := c.RemoteAddr().(*net.TCPAddr).IP.String(); ip != "127.0.0.1" {
			t.Fatalf("untrusted peer spoofed remote addr: %s", ip)
		}
	})

	t.Run("UntrustedPeerRejectedWhenRequired", func(t *testing.T) {
		dial := startPPListener(t, &ProxyProtoListener{TrustedCIDRs: untrusted, RequireHeader: true})
		c := dial(hdr)
		if _, err := readN(t, c, 1); err == nil || !strings.Contains(err.Error(), "proxy_protocol_trusted_cidrs") {
			t.Fatalf("expected rejection of untrusted peer, got err=%v", err)
		}
	})

	t.Run("ProcessDefaultAllowlist", func(t *testing.T) {
		SetDefaultProxyProtocolTrustedCIDRs(untrusted)
		defer SetDefaultProxyProtocolTrustedCIDRs(nil)
		dial := startPPListener(t, &ProxyProtoListener{})
		c := dial(hdr)
		if ip := c.RemoteAddr().(*net.TCPAddr).IP.String(); ip != "127.0.0.1" {
			t.Fatalf("default allowlist not applied, remote = %s", ip)
		}
	})

	t.Run("UnsetKeepsLegacyBehavior", func(t *testing.T) {
		dial := startPPListener(t, &ProxyProtoListener{})
		c := dial(hdr)
		if ip := c.RemoteAddr().(*net.TCPAddr).IP.String(); ip != "198.51.100.7" {
			t.Fatalf("legacy behavior changed, remote = %s", ip)
		}
	})
}

func TestParseProxyProtocolTrustedCIDRs(t *testing.T) {
	got, invalid := ParseProxyProtocolTrustedCIDRs([]string{"203.0.113.10", " 10.0.0.0/8 ", "::ffff:192.0.2.0/120", "[2001:db8::1]", "bogus", "1.2.3.4/40"})
	want := []string{"203.0.113.10/32", "10.0.0.0/8", "192.0.2.0/24", "2001:db8::1/128"}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Fatalf("got[%d]=%s want %s", i, got[i], want[i])
		}
	}
	if len(invalid) != 2 {
		t.Fatalf("invalid = %v", invalid)
	}
}

func TestParseProxyV1LineValidation(t *testing.T) {
	good := map[string]string{
		"PROXY TCP4 198.51.100.1 192.0.2.1 1234 443":   "198.51.100.1:1234",
		"PROXY TCP6 2001:db8::1 2001:db8::2 65535 443": "[2001:db8::1]:65535",
	}
	for line, want := range good {
		addr, err := parseProxyV1Line(line)
		if err != nil || addr == nil || addr.String() != want {
			t.Fatalf("%q: addr=%v err=%v want %s", line, addr, err, want)
		}
	}
	if addr, err := parseProxyV1Line("PROXY UNKNOWN ffff::1 ffff::2 1 2"); err != nil || addr != nil {
		t.Fatalf("UNKNOWN must keep peer addr: addr=%v err=%v", addr, err)
	}
	bad := []string{
		"PROXY TCP4 198.51.100.1 192.0.2.1 1234",             // missing field
		"PROXY TCP4 198.51.100.1 192.0.2.1 1234 443 extra",   // extra field
		"PROXY TCP4 2001:db8::1 192.0.2.1 1234 443",          // family mismatch
		"PROXY TCP6 198.51.100.1 2001:db8::2 1234 443",       // family mismatch
		"PROXY TCP4 198.51.100.1 192.0.2.1 70000 443",        // port out of range
		"PROXY TCP4 198.51.100.1 192.0.2.1 -1 443",           // negative port
		"PROXY TCP4 198.51.100.1 192.0.2.1 +12 443",          // signed port
		"PROXY TCP4 not-an-ip 192.0.2.1 1234 443",            // bad address
		"PROXY UDP4 198.51.100.1 192.0.2.1 1234 443",         // bad proto
		"PROXY  TCP4 198.51.100.1 192.0.2.1 1234 443",        // double space
		"PROXY TCP4 fe80::1%eth0 192.0.2.1 1234 443",         // zone
		"PROXY TCP4 198.51.100.1\t192.0.2.1 1234 443",        // tab separator
		"PROXY TCP4 198.51.100.1 192.0.2.1 1234 443 \x00ABC", // trailing junk
	}
	for _, line := range bad {
		if _, err := parseProxyV1Line(line); err == nil {
			t.Fatalf("%q: expected error", line)
		}
	}
}

func TestProxyProtoMalformedV1Rejected(t *testing.T) {
	dial := startPPListener(t, &ProxyProtoListener{})
	c := dial([]byte("PROXY TCP4 198.51.100.7 127.0.0.1 99999 443\r\nHELLO"))
	if _, err := readN(t, c, 1); err == nil {
		t.Fatal("malformed v1 header must be rejected")
	}
}

func buildV2(cmd, fam byte, addr []byte) []byte {
	b := append([]byte{}, proxyV2Sig[:]...)
	b = append(b, 0x20|cmd, fam<<4|0x1, 0, 0)
	binary.BigEndian.PutUint16(b[14:16], uint16(len(addr)))
	return append(b, addr...)
}

func TestProxyProtoV2LocalCommandKeepsPeer(t *testing.T) {
	addr := []byte{198, 51, 100, 9, 127, 0, 0, 1, 0x9c, 0x40, 0x01, 0xbb}

	dial := startPPListener(t, &ProxyProtoListener{})
	c := dial(append(buildV2(0x0, 0x1, addr), []byte("HELLO")...))
	if got, err := readN(t, c, 5); err != nil || got != "HELLO" {
		t.Fatalf("LOCAL payload = %q err=%v", got, err)
	}
	if ip := c.RemoteAddr().(*net.TCPAddr).IP.String(); ip != "127.0.0.1" {
		t.Fatalf("LOCAL command must keep real peer address, got %s", ip)
	}

	c2 := dial(append(buildV2(0x1, 0x1, addr), []byte("HELLO")...))
	if got, err := readN(t, c2, 5); err != nil || got != "HELLO" {
		t.Fatalf("PROXY payload = %q err=%v", got, err)
	}
	if ip := c2.RemoteAddr().(*net.TCPAddr).IP.String(); ip != "198.51.100.9" {
		t.Fatalf("PROXY command remote = %s", ip)
	}

	// Unknown command and truncated AF_INET address blocks are rejected.
	c3 := dial(buildV2(0x5, 0x1, addr))
	if _, err := readN(t, c3, 1); err == nil {
		t.Fatal("unknown v2 command must be rejected")
	}
	c4 := dial(buildV2(0x1, 0x1, addr[:8]))
	if _, err := readN(t, c4, 1); err == nil {
		t.Fatal("short AF_INET address block must be rejected")
	}
}
