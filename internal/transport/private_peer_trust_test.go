package transport

import (
	"net"
	"net/netip"
	"testing"
)

func acceptWSFromPeer(t *testing.T, peerIP, extraHeaders string, trusted []netip.Prefix) string {
	t.Helper()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		req := "GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n" + extraHeaders + "\r\n"
		_, _ = c2.Write([]byte(req))
		buf := make([]byte, 512)
		_, _ = c2.Read(buf)
	}()
	fc := &fakePeerConn{Conn: c1, peer: &net.TCPAddr{IP: net.ParseIP(peerIP), Port: 40000}}
	ws, err := AcceptWebSocketWithTrustedProxies(fc, "/ws", false, trusted)
	if err != nil {
		t.Fatalf("accept(peer=%s): %v", peerIP, err)
	}
	defer ws.Close()
	return ws.RemoteAddr().(*net.TCPAddr).IP.String()
}

// Private/link-local peers (Docker userland-proxy gateway, SNAT, cloud L4 LBs) must not be
// trusted implicitly; loopback (same-host nginx/haproxy) stays trusted by default.
func TestWSPrivatePeerForwardedHeadersRequireOptIn(t *testing.T) {
	spoof := "X-Forwarded-For: 198.51.100.77\r\nX-Real-IP: 198.51.100.77\r\nCF-Connecting-IP: 198.51.100.77\r\n"
	for _, peer := range []string{"172.17.0.1", "10.0.0.5", "192.168.1.10", "169.254.1.1", "fd00::1", "fe80::1"} {
		if got := acceptWSFromPeer(t, peer, spoof, nil); got != peer {
			t.Fatalf("untrusted private peer %s spoofed forwarded IP: got %s", peer, got)
		}
	}
	for _, peer := range []string{"127.0.0.1", "::1"} {
		if got := acceptWSFromPeer(t, peer, "X-Forwarded-For: 198.51.100.77\r\n", nil); got != "198.51.100.77" {
			t.Fatalf("loopback reverse proxy %s must stay trusted by default: got %s", peer, got)
		}
	}

	// Opt-in via the "private" shorthand restores trust for internal reverse proxies.
	private, invalid := ParseTrustedProxyCIDRs([]string{"private"})
	if len(invalid) != 0 || len(private) != len(privateProxyCIDRs) {
		t.Fatalf("private shorthand parse: %v %v", private, invalid)
	}
	if got := acceptWSFromPeer(t, "172.17.0.1", "X-Forwarded-For: 198.51.100.77\r\n", private); got != "198.51.100.77" {
		t.Fatalf("private shorthand did not trust docker bridge peer: got %s", got)
	}
	// Zero-config Cloudflare -> internal nginx -> xoga chain still honors CF-Connecting-IP when
	// only local ranges are trusted.
	if got := acceptWSFromPeer(t, "10.0.0.5", "CF-Connecting-IP: 198.51.100.9\r\nX-Forwarded-For: 198.51.100.9, 172.64.15.9\r\n", private); got != "198.51.100.9" {
		t.Fatalf("CF chain via trusted private proxy: got %s", got)
	}
	// Explicit CIDR also works.
	explicit, _ := ParseTrustedProxyCIDRs([]string{"172.17.0.0/16"})
	if got := acceptWSFromPeer(t, "172.17.0.1", "X-Forwarded-For: 198.51.100.78\r\n", explicit); got != "198.51.100.78" {
		t.Fatalf("explicit private CIDR not trusted: got %s", got)
	}
	if got := acceptWSFromPeer(t, "10.0.0.5", "X-Forwarded-For: 198.51.100.78\r\n", explicit); got != "10.0.0.5" {
		t.Fatalf("peer outside explicit CIDR trusted: got %s", got)
	}
}

// Private hops inside X-Forwarded-For are no longer skipped implicitly, so a client cannot hide
// behind a fake internal hop to make xoga pick a leftmost spoofed address.
func TestWSXFFPrivateHopNotImplicitlyTrusted(t *testing.T) {
	if got := acceptWSFromPeer(t, "127.0.0.1", "X-Forwarded-For: 198.51.100.1, 10.9.9.9\r\n", nil); got != "10.9.9.9" {
		t.Fatalf("expected right-most untrusted hop 10.9.9.9, got %s", got)
	}
	private, _ := ParseTrustedProxyCIDRs([]string{"private"})
	if got := acceptWSFromPeer(t, "127.0.0.1", "X-Forwarded-For: 198.51.100.1, 10.9.9.9\r\n", private); got != "198.51.100.1" {
		t.Fatalf("with private trusted, expected 198.51.100.1, got %s", got)
	}
}
