package relay

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var proxyV2Sig = [12]byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

// ProxyProtoListener wraps a net.Listener and transparently parses HAProxy PROXY Protocol v1 & v2
// headers (`proxy_protocol=true` in soga.conf) so transit/relay nodes preserve real client IPs
// while still exposing the underlying *net.TCPConn for TCP_NODELAY and Linux splice(2) zero-copy.
//
// When a trusted-peer allowlist is configured (TrustedCIDRs, or the process-wide default set via
// SetDefaultProxyProtocolTrustedCIDRs from `proxy_protocol_trusted_cidrs`), PROXY headers are only
// honored from immediate TCP peers inside it. Connections from other peers are rejected when
// RequireHeader is set, and otherwise passed through untouched as raw connections (so a direct
// client can never spoof its source address with a forged PROXY header).
type ProxyProtoListener struct {
	net.Listener
	RequireHeader bool // when `force_proxy_protocol=true`, reject non-PROXY connections
	// TrustedCIDRs overrides the process-wide default allowlist when non-empty, or unconditionally
	// (including an explicit empty slice) when TrustedCIDRsConfigured is true.
	TrustedCIDRs           []netip.Prefix
	TrustedCIDRsConfigured bool
}

var defaultProxyProtoTrusted atomic.Pointer[[]netip.Prefix]

// SetDefaultProxyProtocolTrustedCIDRs installs the process-wide PROXY protocol trusted-peer
// allowlist used by every ProxyProtoListener whose TrustedCIDRs field is empty. An empty slice
// restores the legacy behavior of accepting PROXY headers from any peer.
func SetDefaultProxyProtocolTrustedCIDRs(prefixes []netip.Prefix) {
	if len(prefixes) == 0 {
		defaultProxyProtoTrusted.Store(nil)
		return
	}
	cp := append([]netip.Prefix(nil), prefixes...)
	defaultProxyProtoTrusted.Store(&cp)
}

// ParseProxyProtocolTrustedCIDRs parses IP addresses and CIDR ranges (IPv4-mapped forms are
// normalized to plain IPv4) for `proxy_protocol_trusted_cidrs`, returning invalid tokens separately.
func ParseProxyProtocolTrustedCIDRs(entries []string) ([]netip.Prefix, []string) {
	var prefixes []netip.Prefix
	var invalid []string
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			pfx, err := netip.ParsePrefix(s)
			if err != nil {
				invalid = append(invalid, s)
				continue
			}
			addr, bits := pfx.Addr(), pfx.Bits()
			if addr.Is4In6() {
				addr = addr.Unmap()
				bits = max(bits-96, 0)
			}
			prefixes = append(prefixes, netip.PrefixFrom(addr, bits).Masked())
			continue
		}
		addr, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"))
		if err != nil || addr.Zone() != "" {
			invalid = append(invalid, s)
			continue
		}
		addr = addr.Unmap()
		prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return prefixes, invalid
}

func (l *ProxyProtoListener) trustedCIDRs() []netip.Prefix {
	if l.TrustedCIDRsConfigured || len(l.TrustedCIDRs) > 0 {
		return l.TrustedCIDRs
	}
	if p := defaultProxyProtoTrusted.Load(); p != nil {
		return *p
	}
	return nil
}

func isProxyProtoPeerTrusted(addr net.Addr, trusted []netip.Prefix) bool {
	if len(trusted) == 0 {
		return true
	}
	var ip netip.Addr
	switch a := addr.(type) {
	case *net.TCPAddr:
		ip, _ = netip.AddrFromSlice(a.IP)
	case nil:
		return false
	default:
		if ap, err := netip.ParseAddrPort(addr.String()); err == nil {
			ip = ap.Addr()
		}
	}
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap().WithZone("")
	for _, pfx := range trusted {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

func (l *ProxyProtoListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if !isProxyProtoPeerTrusted(c.RemoteAddr(), l.trustedCIDRs()) {
		if !l.RequireHeader {
			// Untrusted peer: never interpret a PROXY header; hand over the raw connection.
			return c, nil
		}
		return &proxyProtoConn{Conn: c, requireHdr: true, untrustedPeer: true}, nil
	}
	return &proxyProtoConn{Conn: c, requireHdr: l.RequireHeader}, nil
}

type proxyProtoConn struct {
	net.Conn
	requireHdr    bool
	untrustedPeer bool          // peer outside proxy_protocol_trusted_cidrs while a header is required
	parseTimeout  time.Duration // defaults to 5s when <= 0
	parseOnce     sync.Once
	parseErr      error
	remoteAddr    net.Addr
	readMu        sync.Mutex
	leftover      []byte
	drained       atomic.Bool
}

func (p *proxyProtoConn) ensureParsed() error {
	p.parseOnce.Do(func() {
		p.parseErr = p.parseHeader()
		if p.parseErr == nil && len(p.leftover) == 0 {
			p.drained.Store(true)
		}
	})
	return p.parseErr
}

// NetConn exposes the wrapped connection so TuneTCP (`SetNoDelay` / `SetKeepAlive`) works through ProxyProtoListener.
func (p *proxyProtoConn) NetConn() net.Conn {
	return p.Conn
}

// RawWriteConn exposes the underlying net.Conn for transparent write unwrapping (unlike *tls.Conn whose NetConn bypasses encryption).
func (p *proxyProtoConn) RawWriteConn() net.Conn {
	return p.Conn
}

// UnwrapTCP exposes the raw *net.TCPConn once any peeked PROXY header leftover bytes are drained,
// enabling Linux kernel `splice(2)` zero-copy even when `proxy_protocol=true`!
func (p *proxyProtoConn) UnwrapTCP() (*net.TCPConn, bool) {
	if err := p.ensureParsed(); err != nil || !p.drained.Load() {
		return nil, false
	}
	return unwrapTCP(p.Conn)
}

func (p *proxyProtoConn) CloseWrite() error {
	if cw, ok := p.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return errors.New("half-close unsupported")
}

func (p *proxyProtoConn) CanHalfCloseWrite() bool {
	return canConnHalfCloseWrite(p.Conn)
}

func (p *proxyProtoConn) RemoteAddr() net.Addr {
	_ = p.ensureParsed()
	if p.remoteAddr != nil {
		return p.remoteAddr
	}
	return p.Conn.RemoteAddr()
}

func (p *proxyProtoConn) Read(b []byte) (int, error) {
	if err := p.ensureParsed(); err != nil {
		return 0, err
	}
	if !p.drained.Load() {
		p.readMu.Lock()
		if len(p.leftover) > 0 {
			n := copy(b, p.leftover)
			p.leftover = p.leftover[n:]
			if len(p.leftover) == 0 {
				p.leftover = nil
				p.drained.Store(true)
			}
			p.readMu.Unlock()
			return n, nil
		}
		p.drained.Store(true)
		p.readMu.Unlock()
	}
	return p.Conn.Read(b)
}

func (p *proxyProtoConn) parseHeader() (retErr error) {
	if p.untrustedPeer {
		return fmt.Errorf("PROXY protocol header required but peer %s is not in proxy_protocol_trusted_cidrs", p.Conn.RemoteAddr())
	}
	timeout := p.parseTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	_ = p.Conn.SetReadDeadline(time.Now().Add(timeout))
	// Restore a bounded 12s handshake deadline ONLY when header parsing succeeds;
	// on read error (EOF, reset, timeout, or rejected required header) never extend the deadline.
	defer func() {
		if retErr == nil {
			_ = p.Conn.SetReadDeadline(time.Now().Add(12 * time.Second))
		}
	}()

	var hdr [16]byte
	n, err := io.ReadAtLeast(p.Conn, hdr[:], 6)
	if err != nil {
		if p.requireHdr {
			return fmt.Errorf("missing required PROXY protocol header: %w", err)
		}
		if n == 0 || isNetTimeout(err) {
			return err
		}
		p.leftover = append(p.leftover, hdr[:n]...)
		return nil
	}

	// PROXY protocol v1: "PROXY TCP4 1.2.3.4 5.6.7.8 12345 443\r\n" (max 107 bytes per spec)
	if bytes.HasPrefix(hdr[:n], []byte("PROXY ")) {
		var buf [128]byte
		total := copy(buf[:], hdr[:n])
		var readErr error
		for !bytes.Contains(buf[:total], []byte("\r\n")) && total < 108 {
			rn, rerr := p.Conn.Read(buf[total:108])
			total += rn
			if rerr != nil {
				readErr = rerr
				break
			}
			if rn == 0 {
				break
			}
		}
		idx := bytes.Index(buf[:total], []byte("\r\n"))
		if idx > 0 {
			if idx+2 > 107 {
				return errors.New("malformed PROXY protocol v1 header: line exceeds 107 bytes")
			}
			addr, perr := parseProxyV1Line(string(buf[:idx]))
			if perr != nil {
				// A peer that starts a PROXY v1 line but sends garbage must be dropped (spec §2.1);
				// never forward the broken header into the proxied protocol handshake.
				return perr
			}
			if idx+2 < total {
				p.leftover = append(p.leftover, buf[idx+2:total]...)
			}
			if addr != nil {
				p.remoteAddr = addr
			}
			return nil
		}
		if p.requireHdr {
			if readErr != nil {
				return fmt.Errorf("malformed PROXY protocol v1 header: %w", readErr)
			}
			return errors.New("malformed PROXY protocol v1 header")
		}
		if readErr != nil && isNetTimeout(readErr) {
			return readErr
		}
		p.leftover = append(p.leftover, buf[:total]...)
		return nil
	}

	// PROXY protocol v2 binary signature (16-byte header + addrlen).
	// Fast-reject non-PROXY packets before blocking for 16 bytes so short 6-15B payloads never stall 5s.
	if !bytes.Equal(hdr[:6], proxyV2Sig[:6]) {
		if p.requireHdr {
			return errors.New("connection lacks required PROXY protocol header")
		}
		p.leftover = append(p.leftover, hdr[:n]...)
		return nil
	}
	if n < 16 {
		m, rerr := io.ReadFull(p.Conn, hdr[n:16])
		n += m
		if rerr != nil {
			if p.requireHdr {
				return fmt.Errorf("incomplete PROXY protocol v2 header: %w", rerr)
			}
			if isNetTimeout(rerr) {
				return rerr
			}
			p.leftover = append(p.leftover, hdr[:n]...)
			return nil
		}
	}
	if bytes.Equal(hdr[:12], proxyV2Sig[:]) && (hdr[12]&0xF0) == 0x20 {
		cmd := hdr[12] & 0x0F
		if cmd != 0x0 && cmd != 0x1 {
			return fmt.Errorf("unsupported PROXY protocol v2 command 0x%x", cmd)
		}
		addrLen := int(binary.BigEndian.Uint16(hdr[14:16]))
		if addrLen > 4096 {
			return errors.New("PROXY protocol v2 TLV payload exceeds 4096 bytes")
		}
		fam := hdr[13] >> 4
		if cmd == 0x1 {
			if (fam == 0x1 && addrLen < 12) || (fam == 0x2 && addrLen < 36) {
				return errors.New("malformed PROXY protocol v2 header: address block shorter than family requires")
			}
		}
		if addrLen > 0 {
			readBytes := min(addrLen, 64)
			var addrBuf [64]byte
			if _, err := io.ReadFull(p.Conn, addrBuf[:readBytes]); err != nil {
				return err
			}
			if rem := addrLen - readBytes; rem > 0 {
				if _, err := io.CopyN(io.Discard, p.Conn, int64(rem)); err != nil {
					return err
				}
			}
			// LOCAL (cmd 0x0) connections are health checks / connections initiated by the proxy
			// itself: the address block MUST be ignored and the real peer address kept (spec §2.2).
			if cmd == 0x1 && fam == 0x1 { // AF_INET
				srcIP := make(net.IP, 4)
				copy(srcIP, addrBuf[0:4])
				srcPort := int(binary.BigEndian.Uint16(addrBuf[8:10]))
				p.remoteAddr = &net.TCPAddr{IP: srcIP, Port: srcPort}
			} else if cmd == 0x1 && fam == 0x2 { // AF_INET6
				srcIP := make(net.IP, 16)
				copy(srcIP, addrBuf[0:16])
				srcPort := int(binary.BigEndian.Uint16(addrBuf[32:34]))
				p.remoteAddr = &net.TCPAddr{IP: srcIP, Port: srcPort}
			}
		}
		return nil
	}

	if p.requireHdr {
		return errors.New("connection lacks required PROXY protocol header")
	}
	p.leftover = append(p.leftover, hdr[:n]...)
	return nil
}

// parseProxyV1Line strictly validates a PROXY protocol v1 header line (without the trailing
// CRLF). It returns the advertised source address for TCP4/TCP6, or nil for "PROXY UNKNOWN"
// (whose remaining fields must be ignored and the real peer address kept).
func parseProxyV1Line(line string) (net.Addr, error) {
	if strings.ContainsAny(line, "\r\n\t") || strings.Contains(line, "  ") {
		return nil, errors.New("malformed PROXY protocol v1 header: invalid separators")
	}
	parts := strings.Split(line, " ")
	if len(parts) < 2 || parts[0] != "PROXY" {
		return nil, errors.New("malformed PROXY protocol v1 header")
	}
	switch parts[1] {
	case "UNKNOWN":
		return nil, nil
	case "TCP4", "TCP6":
	default:
		return nil, fmt.Errorf("malformed PROXY protocol v1 header: unsupported protocol %q", parts[1])
	}
	if len(parts) != 6 {
		return nil, errors.New("malformed PROXY protocol v1 header: expected 6 fields")
	}
	src, err1 := netip.ParseAddr(parts[2])
	dst, err2 := netip.ParseAddr(parts[3])
	if err1 != nil || err2 != nil || src.Zone() != "" || dst.Zone() != "" {
		return nil, errors.New("malformed PROXY protocol v1 header: invalid address")
	}
	want4 := parts[1] == "TCP4"
	if src.Is4() != want4 || dst.Is4() != want4 {
		return nil, errors.New("malformed PROXY protocol v1 header: address family mismatch")
	}
	srcPort, ok1 := parseProxyV1Port(parts[4])
	_, ok2 := parseProxyV1Port(parts[5])
	if !ok1 || !ok2 {
		return nil, errors.New("malformed PROXY protocol v1 header: invalid port")
	}
	return &net.TCPAddr{IP: net.IP(src.AsSlice()), Port: srcPort}, nil
}

func parseProxyV1Port(s string) (int, bool) {
	if s == "" || len(s) > 5 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n > 65535 {
		return 0, false
	}
	return n, true
}
