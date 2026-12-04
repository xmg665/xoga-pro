package transport

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

var wsReaderPool = sync.Pool{
	New: func() any {
		return bufio.NewReaderSize(nil, 4096)
	},
}

func unwrapRawWriter(c net.Conn) io.Writer {
	cur := c
	for i := 0; i < 4; i++ {
		if tc, ok := cur.(*net.TCPConn); ok {
			return tc
		}
		// Only unwrap transparent write pass-through wrappers (e.g. proxyProtoConn / PrependConn),
		// NEVER *tls.Conn or *reality.Conn (which also implement NetConn() but must encrypt writes!).
		if w, ok := cur.(interface{ RawWriteConn() net.Conn }); ok {
			next := w.RawWriteConn()
			if next != nil && next != cur {
				cur = next
				continue
			}
		}
		break
	}
	return c
}

func readLimitedWSLine(br *bufio.Reader, maxLen int) (string, error) {
	var buf []byte
	for {
		frag, isPrefix, err := br.ReadLine()
		if err != nil {
			return "", err
		}
		if len(buf)+len(frag) > maxLen {
			return "", errors.New("websocket HTTP header line too long")
		}
		if !isPrefix && len(buf) == 0 {
			return string(frag), nil
		}
		buf = append(buf, frag...)
		if !isPrefix {
			return string(buf), nil
		}
	}
}

// ForwardedIPHeaderMode controls which HTTP forwarding header(s) AcceptWebSocketWithTrustedProxies
// trusts when extracting the real client IP from a trusted proxy peer.
type ForwardedIPHeaderMode string

const (
	// ForwardedIPHeaderAuto scopes CF-Connecting-IP priority strictly to Cloudflare CDN edge peers
	// (or a genuinely traversed trusted Cloudflare hop in X-Forwarded-For), while preferring
	// right-to-left X-Forwarded-For unwinding for non-Cloudflare L7 relays (HAProxy, Nginx, Caddy,
	// Envoy, ALB) so clients behind HAProxy (`option forwardfor`) cannot spoof CF-Connecting-IP or X-Real-IP.
	ForwardedIPHeaderAuto    ForwardedIPHeaderMode = "auto"
	ForwardedIPHeaderXFF     ForwardedIPHeaderMode = "x-forwarded-for"
	ForwardedIPHeaderCF      ForwardedIPHeaderMode = "cf-connecting-ip"
	ForwardedIPHeaderXRealIP ForwardedIPHeaderMode = "x-real-ip"
)

// ParseForwardedIPHeaderMode normalizes a config value into a canonical ForwardedIPHeaderMode.
// Empty or "auto" maps to ForwardedIPHeaderAuto. Returns ok=false for unrecognized values
// (defaulting the returned mode to ForwardedIPHeaderAuto).
func ParseForwardedIPHeaderMode(raw string) (ForwardedIPHeaderMode, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto":
		return ForwardedIPHeaderAuto, true
	case "x-forwarded-for", "xff":
		return ForwardedIPHeaderXFF, true
	case "cf-connecting-ip", "cf", "cloudflare":
		return ForwardedIPHeaderCF, true
	case "x-real-ip", "xrealip", "real-ip":
		return ForwardedIPHeaderXRealIP, true
	default:
		return ForwardedIPHeaderAuto, false
	}
}

// Canonical Cloudflare CDN edge IPv4/IPv6 ranges (https://www.cloudflare.com/ips-v4, /ips-v6).
// NOTE: These ranges are NEVER automatically trusted as proxy peers; operators must still list
// them (or the "cloudflare" shorthand) in trusted_proxy_cidrs or set trust_forwarded_ip=true.
// They are used solely to scope CF-Connecting-IP header authority to real Cloudflare peers so
// non-Cloudflare L7 relays (e.g. HAProxy) cannot be spoofed via client-injected CF-Connecting-IP.
var (
	cloudflareIPv4CIDRs = []netip.Prefix{
		netip.MustParsePrefix("173.245.48.0/20"),
		netip.MustParsePrefix("103.21.244.0/22"),
		netip.MustParsePrefix("103.22.200.0/22"),
		netip.MustParsePrefix("103.31.4.0/22"),
		netip.MustParsePrefix("141.101.64.0/18"),
		netip.MustParsePrefix("108.162.192.0/18"),
		netip.MustParsePrefix("190.93.240.0/20"),
		netip.MustParsePrefix("188.114.96.0/20"),
		netip.MustParsePrefix("197.234.240.0/22"),
		netip.MustParsePrefix("198.41.128.0/17"),
		netip.MustParsePrefix("162.158.0.0/15"),
		netip.MustParsePrefix("104.16.0.0/13"),
		netip.MustParsePrefix("104.24.0.0/14"),
		netip.MustParsePrefix("172.64.0.0/13"),
		netip.MustParsePrefix("131.0.72.0/22"),
	}
	cloudflareIPv6CIDRs = []netip.Prefix{
		netip.MustParsePrefix("2400:cb00::/32"),
		netip.MustParsePrefix("2606:4700::/32"),
		netip.MustParsePrefix("2803:f800::/32"),
		netip.MustParsePrefix("2405:b500::/32"),
		netip.MustParsePrefix("2405:8100::/32"),
		netip.MustParsePrefix("2a06:98c0::/29"),
		netip.MustParsePrefix("2c0f:f248::/32"),
	}
)

func isCloudflareAddr(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if ip.Is4() {
		for _, pfx := range cloudflareIPv4CIDRs {
			if pfx.Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, pfx := range cloudflareIPv6CIDRs {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

// privateProxyCIDRs is the expansion of the "private" trusted_proxy_cidrs shorthand
// (RFC1918, RFC4193 ULA, and IPv4/IPv6 link-local).
var privateProxyCIDRs = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

// isLocalProxyAddr reports whether ip is loopback, private, or link-local. It is only used to
// refine header selection for peers that are ALREADY trusted (see isTrustedProxyAddr).
func isLocalProxyAddr(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

// hasPublicTrustedCIDR reports whether trustedCIDRs contains any non-local (public) range,
// i.e. whether the operator configured an explicit public relay/CDN allowlist.
func hasPublicTrustedCIDR(trustedCIDRs []netip.Prefix) bool {
	for _, pfx := range trustedCIDRs {
		if !isLocalProxyAddr(pfx.Addr()) {
			return true
		}
	}
	return false
}

func stripMatchedBrackets(s string) string {
	if len(s) >= 2 && s[0] == '[' && s[len(s)-1] == ']' {
		return s[1 : len(s)-1]
	}
	return s
}

func isUsableForwardedClientAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	return !addr.IsUnspecified() && !addr.IsMulticast()
}

func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if ca == cb {
			continue
		}
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// ParseTrustedProxyCIDRs parses a list of IP addresses, CIDR ranges (e.g. "203.0.113.10" or
// "172.64.0.0/13"), the "cloudflare" shorthand, or the "private" shorthand (RFC1918, ULA and
// link-local ranges, for reverse proxies on Docker bridges / internal networks) into canonical
// netip.Prefix entries, returning any invalid tokens separately.
func ParseTrustedProxyCIDRs(entries []string) ([]netip.Prefix, []string) {
	if len(entries) == 0 {
		return nil, nil
	}
	var prefixes []netip.Prefix
	var invalid []string
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.EqualFold(s, "cloudflare") {
			prefixes = append(prefixes, cloudflareIPv4CIDRs...)
			prefixes = append(prefixes, cloudflareIPv6CIDRs...)
			continue
		}
		if strings.EqualFold(s, "private") {
			prefixes = append(prefixes, privateProxyCIDRs...)
			continue
		}
		if strings.Contains(s, "/") {
			pfx, err := netip.ParsePrefix(s)
			if err != nil {
				invalid = append(invalid, s)
				continue
			}
			addr := pfx.Addr()
			bits := pfx.Bits()
			if addr.Is4In6() {
				addr = addr.Unmap()
				if bits >= 96 {
					bits -= 96
				} else {
					bits = 0
				}
			}
			prefixes = append(prefixes, netip.PrefixFrom(addr, bits).Masked())
			continue
		}
		addr, err := netip.ParseAddr(stripMatchedBrackets(s))
		if err != nil {
			invalid = append(invalid, s)
			continue
		}
		addr = addr.Unmap()
		prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return prefixes, invalid
}

// isTrustedProxyAddr reports whether ip is an implicitly trusted same-host proxy (loopback
// only) or falls inside trustedCIDRs. Private/link-local peers are NOT trusted implicitly:
// behind Docker userland-proxy, SNAT, or a cloud L4 load balancer every client appears to
// come from a private address and could otherwise spoof forwarded client-IP headers.
func isTrustedProxyAddr(ip netip.Addr, trustedCIDRs []netip.Prefix) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if ip.IsLoopback() {
		return true
	}
	for _, pfx := range trustedCIDRs {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

func extractPeerNetIP(addr net.Addr) netip.Addr {
	if addr == nil {
		return netip.Addr{}
	}
	if ta, ok := addr.(*net.TCPAddr); ok {
		if parsed, ok2 := netip.AddrFromSlice(ta.IP); ok2 {
			return parsed.Unmap()
		}
		return netip.Addr{}
	}
	if host, _, err := net.SplitHostPort(addr.String()); err == nil {
		if parsed, perr := netip.ParseAddr(strings.Trim(host, "[]")); perr == nil {
			return parsed.Unmap()
		}
	}
	return netip.Addr{}
}

// isTrustedProxyPeer reports whether the immediate TCP peer is loopback (e.g. same-host
// Nginx/HAProxy/Caddy/cloudflared) or inside one of trustedCIDRs (e.g. public L7 HTTP relays,
// Cloudflare CDN ranges, or "private" for internal reverse proxies), preventing untrusted
// clients from spoofing X-Forwarded-For / CF-Connecting-IP / X-Real-IP headers.
func isTrustedProxyPeer(addr net.Addr, trustedCIDRs []netip.Prefix) bool {
	return isTrustedProxyAddr(extractPeerNetIP(addr), trustedCIDRs)
}

func parseForwardedClientAddr(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	if addr, err := netip.ParseAddr(stripMatchedBrackets(s)); err == nil {
		if !isUsableForwardedClientAddr(addr) {
			return netip.Addr{}, false
		}
		return addr.Unmap(), true
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		if addr, err := netip.ParseAddr(host); err == nil {
			if !isUsableForwardedClientAddr(addr) {
				return netip.Addr{}, false
			}
			return addr.Unmap(), true
		}
	}
	return netip.Addr{}, false
}

func parseForwardedClientIP(raw string) net.IP {
	if addr, ok := parseForwardedClientAddr(raw); ok {
		return net.IP(addr.AsSlice())
	}
	return nil
}

func selectXFFClientIP(xffTokens []string, peerIP netip.Addr, trustedCIDRs []netip.Prefix, trustCloudflareHop bool) (ip net.IP, sawTrustedCloudflare bool, foundUntrusted bool) {
	if len(xffTokens) == 0 {
		return nil, false, false
	}
	var leftmostTrusted netip.Addr
	for i := len(xffTokens) - 1; i >= 0; i-- {
		addr, ok := parseForwardedClientAddr(xffTokens[i])
		if !ok {
			// Stop walking past a malformed/untrusted hop so leading spoofed tokens
			// cannot be trusted behind garbage injected by an untrusted client.
			break
		}
		isCF := isCloudflareAddr(addr)
		if (peerIP.IsValid() && addr == peerIP) || isTrustedProxyAddr(addr, trustedCIDRs) || (trustCloudflareHop && isCF) {
			if isCF {
				sawTrustedCloudflare = true
			}
			leftmostTrusted = addr
			continue
		}
		return net.IP(addr.AsSlice()), sawTrustedCloudflare, true
	}
	if leftmostTrusted.IsValid() {
		return net.IP(leftmostTrusted.AsSlice()), sawTrustedCloudflare, false
	}
	return nil, sawTrustedCloudflare, false
}

// selectForwardedClientIP extracts the real client IP according to headerMode while
// blocking CF-Connecting-IP / X-Real-IP / leading-XFF spoofing behind non-Cloudflare
// L7 relays (such as HAProxy `mode http` + `option forwardfor`, Caddy, Envoy, or Nginx):
//
//   - Explicit modes ("x-forwarded-for", "x-real-ip", "cf-connecting-ip") strictly read
//     only that configured header without falling back to client-spoofable headers.
//   - Default "auto" mode:
//     1. Immediate Cloudflare CDN edge peer: CF-Connecting-IP > X-Forwarded-For (right-to-left)
//     > X-Real-IP (only when XFF is absent). If CF-Connecting-IP itself points to a trusted
//     upstream proxy (e.g. Transit HAProxy -> Cloudflare -> xoga), unwind X-Forwarded-For
//     right-to-left past trusted proxies so clients do not collapse onto the transit relay IP.
//     2. Non-Cloudflare trusted proxies (HAProxy, Nginx, Caddy, etc.): right-to-left
//     X-Forwarded-For unwinding first (falling back to CF-Connecting-IP only if the
//     trusted XFF chain genuinely traversed a trusted Cloudflare hop with no untrusted
//     client hop in XFF).
//     3. When X-Forwarded-For is absent on a non-Cloudflare peer: X-Real-IP (preserving
//     Nginx X-Real-IP-only setups), and CF-Connecting-IP only for local/private peers
//     (e.g. local cloudflared) or explicit trust_forwarded_ip=true.
func selectForwardedClientIP(cfIP, xRealIP string, xffTokens []string, peerAddr net.Addr, trustedCIDRs []netip.Prefix, trustAllForwarded bool, mode ForwardedIPHeaderMode) net.IP {
	peerIP := extractPeerNetIP(peerAddr)
	switch mode {
	case ForwardedIPHeaderXFF:
		ip, _, _ := selectXFFClientIP(xffTokens, peerIP, trustedCIDRs, trustAllForwarded)
		return ip
	case ForwardedIPHeaderCF:
		return parseForwardedClientIP(cfIP)
	case ForwardedIPHeaderXRealIP:
		return parseForwardedClientIP(xRealIP)
	}

	if isCloudflareAddr(peerIP) {
		if cfAddr, ok := parseForwardedClientAddr(cfIP); ok {
			if !isTrustedProxyAddr(cfAddr, trustedCIDRs) {
				return net.IP(cfAddr.AsSlice())
			}
			if len(xffTokens) > 0 {
				if ip, _, _ := selectXFFClientIP(xffTokens, peerIP, trustedCIDRs, true); ip != nil {
					return ip
				}
			}
			return net.IP(cfAddr.AsSlice())
		}
		if len(xffTokens) > 0 {
			ip, _, _ := selectXFFClientIP(xffTokens, peerIP, trustedCIDRs, true)
			return ip
		}
		return parseForwardedClientIP(xRealIP)
	}

	if len(xffTokens) > 0 {
		// Recognize Cloudflare edge hops inside X-Forwarded-For when trust_forwarded_ip=true
		// or when behind a trusted local/private reverse proxy (no explicit public trusted_proxy_cidrs
		// allowlist) that also forwarded a valid CF-Connecting-IP, preserving out-of-the-box
		// Cloudflare -> local Nginx/Caddy/HAProxy -> xoga without weakening anti-spoofing.
		trustCFHop := trustAllForwarded || (isLocalProxyAddr(peerIP) && !hasPublicTrustedCIDR(trustedCIDRs) && parseForwardedClientIP(cfIP) != nil)
		ip, sawTrustedCF, foundUntrusted := selectXFFClientIP(xffTokens, peerIP, trustedCIDRs, trustCFHop)
		if !foundUntrusted && sawTrustedCF {
			if cf := parseForwardedClientIP(cfIP); cf != nil {
				return cf
			}
		}
		return ip
	}

	if ip := parseForwardedClientIP(xRealIP); ip != nil {
		return ip
	}
	if isLocalProxyAddr(peerIP) || trustAllForwarded {
		if ip := parseForwardedClientIP(cfIP); ip != nil {
			return ip
		}
	}
	return nil
}

// AcceptWebSocket performs a zero-dependency RFC 6455 HTTP Upgrade handshake, supports
// Xray/Sing-box `Sec-WebSocket-Protocol` base64url Early Data (`?ed=2048`), and extracts
// real client IPs from CDN/reverse-proxy headers ONLY when the immediate peer is a trusted proxy.
func AcceptWebSocket(c net.Conn, expectedPath string, trustForwarded ...bool) (net.Conn, error) {
	trustAll := len(trustForwarded) > 0 && trustForwarded[0]
	return AcceptWebSocketWithTrustedProxies(c, expectedPath, trustAll, nil)
}

// AcceptWebSocketWithTrustedProxies performs the RFC 6455 WebSocket upgrade and trusts
// forwarded client-IP headers when trustAllForwarded is true or when the immediate peer
// is loopback or matches trustedCIDRs (private ranges require the "private" shorthand or
// explicit CIDRs). Optional headerMode overrides
// the default anti-spoofing "auto" header selection strategy.
func AcceptWebSocketWithTrustedProxies(c net.Conn, expectedPath string, trustAllForwarded bool, trustedCIDRs []netip.Prefix, headerMode ...ForwardedIPHeaderMode) (net.Conn, error) {
	br := wsReaderPool.Get().(*bufio.Reader)
	br.Reset(c)
	reqLine, err := readLimitedWSLine(br, 4096)
	if err != nil {
		br.Reset(nil)
		wsReaderPool.Put(br)
		return nil, err
	}
	parts := strings.Fields(reqLine)
	if len(parts) < 3 || parts[0] != "GET" {
		br.Reset(nil)
		wsReaderPool.Put(br)
		return nil, errors.New("invalid websocket HTTP request line")
	}

	reqPath := parts[1]
	if qIdx := strings.IndexByte(reqPath, '?'); qIdx >= 0 {
		reqPath = reqPath[:qIdx]
	}
	if expectedPath != "" && expectedPath != "/" {
		cleanExp := expectedPath
		if qIdx := strings.IndexByte(cleanExp, '?'); qIdx >= 0 {
			cleanExp = cleanExp[:qIdx]
		}
		if reqPath != cleanExp {
			_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_, _ = c.Write([]byte("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
			br.Reset(nil)
			wsReaderPool.Put(br)
			return nil, errors.New("websocket path mismatch")
		}
	}

	var wsKey, wsProto, cfIP, xRealIP string
	var xffTokens []string
	headerBytes := 0
	for lineCount := 0; ; lineCount++ {
		if lineCount >= 64 {
			br.Reset(nil)
			wsReaderPool.Put(br)
			return nil, errors.New("too many websocket HTTP headers")
		}
		line, err := readLimitedWSLine(br, 8192)
		if err != nil {
			br.Reset(nil)
			wsReaderPool.Put(br)
			return nil, err
		}
		headerBytes += len(line)
		if headerBytes > 32768 {
			br.Reset(nil)
			wsReaderPool.Put(br)
			return nil, errors.New("websocket HTTP headers too large")
		}
		if line == "" {
			break
		}
		// Ignore obsolete obs-fold continuation lines and enforce strict RFC 9110 §5.1
		// header field-name matching (no leading/trailing whitespace before ':') to prevent
		// header-name-whitespace smuggling from overwriting CF-Connecting-IP/X-Real-IP/XFF.
		if line[0] == ' ' || line[0] == '\t' {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch {
		case asciiEqualFold(k, "sec-websocket-key"):
			wsKey = v
		case asciiEqualFold(k, "sec-websocket-protocol"):
			wsProto = v
		case asciiEqualFold(k, "cf-connecting-ip"):
			cfIP = v
		case asciiEqualFold(k, "x-real-ip"):
			xRealIP = v
		case asciiEqualFold(k, "x-forwarded-for"):
			for _, part := range strings.Split(v, ",") {
				if tok := strings.TrimSpace(part); tok != "" {
					xffTokens = append(xffTokens, tok)
				}
			}
		}
	}

	if wsKey == "" {
		_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"))
		br.Reset(nil)
		wsReaderPool.Put(br)
		return nil, errors.New("missing Sec-WebSocket-Key")
	}

	// Decode V2Ray/Xray/Mihomo Early Data from Sec-WebSocket-Protocol if present.
	// Guard against plain ASCII WebSocket subprotocol tokens (e.g. "chat", "binary",
	// "graphql-ws") which happen to consist of valid base64 characters and would
	// otherwise inject garbage bytes before the proxy handshake.
	var earlyData []byte
	var echoedProto string
	if wsProto != "" {
		token := wsProto
		if comma := strings.IndexByte(token, ','); comma > 0 {
			token = strings.TrimSpace(token[:comma])
		}
		if decoded, derr := decodeBase64Flexible(token); derr == nil && isLikelyWSEarlyData(token, decoded) {
			earlyData = decoded
			echoedProto = token
		}
	}

	h := sha1.New()
	h.Write([]byte(wsKey))
	h.Write([]byte(wsGUID))
	accept := base64.StdEncoding.EncodeToString(h.Sum(nil))

	var resp strings.Builder
	resp.Grow(192)
	resp.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ")
	resp.WriteString(accept)
	resp.WriteString("\r\n")
	if echoedProto != "" {
		resp.WriteString("Sec-WebSocket-Protocol: ")
		resp.WriteString(echoedProto)
		resp.WriteString("\r\n")
	}
	resp.WriteString("\r\n")
	_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte(resp.String())); err != nil {
		br.Reset(nil)
		wsReaderPool.Put(br)
		return nil, err
	}
	_ = c.SetWriteDeadline(time.Time{})

	remoteAddr := c.RemoteAddr()
	trustHeaders := trustAllForwarded || isTrustedProxyPeer(remoteAddr, trustedCIDRs)
	if trustHeaders {
		mode := ForwardedIPHeaderAuto
		if len(headerMode) > 0 && headerMode[0] != "" {
			mode, _ = ParseForwardedIPHeaderMode(string(headerMode[0]))
		}
		if ip := selectForwardedClientIP(cfIP, xRealIP, xffTokens, remoteAddr, trustedCIDRs, trustAllForwarded, mode); ip != nil {
			port := 0
			if ta, ok := remoteAddr.(*net.TCPAddr); ok {
				port = ta.Port
			}
			remoteAddr = &net.TCPAddr{IP: ip, Port: port}
		}
	}

	return &wsConn{
		Conn:       c,
		rawWriter:  unwrapRawWriter(c),
		br:         br,
		remoteAddr: remoteAddr,
		pending:    earlyData,
	}, nil
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimRight(s, "=")
	if len(s) == 0 {
		return nil, errors.New("empty base64 token")
	}
	if b, err := base64.RawURLEncoding.Strict().DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.Strict().DecodeString(s)
}

// isLikelyWSEarlyData distinguishes real Xray/sing-box/Mihomo base64 early-data
// payloads (>=16 bytes of VMess/VLESS/Trojan/SS handshake) from plain ASCII
// RFC 6455 subprotocol names such as "chat", "binary", or "graphql-transport-ws".
func isLikelyWSEarlyData(token string, decoded []byte) bool {
	if len(decoded) < 16 {
		return false
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		if (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '+' || c == '/' || c == '=' {
			return true
		}
	}
	return false
}

type wsConn struct {
	net.Conn
	rawWriter  io.Writer // unwrapped *net.TCPConn when available so net.Buffers hits kernel writev(2)!
	br         *bufio.Reader
	remoteAddr net.Addr
	closeOnce  sync.Once

	readMu      sync.Mutex
	readEOF     bool
	pending     []byte
	frameRem    int64
	maskKey     [4]byte
	masked      bool
	maskPos     int
	hdrBuf      [14]byte // preserves partial WS frame header across read timeouts
	hdrRead     int
	ctrlOp      byte // 0=none, 0x8=close, 0x9=ping, 0xFF=discard
	ctrlRem     int64
	ctrlMasked  bool
	ctrlMaskKey [4]byte
	ctrlBuf     [125]byte
	ctrlRead    int

	writeMu       sync.Mutex
	deadlineMu    sync.Mutex
	writeDeadline time.Time

	// Control replies (Pong 0xA and Close 0x8) queued by Read so Read never blocks on writeMu
	// when a concurrent download Write is stalled on a slow client/CDN.
	ctrlWriteMu  sync.Mutex
	pongPending  bool
	pongData     [125]byte
	pongLen      int
	closeSent    bool
	closePending bool
}

func (w *wsConn) writer() io.Writer {
	if w.rawWriter != nil {
		return w.rawWriter
	}
	return w.Conn
}

func (w *wsConn) IsBufferedStream() bool { return true }

func (w *wsConn) NetConn() net.Conn { return w.Conn }

func (w *wsConn) Close() error {
	err := w.Conn.Close()
	w.closeOnce.Do(func() {
		w.readMu.Lock()
		if w.br != nil {
			w.br.Reset(nil)
			wsReaderPool.Put(w.br)
			w.br = nil
		}
		w.readMu.Unlock()
	})
	return err
}

func (w *wsConn) RemoteAddr() net.Addr {
	if w.remoteAddr != nil {
		return w.remoteAddr
	}
	return w.Conn.RemoteAddr()
}

func (w *wsConn) Read(p []byte) (int, error) {
	w.readMu.Lock()
	defer w.readMu.Unlock()

	if w.readEOF {
		return 0, io.EOF
	}

	if len(w.pending) > 0 {
		n := copy(p, w.pending)
		w.pending = w.pending[n:]
		return n, nil
	}

	if w.br == nil {
		return 0, io.EOF
	}
	for w.frameRem == 0 {
		if w.ctrlOp != 0 {
			if w.ctrlOp == 0x8 {
				var discardBuf [125]byte
				for w.ctrlRem > 0 {
					n, err := w.br.Read(discardBuf[:w.ctrlRem])
					w.ctrlRem -= int64(n)
					if w.ctrlRem <= 0 {
						break
					}
					if err != nil {
						w.ctrlOp = 0
						w.readEOF = true
						w.queueClose()
						return 0, io.EOF
					}
				}
				w.ctrlOp = 0
				w.readEOF = true
				w.queueClose()
				return 0, io.EOF
			}
			if w.ctrlOp == 0x9 {
				for w.ctrlRem > 0 {
					n, err := w.br.Read(w.ctrlBuf[w.ctrlRead : w.ctrlRead+int(w.ctrlRem)])
					w.ctrlRead += n
					w.ctrlRem -= int64(n)
					if w.ctrlRem <= 0 {
						break
					}
					if err != nil {
						return 0, err
					}
				}
				pingData := w.ctrlBuf[:w.ctrlRead]
				if w.ctrlMasked {
					for i := range pingData {
						pingData[i] ^= w.ctrlMaskKey[i&3]
					}
				}
				w.ctrlOp = 0
				w.ctrlRead = 0
				w.queuePong(pingData)
				continue
			}
			var discardBuf [256]byte
			for w.ctrlRem > 0 {
				want := int64(len(discardBuf))
				if want > w.ctrlRem {
					want = w.ctrlRem
				}
				n, err := w.br.Read(discardBuf[:want])
				w.ctrlRem -= int64(n)
				if w.ctrlRem <= 0 {
					break
				}
				if err != nil {
					return 0, err
				}
			}
			w.ctrlOp = 0
			continue
		}

		// Preserve partial WS frame header bytes across short read deadlines (e.g. 150ms SNI peek)
		// so a split header can never desynchronize the WebSocket stream.
		for w.hdrRead < 2 {
			n, err := w.br.Read(w.hdrBuf[w.hdrRead:2])
			w.hdrRead += n
			if w.hdrRead >= 2 {
				break
			}
			if err != nil {
				return 0, err
			}
		}
		opcode := w.hdrBuf[0] & 0x0F
		masked := (w.hdrBuf[1] & 0x80) != 0
		lenCode := w.hdrBuf[1] & 0x7F
		need := 2
		if lenCode == 126 {
			need += 2
		} else if lenCode == 127 {
			need += 8
		}
		if masked {
			need += 4
		}
		for w.hdrRead < need {
			n, err := w.br.Read(w.hdrBuf[w.hdrRead:need])
			w.hdrRead += n
			if w.hdrRead >= need {
				break
			}
			if err != nil {
				return 0, err
			}
		}
		w.hdrRead = 0

		pos := 2
		var payLen int64
		switch lenCode {
		case 126:
			payLen = int64(binary.BigEndian.Uint16(w.hdrBuf[pos : pos+2]))
			pos += 2
		case 127:
			payLen = int64(binary.BigEndian.Uint64(w.hdrBuf[pos : pos+8]))
			pos += 8
			if payLen < 0 || payLen > 16*1024*1024 {
				return 0, errors.New("websocket frame too large")
			}
		default:
			payLen = int64(lenCode)
		}

		if opcode >= 0x8 && payLen > 125 {
			return 0, errors.New("websocket control frame exceeds 125 bytes")
		}

		var mkey [4]byte
		if masked {
			copy(mkey[:], w.hdrBuf[pos:pos+4])
		}

		switch opcode {
		case 0x0, 0x1, 0x2: // continuation, text, binary
			w.frameRem = payLen
			w.masked = masked
			w.maskKey = mkey
			w.maskPos = 0
		case 0x8: // close -> discard payload, latch sticky EOF, best-effort reply 0x88 0x00 once
			if payLen == 0 {
				w.readEOF = true
				w.queueClose()
				return 0, io.EOF
			}
			w.ctrlOp = 0x8
			w.ctrlRem = payLen
		case 0x9: // ping -> reply pong without blocking on writeMu
			if payLen == 0 {
				w.queuePong(nil)
			} else {
				w.ctrlOp = 0x9
				w.ctrlRem = payLen
				w.ctrlMasked = masked
				w.ctrlMaskKey = mkey
				w.ctrlRead = 0
			}
		default: // pong (0xA) and unknown opcodes -> discard payload
			if payLen > 0 {
				w.ctrlOp = 0xFF
				w.ctrlRem = payLen
			}
		}
	}

	toRead := int64(len(p))
	if toRead > w.frameRem {
		toRead = w.frameRem
	}
	n, err := w.br.Read(p[:toRead])
	if n > 0 {
		if w.masked {
			w.maskPos = xorMaskBytes(p[:n], w.maskKey, w.maskPos)
		}
		w.frameRem -= int64(n)
	}
	return n, err
}

// xorMaskBytes unmasks/masks WebSocket frame payloads 8 bytes (`uint64`) per iteration
// (gobwas/ws & xray-core style word-aligned masking), ~7x faster than byte-by-byte XOR.
func xorMaskBytes(b []byte, mk [4]byte, mp int) int {
	n := len(b)
	i := 0
	for ; i < n && (mp&3) != 0; i++ {
		b[i] ^= mk[mp&3]
		mp++
	}
	if n-i >= 8 {
		m32 := binary.LittleEndian.Uint32(mk[:])
		m64 := uint64(m32)<<32 | uint64(m32)
		for ; i+8 <= n; i += 8 {
			v := binary.LittleEndian.Uint64(b[i : i+8])
			binary.LittleEndian.PutUint64(b[i:i+8], v^m64)
		}
	}
	for ; i < n; i++ {
		b[i] ^= mk[mp&3]
		mp++
	}
	return mp & 3
}

func (w *wsConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.writeMu.Lock()
	defer w.unlockWrite()

	var hdr [10]byte
	hdr[0] = 0x82 // FIN=1, Opcode=2 (binary)
	hdrLen := 2
	n := len(p)
	switch {
	case n < 126:
		hdr[1] = byte(n)
	case n <= 65535:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hdrLen = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hdrLen = 10
	}

	// Use net.Buffers (writev / scatter-gather I/O) against unwrapped *net.TCPConn
	// so even under ProxyProtocol (`proxy_protocol=true`), WS header + payload emit in 1 single writev(2) syscall!
	bufs := net.Buffers{hdr[:hdrLen], p}
	if _, err := bufs.WriteTo(w.writer()); err != nil {
		return 0, err
	}
	return n, nil
}

// WritePrependWSFrame writes the RFC 6455 binary frame header directly into `buf[payloadOffset-hdrLen:payloadOffset]`
// (caller guarantees `payloadOffset >= 10`) and flushes the contiguous slice in a single `write(2)` syscall
// with zero `net.Buffers` heap escapes or scatter-gather `iovec` overhead.
func (w *wsConn) WritePrependWSFrame(buf []byte, payloadOffset int) error {
	n := len(buf) - payloadOffset
	if n <= 0 {
		return nil
	}
	w.writeMu.Lock()
	defer w.unlockWrite()

	var hdrStart int
	switch {
	case n < 126:
		hdrStart = payloadOffset - 2
		buf[hdrStart] = 0x82
		buf[hdrStart+1] = byte(n)
	case n <= 65535:
		hdrStart = payloadOffset - 4
		buf[hdrStart] = 0x82
		buf[hdrStart+1] = 126
		binary.BigEndian.PutUint16(buf[hdrStart+2:payloadOffset], uint16(n))
	default:
		hdrStart = payloadOffset - 10
		buf[hdrStart] = 0x82
		buf[hdrStart+1] = 127
		binary.BigEndian.PutUint64(buf[hdrStart+2:payloadOffset], uint64(n))
	}

	dst := w.writer()
	frame := buf[hdrStart:]
	for len(frame) > 0 {
		nw, err := dst.Write(frame)
		if err != nil {
			return err
		}
		if nw <= 0 {
			return io.ErrShortWrite
		}
		frame = frame[nw:]
	}
	return nil
}

func (w *wsConn) SetWriteDeadline(t time.Time) error {
	w.deadlineMu.Lock()
	w.writeDeadline = t
	err := w.Conn.SetWriteDeadline(t)
	w.deadlineMu.Unlock()
	return err
}

func (w *wsConn) SetDeadline(t time.Time) error {
	w.deadlineMu.Lock()
	w.writeDeadline = t
	err := w.Conn.SetDeadline(t)
	w.deadlineMu.Unlock()
	return err
}

func (w *wsConn) queuePong(data []byte) {
	w.ctrlWriteMu.Lock()
	w.pongLen = copy(w.pongData[:], data)
	w.pongPending = true
	w.ctrlWriteMu.Unlock()
	if w.writeMu.TryLock() {
		w.unlockWrite()
	}
}

func (w *wsConn) queueClose() {
	w.ctrlWriteMu.Lock()
	if w.closeSent {
		w.ctrlWriteMu.Unlock()
		return
	}
	w.closeSent = true
	w.closePending = true
	w.ctrlWriteMu.Unlock()
	if w.writeMu.TryLock() {
		w.unlockWrite()
	}
}

func (w *wsConn) hasPendingCtrl() bool {
	w.ctrlWriteMu.Lock()
	defer w.ctrlWriteMu.Unlock()
	return w.pongPending || w.closePending
}

func (w *wsConn) flushPendingCtrlLocked() {
	for {
		w.ctrlWriteMu.Lock()
		sendPong := w.pongPending
		var pongBuf [125]byte
		var pongN int
		if sendPong {
			pongN = copy(pongBuf[:], w.pongData[:w.pongLen])
			w.pongPending = false
		}
		sendClose := w.closePending
		if sendClose {
			w.closePending = false
		}
		w.ctrlWriteMu.Unlock()

		if !sendPong && !sendClose {
			return
		}
		if sendPong {
			_ = w.writeControlFrameLocked(0xA, pongBuf[:pongN])
		}
		if sendClose {
			_ = w.writeControlFrameLocked(0x8, nil)
		}
	}
}

func (w *wsConn) unlockWrite() {
	for {
		w.flushPendingCtrlLocked()
		w.writeMu.Unlock()
		if !w.hasPendingCtrl() || !w.writeMu.TryLock() {
			return
		}
	}
}

func (w *wsConn) writeControlFrame(opcode byte, payload []byte) error {
	w.writeMu.Lock()
	defer w.unlockWrite()
	return w.writeControlFrameLocked(opcode, payload)
}

func (w *wsConn) writeControlFrameLocked(opcode byte, payload []byte) error {
	dst := w.writer()
	if dst == nil {
		return nil
	}
	if len(payload) > 125 {
		payload = payload[:125]
	}

	if w.Conn != nil {
		w.deadlineMu.Lock()
		pongDL := time.Now().Add(5 * time.Second)
		if w.writeDeadline.IsZero() || pongDL.Before(w.writeDeadline) {
			_ = w.Conn.SetWriteDeadline(pongDL)
		}
		w.deadlineMu.Unlock()
		defer func() {
			w.deadlineMu.Lock()
			_ = w.Conn.SetWriteDeadline(w.writeDeadline)
			w.deadlineMu.Unlock()
		}()
	}

	hdr := [2]byte{0x80 | opcode, byte(len(payload))}
	if len(payload) == 0 {
		_, err := dst.Write(hdr[:])
		return err
	}
	bufs := net.Buffers{hdr[:], payload}
	_, err := bufs.WriteTo(dst)
	return err
}
