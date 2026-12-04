package protocol

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/crypto/blake2b"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/bufpool"
	"github.com/xmg665/xoga/internal/logger"
	"github.com/xmg665/xoga/internal/relay"
	"github.com/xmg665/xoga/internal/sniff"
	"github.com/xmg665/xoga/internal/stats"
	"github.com/xmg665/xoga/internal/transport"
)

const (
	hy2FrameTCPRequest = 0x401
	hy2StatusAuthOK    = 233
	hy2MaxAddrLen      = 2048
	hy2MaxPadLen       = 4096
	hy2SalamanderSalt  = 8
)

type hy2QuicCloser struct {
	qconn *quic.Conn
}

func (c *hy2QuicCloser) Close() error {
	return c.qconn.CloseWithError(0, "user session terminated")
}

func normalizeHy2Obfs(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "none", "plain", "false", "null", "0":
		return ""
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

// startHysteria2 starts a QUIC + HTTP/3 Hysteria 2 server supporting:
// - HTTP/3 `/auth` (`233 HyOK`) + active-probing HTTP/3 `404` web server masquerade
// - Optional Salamander UDP packet obfuscation (`obfs=salamander`)
// - `0x401` bidirectional QUIC TCP proxy streams with SNI sniffing & ACL routing
// - RFC 9221 QUIC Datagram UDP relay with multi-fragment reassembly & instant user kick
func (s *Server) startHysteria2(addr string) error {
	rawUDP, err := net.ListenPacket("udp", addr)
	if err != nil {
		return fmt.Errorf("hysteria2: %w", err)
	}

	pktConn := rawUDP
	hy2Obfs := normalizeHy2Obfs(s.spec.Hy2Obfs)
	if hy2Obfs == "salamander" {
		if s.spec.Hy2ObfsPassword == "" {
			_ = rawUDP.Close()
			return fmt.Errorf("init hysteria2: salamander obfs requires a password")
		}
		obfsConn, oerr := newSalamanderPacketConn(rawUDP, []byte(s.spec.Hy2ObfsPassword))
		if oerr != nil {
			_ = rawUDP.Close()
			return fmt.Errorf("init hysteria2 salamander obfs: %w", oerr)
		}
		pktConn = obfsConn
	} else if hy2Obfs != "" {
		_ = rawUDP.Close()
		return fmt.Errorf("init hysteria2: unsupported obfs type %q", s.spec.Hy2Obfs)
	}

	tp, err := transport.BuildTLSConfigWithALPN(s.cfg, s.spec.ServerName, []string{http3.NextProtoH3})
	if err != nil {
		_ = pktConn.Close()
		return fmt.Errorf("init hysteria2 TLS: %w", err)
	}
	tlsCfg := tp.Config().Clone()
	tlsCfg.MinVersion = tls.VersionTLS13
	tlsCfg.NextProtos = []string{http3.NextProtoH3}

	idleDur := time.Duration(s.cfg.ConnIdleSec) * time.Second
	if idleDur < 30*time.Second {
		idleDur = 120 * time.Second
	}

	qtr := &quic.Transport{Conn: pktConn}
	qln, err := qtr.Listen(tlsCfg, &quic.Config{
		EnableDatagrams:       true,
		MaxIncomingStreams:    1024,
		MaxIncomingUniStreams: 256,
		MaxIdleTimeout:        idleDur,
		KeepAlivePeriod:       15 * time.Second,
	})
	if err != nil {
		_ = qtr.Close()
		_ = pktConn.Close()
		tp.Close()
		return fmt.Errorf("listen hysteria2 quic %s: %w", addr, err)
	}
	s.udpConn = pktConn
	s.tlsProv = tp
	s.hy2Transport = qtr
	s.hy2Listener = qln

	s.wg.Add(1)
	go s.acceptHysteria2Loop(qln)

	logger.Infof("Inbound started: protocol=hysteria2 addr=%s/udp obfs=%s sni=%s",
		addr, emptyOrNone(s.spec.Hy2Obfs), s.spec.ServerName)
	return nil
}

func emptyOrNone(v string) string {
	if v == "" {
		return "none"
	}
	return v
}

func (s *Server) acceptHysteria2Loop(qln *quic.Listener) {
	defer s.wg.Done()
	for {
		qconn, err := qln.Accept(context.Background())
		if err != nil {
			// With a background context, quic Listener.Accept only fails once the listener or its
			// transport is closed (quic.ErrServerClosed or the transport close error): always terminal.
			if !s.closed.Load() {
				if errors.Is(err, quic.ErrServerClosed) {
					logger.Errorf("[node %d] hysteria2 listener closed unexpectedly; inbound no longer accepting connections", s.cfg.NodeID)
				} else {
					logger.Errorf("[node %d] hysteria2 accept loop stopped: %v; inbound no longer accepting connections", s.cfg.NodeID, err)
				}
			}
			return
		}
		s.connWg.Add(1)
		go func() {
			defer s.connWg.Done()
			s.handleHy2Conn(qconn)
		}()
	}
}

type hy2ConnState struct {
	srv          *Server
	qconn        *quic.Conn
	clientIP     netip.Addr
	authMu       sync.Mutex
	authFailures int // guarded by authMu; failed /auth attempts on this QUIC connection
	authed       atomic.Bool
	user         atomic.Pointer[stats.UserEntry]
	sessConnID   uint64
	udpOnce      sync.Once
	closed       bool // guarded by authMu; prevents ServeHTTP from acquiring after handleHy2Conn cleanup
}

const (
	hy2AuthLimiterShards = 64
	hy2AuthLimiterSets   = 8
	hy2AuthLimiterWays   = 8
)

var (
	hy2MaxConnAuthFailures = 3
	hy2MaxIPAuthFailures   = 20
	hy2AuthFailWindow      = 10 * time.Second
)

type hy2AuthFailSlot struct {
	srv       *Server
	bucket    [16]byte
	windowEnd int64 // UnixNano
	count     int
}

type hy2AuthFailShard struct {
	mu   sync.Mutex
	sets [hy2AuthLimiterSets][hy2AuthLimiterWays]hy2AuthFailSlot
}

// hy2AuthFailLimiter is a fixed-memory, 64-shard, 8-way set-associative rate limiter capping
// failed Hysteria2 /auth attempts per IPv4 (/32) or IPv6 (/64) subnet.
type hy2AuthFailLimiter struct {
	shards [hy2AuthLimiterShards]hy2AuthFailShard
}

var globalHy2AuthLimiter hy2AuthFailLimiter

func hy2CanonicalAuthBucket(ip netip.Addr) ([16]byte, bool) {
	var out [16]byte
	if !ip.IsValid() {
		return out, false
	}
	ip = ip.Unmap()
	if ip.Is4() {
		v4 := ip.As4()
		out[10] = 0xff
		out[11] = 0xff
		copy(out[12:16], v4[:])
		return out, true
	}
	v6 := ip.As16()
	copy(out[:8], v6[:8])
	return out, true
}

func hy2HashBucket(srv *Server, bucket [16]byte) uint64 {
	var h uint64 = 14695981039346656037
	for i := 0; i < len(bucket); i++ {
		h ^= uint64(bucket[i])
		h *= 1099511628211
	}
	if srv != nil {
		if srv.cfg != nil {
			h ^= uint64(srv.cfg.NodeID)
			h *= 1099511628211
		}
		if srv.spec != nil {
			h ^= uint64(srv.spec.ServerPort)
			h *= 1099511628211
		}
	}
	return splitMix64(h)
}

func (l *hy2AuthFailLimiter) isBlocked(srv *Server, ip netip.Addr, now time.Time) bool {
	bucket, ok := hy2CanonicalAuthBucket(ip)
	if !ok {
		return false
	}
	maxFail := hy2MaxIPAuthFailures
	if maxFail <= 0 {
		return false
	}
	h := hy2HashBucket(srv, bucket)
	shard := &l.shards[h&(hy2AuthLimiterShards-1)]
	setIdx := (h >> 6) & (hy2AuthLimiterSets - 1)
	nowNano := now.UnixNano()

	shard.mu.Lock()
	defer shard.mu.Unlock()
	ways := &shard.sets[setIdx]
	for i := 0; i < hy2AuthLimiterWays; i++ {
		sl := &ways[i]
		if sl.srv == srv && sl.bucket == bucket {
			if nowNano >= sl.windowEnd {
				*sl = hy2AuthFailSlot{}
				return false
			}
			return sl.count >= maxFail
		}
	}
	return false
}

func (l *hy2AuthFailLimiter) recordFailure(srv *Server, ip netip.Addr, now time.Time) bool {
	bucket, ok := hy2CanonicalAuthBucket(ip)
	if !ok {
		return false
	}
	maxFail := hy2MaxIPAuthFailures
	win := hy2AuthFailWindow
	if maxFail <= 0 || win <= 0 {
		return false
	}
	h := hy2HashBucket(srv, bucket)
	shard := &l.shards[h&(hy2AuthLimiterShards-1)]
	setIdx := (h >> 6) & (hy2AuthLimiterSets - 1)
	nowNano := now.UnixNano()
	expNano := nowNano + int64(win)

	shard.mu.Lock()
	defer shard.mu.Unlock()
	ways := &shard.sets[setIdx]
	for i := 0; i < hy2AuthLimiterWays; i++ {
		sl := &ways[i]
		if sl.srv == srv && sl.bucket == bucket {
			if nowNano >= sl.windowEnd {
				sl.windowEnd = expNano
				sl.count = 1
			} else {
				sl.count++
			}
			return sl.count >= maxFail
		}
	}
	victim := 0
	for i := 0; i < hy2AuthLimiterWays; i++ {
		sl := &ways[i]
		if sl.srv == nil || nowNano >= sl.windowEnd {
			victim = i
			break
		}
		if sl.windowEnd < ways[victim].windowEnd {
			victim = i
		}
	}
	ways[victim] = hy2AuthFailSlot{
		srv:       srv,
		bucket:    bucket,
		windowEnd: expNano,
		count:     1,
	}
	return 1 >= maxFail
}

func (h *hy2ConnState) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && strings.EqualFold(r.Host, "hysteria") && r.URL.Path == "/auth" {
		h.authMu.Lock()
		defer h.authMu.Unlock()

		if h.closed || (h.qconn != nil && h.qconn.Context().Err() != nil) {
			http.NotFound(w, r)
			return
		}

		now := time.Now()
		if globalHy2AuthLimiter.isBlocked(h.srv, h.clientIP, now) {
			h.closed = true
			http.NotFound(w, r)
			if h.qconn != nil {
				_ = h.qconn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeExcessiveLoad), "")
			}
			return
		}

		if cur := h.user.Load(); h.authed.Load() && cur != nil && !cur.IsDisabled() {
			h.writeAuthOK(w)
			return
		}

		// Release old mux session and reset authed before re-authenticating so a failed
		// re-auth never leaves authed==true with user==nil.
		h.authed.Store(false)
		if oldUser := h.user.Swap(nil); oldUser != nil {
			oldUser.ReleaseMuxSession(h.sessConnID)
			h.sessConnID = 0
		}

		cred := strings.TrimSpace(r.Header.Get("Hysteria-Auth"))
		idx := h.srv.userIdx.Load()
		var user *stats.UserEntry
		if idx != nil && cred != "" {
			user = idx.LookupPassword(cred)
		}
		if user == nil || user.IsDisabled() {
			h.authFailures++
			ipBlocked := globalHy2AuthLimiter.recordFailure(h.srv, h.clientIP, now)
			http.NotFound(w, r)
			if (hy2MaxConnAuthFailures > 0 && h.authFailures >= hy2MaxConnAuthFailures) || ipBlocked {
				h.closed = true
				if h.qconn != nil {
					_ = h.qconn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeRequestRejected), "")
				}
			}
			return
		}

		cid, err := user.AcquireMuxSession(h.clientIP, h.srv.tracker.IPTTLSeconds(), h.srv.tracker.RedisLimiter(), &hy2QuicCloser{qconn: h.qconn})
		if err != nil {
			http.NotFound(w, r)
			return
		}

		h.authFailures = 0
		h.user.Store(user)
		h.sessConnID = cid
		h.authed.Store(true)
		h.writeAuthOK(w)

		h.udpOnce.Do(func() {
			go h.serveDatagrams()
		})
		return
	}

	// Standard HTTP/3 masquerade response for unauthenticated active probers
	w.Header().Set("Server", "nginx")
	http.NotFound(w, r)
}

func (h *hy2ConnState) writeAuthOK(w http.ResponseWriter) {
	w.Header().Set("Hysteria-UDP", "true")
	if h.srv.spec.Hy2IgnoreClientBW || h.srv.spec.Hy2DownMbps <= 0 {
		w.Header().Set("Hysteria-CC-RX", "auto")
	} else {
		w.Header().Set("Hysteria-CC-RX", strconv.FormatUint(uint64(h.srv.spec.Hy2DownMbps)*125000, 10))
	}
	w.Header().Set("Hysteria-Padding", randomASCIIPadding(32, 96))
	w.WriteHeader(hy2StatusAuthOK)
}

func (s *Server) handleHy2Conn(qconn *quic.Conn) {
	srvCID := s.trackConn(&hy2QuicCloser{qconn: qconn})
	if srvCID == 0 {
		return
	}
	state := &hy2ConnState{
		srv:      s,
		qconn:    qconn,
		clientIP: relay.ExtractClientIP(qconn.RemoteAddr()),
	}
	defer func() {
		s.untrackConn(srvCID)
		_ = qconn.CloseWithError(0, "")
		state.authMu.Lock()
		state.closed = true
		state.authed.Store(false)
		u := state.user.Swap(nil)
		cid := state.sessConnID
		state.sessConnID = 0
		state.authMu.Unlock()
		if u != nil {
			u.ReleaseMuxSession(cid)
		}
	}()

	// IMPORTANT: EnableDatagrams MUST stay false on `http3.Server` (while true on `quic.Config`)!
	// Hysteria 2 exchanges raw RFC 9221 QUIC Datagrams directly on `qconn`, whereas `http3.Server.EnableDatagrams`
	// spawns an internal RFC 9297 HTTP/3 datagram reader that would consume raw QUIC datagrams.
	h3Srv := &http3.Server{
		Handler:           state,
		EnableDatagrams:   false,
		ReadHeaderTimeout: 10 * time.Second,
	}
	rawH3, err := h3Srv.NewRawServerConn(qconn)
	if err != nil {
		return
	}

	ctx := qconn.Context()

	// L5: Close unauthenticated connections after 30 seconds to prevent
	// idle QUIC connections with PING keeping them alive indefinitely.
	authTimer := time.AfterFunc(30*time.Second, func() {
		if !state.authed.Load() {
			_ = qconn.CloseWithError(0, "auth timeout")
		}
	})
	defer authTimer.Stop()

	go func() {
		for {
			uni, uerr := qconn.AcceptUniStream(ctx)
			if uerr != nil {
				return
			}
			go rawH3.HandleUnidirectionalStream(uni)
		}
	}()

	for {
		str, serr := qconn.AcceptStream(ctx)
		if serr != nil {
			return
		}
		if !state.authed.Load() {
			go rawH3.HandleRequestStream(str)
			continue
		}
		go state.handleTCPStream(str)
	}
}

func (h *hy2ConnState) handleTCPStream(qstr *quic.Stream) {
	sc := &hy2StreamConn{
		Stream:     qstr,
		localAddr:  h.qconn.LocalAddr(),
		remoteAddr: h.qconn.RemoteAddr(),
	}
	defer sc.Close()

	user := h.user.Load()
	if user == nil || user.IsDisabled() {
		return
	}
	if err := user.AcquireSubStream(); err != nil {
		return
	}
	defer user.ReleaseSubStream()

	_ = sc.SetReadDeadline(time.Now().Add(12 * time.Second))
	vr := quicvarint.NewReader(sc)
	ft, err := quicvarint.Read(vr)
	if err != nil || ft != hy2FrameTCPRequest {
		return
	}
	addrStr, err := readHy2TCPRequest(sc, vr)
	if err != nil {
		return
	}
	host, portStr, err := net.SplitHostPort(addrStr)
	if err != nil {
		_ = writeHy2TCPResponse(sc, false, "invalid target address")
		return
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		_ = writeHy2TCPResponse(sc, false, "invalid target port")
		return
	}
	destPort := uint16(portNum)
	_ = sc.SetReadDeadline(time.Time{})

	// Pre-check forbidden_ports (and domain-level ACL when domain_sniff cannot rewrite an IP literal)
	// before peeking so blocked targets receive clean Hysteria error status without a 50ms stall.
	aclEng := h.srv.aclEng.Load()
	if aclEng.IsPortForbidden(destPort) {
		_ = writeHy2TCPResponse(sc, false, "blocked by policy")
		return
	}
	_, hostIsIP := netip.ParseAddr(strings.Trim(host, "[]"))
	if hostIsIP != nil || !(h.srv.cfg.DomainSniff || h.srv.cfg.ForceDomainSniff) {
		preRoute := aclEng.DecideForNode(h.srv.cfg.NodeID, host, destPort, "", "")
		if preRoute.Action == acl.ActionBlock {
			_ = writeHy2TCPResponse(sc, false, "blocked by policy")
			return
		}
	}

	// Peek any 0-RTT initial payload (bounded 50ms wait so wait-for-response clients aren't delayed)
	// for SNI / HTTP / BitTorrent sniffing before dialing and reporting the real TCPResponse status.
	peeked, perr := h.srv.peekInitialPayloadWithTimeout(sc, 50*time.Millisecond)
	if perr != nil {
		return
	}

	sn := sniff.Inspect(peeked)
	effectiveHost := h.srv.resolveEffectiveHost(aclEng, host, sn.Domain)
	route := aclEng.DecideForNode(h.srv.cfg.NodeID, effectiveHost, destPort, sn.Domain, sn.Protocol)
	if route.Action == acl.ActionBlock {
		_ = writeHy2TCPResponse(sc, false, "blocked by policy")
		return
	}

	dialCtx, cancel := context.WithTimeout(h.qconn.Context(), 10*time.Second)
	remoteConn, err := relay.DialOutbound(dialCtx, effectiveHost, destPort, route, h.srv.dnsRes, 10*time.Second)
	cancel()
	if err != nil {
		// Never echo internal dial errors (resolver/outbound/route details) to the client.
		logger.Debugf("[node %d] hysteria2 dial %s failed: %v", h.srv.cfg.NodeID, net.JoinHostPort(effectiveHost, strconv.Itoa(int(destPort))), err)
		_ = writeHy2TCPResponse(sc, false, "connect failed")
		return
	}
	defer remoteConn.Close()

	// Report TCPResponse OK only after outbound dial succeeds so clients receive real dial errors.
	if err := writeHy2TCPResponse(sc, true, ""); err != nil {
		return
	}

	idleDur := time.Duration(h.srv.cfg.ConnIdleSec) * time.Second
	if idleDur < 15*time.Second {
		idleDur = 120 * time.Second
	}
	relay.PipeBidirectional(sc, remoteConn, peeked, user, h.srv.tracker.NodeLimiter, idleDur, false)
}

type hy2UDPKey struct {
	sessID   uint32
	routeKey string
}

type hy2UDPSess struct {
	udpConn   net.PacketConn
	user      *stats.UserEntry
	udpSlotID uint64
	lastSeen  atomic.Int64

	addrMu  sync.RWMutex
	addrMap map[netip.AddrPort]string // maps resolved remote ip:port -> original domain:port for Hy2 replies
}

func normalizeUDPAddrPort(addr net.Addr) (netip.AddrPort, bool) {
	ua, ok := addr.(*net.UDPAddr)
	if !ok || ua == nil || ua.IP == nil {
		return netip.AddrPort{}, false
	}
	ip, ok := netip.AddrFromSlice(ua.IP)
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(ua.Port)), true
}

func (s *hy2UDPSess) rememberDomain(dst *net.UDPAddr, origAddr string) {
	ap, ok := normalizeUDPAddrPort(dst)
	if !ok {
		return
	}
	s.addrMu.Lock()
	if s.addrMap == nil {
		s.addrMap = make(map[netip.AddrPort]string, 4)
	}
	if len(s.addrMap) >= 64 {
		if _, exists := s.addrMap[ap]; !exists {
			for k := range s.addrMap {
				delete(s.addrMap, k)
				break
			}
		}
	}
	s.addrMap[ap] = origAddr
	s.addrMu.Unlock()
}

func (s *hy2UDPSess) forgetDomain(dst *net.UDPAddr) {
	ap, ok := normalizeUDPAddrPort(dst)
	if !ok {
		return
	}
	s.addrMu.Lock()
	if s.addrMap != nil {
		delete(s.addrMap, ap)
	}
	s.addrMu.Unlock()
}

func (s *hy2UDPSess) replyAddrString(raddr net.Addr) string {
	if ap, ok := normalizeUDPAddrPort(raddr); ok {
		s.addrMu.RLock()
		orig := s.addrMap[ap]
		s.addrMu.RUnlock()
		if orig != "" {
			return orig
		}
	}
	return raddr.String()
}

type hy2FragAssembly struct {
	pktID   uint16
	count   uint8
	got     uint8
	addr    string
	parts   [][]byte
	bytes   int // sum of len(parts[i]) currently buffered
	created time.Time
}

const (
	// hy2FragMaxPending bounds in-flight reassemblies per QUIC connection.
	hy2FragMaxPending = 128
	// hy2FragMaxBytes bounds total buffered fragment payload per QUIC connection
	// (previously only the entry count was bounded: 128 x 255 x ~1.2 KiB ~= 40 MB).
	hy2FragMaxBytes = 2 << 20
	// hy2FragMaxPacket rejects reassemblies that can never be a valid UDP payload.
	hy2FragMaxPacket = 65535
	hy2FragTTL       = 5 * time.Second
)

// hy2FragReassembler reassembles fragmented Hysteria2 UDP messages under a per-connection
// entry and byte budget, evicting the OLDEST pending packets first when over budget.
// It is not goroutine-safe; callers serialise access.
type hy2FragReassembler struct {
	frags    map[uint64]*hy2FragAssembly
	total    int
	maxBytes int
	maxCount int
	ttl      time.Duration
}

func newHy2FragReassembler() *hy2FragReassembler {
	return &hy2FragReassembler{
		frags:    make(map[uint64]*hy2FragAssembly),
		maxBytes: hy2FragMaxBytes,
		maxCount: hy2FragMaxPending,
		ttl:      hy2FragTTL,
	}
}

func (r *hy2FragReassembler) remove(key uint64, fa *hy2FragAssembly) {
	if cur, ok := r.frags[key]; ok && cur == fa {
		delete(r.frags, key)
		r.total -= fa.bytes
	}
}

// evictOldest drops the oldest pending reassembly other than keep; returns false if none.
func (r *hy2FragReassembler) evictOldest(keep uint64) bool {
	var oldestKey uint64
	var oldest *hy2FragAssembly
	for k, fa := range r.frags {
		if k == keep {
			continue
		}
		if oldest == nil || fa.created.Before(oldest.created) {
			oldestKey, oldest = k, fa
		}
	}
	if oldest == nil {
		return false
	}
	r.remove(oldestKey, oldest)
	return true
}

func (r *hy2FragReassembler) expire(now time.Time) {
	for k, fa := range r.frags {
		if now.Sub(fa.created) > r.ttl {
			r.remove(k, fa)
		}
	}
}

// add buffers one fragment. When the packet is complete it returns the merged payload,
// the (last non-empty) address and done=true.
func (r *hy2FragReassembler) add(sessID uint32, pktID uint16, fragID, fragCnt uint8, addr string, payload []byte) (string, []byte, bool) {
	if fragCnt <= 1 || fragID >= fragCnt {
		return "", nil, false
	}
	now := time.Now()
	key := uint64(sessID)<<32 | uint64(pktID)
	fa, ok := r.frags[key]
	if ok && (fa.count != fragCnt || now.Sub(fa.created) > r.ttl) {
		r.remove(key, fa)
		ok = false
	}
	if !ok {
		if len(r.frags) >= r.maxCount {
			r.expire(now)
			for len(r.frags) >= r.maxCount && r.evictOldest(key) {
			}
		}
		fa = &hy2FragAssembly{
			pktID:   pktID,
			count:   fragCnt,
			addr:    addr,
			parts:   make([][]byte, fragCnt),
			created: now,
		}
		r.frags[key] = fa
	}
	if fa.parts[fragID] == nil {
		if fa.bytes+len(payload) > hy2FragMaxPacket {
			r.remove(key, fa)
			return "", nil, false
		}
		if r.total+len(payload) > r.maxBytes {
			r.expire(now)
			for r.total+len(payload) > r.maxBytes && r.evictOldest(key) {
			}
			if r.total+len(payload) > r.maxBytes {
				// Even alone this packet exceeds the budget: drop it.
				r.remove(key, fa)
				return "", nil, false
			}
		}
		cp := make([]byte, len(payload))
		copy(cp, payload)
		fa.parts[fragID] = cp
		fa.got++
		fa.bytes += len(cp)
		r.total += len(cp)
	}
	if addr != "" {
		fa.addr = addr
	}
	if fa.got < fa.count {
		return "", nil, false
	}
	merged := make([]byte, 0, fa.bytes)
	for _, p := range fa.parts {
		merged = append(merged, p...)
	}
	r.remove(key, fa)
	return fa.addr, merged, true
}

func (h *hy2ConnState) serveDatagrams() {
	idleDur := h.srv.udpIdleDur(10*time.Second, 60*time.Second)

	var mu sync.Mutex
	sessions := make(map[hy2UDPKey]*hy2UDPSess)
	frags := newHy2FragReassembler()
	var udpCache udpTargetCache
	var outPktID atomic.Uint32

	defer func() {
		mu.Lock()
		for _, us := range sessions {
			_ = us.udpConn.Close()
		}
		sessions = nil
		mu.Unlock()
	}()

	ctx := h.qconn.Context()
	for {
		dgram, err := h.qconn.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		// Load current user dynamically so re-authentication never leaves serveDatagrams
		// pinned to a stale or previously disabled UserEntry pointer.
		user := h.user.Load()
		if user == nil {
			continue
		}
		if user.IsDisabled() {
			_ = h.qconn.CloseWithError(0, "quota/account expired")
			return
		}
		if stop := func() bool {
			user.AcquireAsyncWork()
			defer user.ReleaseAsyncWork()

			sessID, pktID, fragID, fragCnt, addrStr, payload, perr := parseHy2UDPMessage(dgram)
			if perr != nil || fragCnt == 0 {
				return false
			}

			if fragCnt > 1 {
				if fragID >= fragCnt || fragCnt > 255 {
					return false
				}
				mu.Lock()
				mergedAddr, merged, done := frags.add(sessID, pktID, fragID, fragCnt, addrStr, payload)
				mu.Unlock()
				if !done {
					return false
				}
				addrStr = mergedAddr
				payload = merged
			}

			host, portStr, err := net.SplitHostPort(addrStr)
			if err != nil {
				return false
			}
			portNum, err := strconv.Atoi(portStr)
			if err != nil || portNum <= 0 || portNum > 65535 {
				return false
			}

			dstUDP, route, err := h.srv.resolveUDPTargetCached(ctx, &udpCache, host, uint16(portNum))
			if err != nil {
				return false
			}
			isIPv6 := dstUDP.IP.To4() == nil
			key := hy2UDPKey{sessID: sessID, routeKey: udpRouteKey(route, isIPv6)}
			_, isHostIP := netip.ParseAddr(strings.Trim(host, "[]"))

			mu.Lock()
			if sessions == nil {
				mu.Unlock()
				return true
			}
			us, exists := sessions[key]
			if exists && us.user != user {
				delete(sessions, key)
				_ = us.udpConn.Close()
				exists = false
				us = nil
			}
			if exists {
				us.lastSeen.Store(time.Now().UnixNano())
				mu.Unlock()
			} else {
				if len(sessions) >= 128 {
					mu.Unlock()
					return false
				}
				mu.Unlock()

				// Dial outbound UDP and acquire Redis-backed UDP slot OUTSIDE mu.
				dctx, dcancel := context.WithTimeout(ctx, 4*time.Second)
				uconn, lerr := relay.DialUDPForRoute(dctx, route, isIPv6, h.srv.dnsRes)
				dcancel()
				if lerr != nil {
					return false
				}
				slotID, serr := user.AcquireUDPSession(h.clientIP, h.srv.tracker.IPTTLSeconds(), h.srv.tracker.RedisLimiter(), uconn)
				if serr != nil {
					_ = uconn.Close()
					return false
				}

				mu.Lock()
				if sessions == nil {
					mu.Unlock()
					_ = uconn.Close()
					user.ReleaseUDPSession(slotID)
					return true
				}
				if existing, ok := sessions[key]; ok && existing.user == user {
					existing.lastSeen.Store(time.Now().UnixNano())
					us = existing
					mu.Unlock()
					_ = uconn.Close()
					user.ReleaseUDPSession(slotID)
				} else {
					if existing != nil {
						delete(sessions, key)
						_ = existing.udpConn.Close()
					}
					us = &hy2UDPSess{udpConn: uconn, user: user, udpSlotID: slotID}
					us.lastSeen.Store(time.Now().UnixNano())
					sessions[key] = us
					mu.Unlock()

					sess := us
					sess.user.AcquireAsyncWork()
					go func(k hy2UDPKey, sess *hy2UDPSess) {
						defer sess.user.ReleaseAsyncWork()
						defer func() {
							_ = sess.udpConn.Close()
							sess.user.ReleaseUDPSession(sess.udpSlotID)
							mu.Lock()
							if sessions != nil && sessions[k] == sess {
								delete(sessions, k)
							}
							mu.Unlock()
						}()

						for {
							if cur := h.user.Load(); cur != sess.user || sess.user.IsDisabled() {
								return
							}
							_ = sess.udpConn.SetReadDeadline(time.Now().Add(idleDur))
							rn, raddr, rbuf, bp, rerr := relay.ReadPacketZeroIdle(sess.udpConn)
							if rerr != nil {
								var ne net.Error
								if errors.As(rerr, &ne) && ne.Timeout() && time.Since(time.Unix(0, sess.lastSeen.Load())) < idleDur {
									continue
								}
								return
							}
							if raddr == nil {
								bufpool.Put(bp)
								continue
							}
							if cur := h.user.Load(); cur != sess.user || sess.user.IsDisabled() {
								bufpool.Put(bp)
								return
							}
							sess.lastSeen.Store(time.Now().UnixNano())
							if ul := sess.user.EffectiveLimiter(); ul != nil {
								ul.Wait(rn)
							}
							h.srv.tracker.NodeLimiter.Wait(rn)
							sess.user.AddDownload(int64(rn))

							srcStr := sess.replyAddrString(raddr)
							pid := uint16(outPktID.Add(1))
							sendHy2UDPDatagrams(h.qconn, k.sessID, pid, srcStr, rbuf[:rn])
							bufpool.Put(bp)
						}
					}(key, us)
				}
			}

			if isHostIP != nil {
				us.rememberDomain(dstUDP, addrStr)
			} else {
				us.forgetDomain(dstUDP)
			}
			if ul := user.EffectiveLimiter(); ul != nil {
				ul.Wait(len(payload))
			}
			h.srv.tracker.NodeLimiter.Wait(len(payload))
			user.AddUpload(int64(len(payload)))
			_, _ = us.udpConn.WriteTo(payload, dstUDP)
			return false
		}(); stop {
			return
		}
	}
}

func sendHy2UDPDatagrams(qconn *quic.Conn, sessID uint32, pktID uint16, addr string, data []byte) {
	maxFragPayload := 1100
	if len(data) <= maxFragPayload {
		frame := encodeHy2UDPMessage(sessID, pktID, 0, 1, addr, data)
		err := qconn.SendDatagram(frame)
		if err == nil {
			return
		}
		var tooLarge *quic.DatagramTooLargeError
		if !errors.As(err, &tooLarge) {
			return
		}
		overhead := 8 + 4 + len(addr)
		if int(tooLarge.MaxDatagramPayloadSize) <= overhead+64 {
			return
		}
		maxFragPayload = int(tooLarge.MaxDatagramPayloadSize) - overhead
	}
	fragCnt := (len(data) + maxFragPayload - 1) / maxFragPayload
	if fragCnt > 255 {
		return
	}
	for i := 0; i < fragCnt; i++ {
		start := i * maxFragPayload
		end := start + maxFragPayload
		if end > len(data) {
			end = len(data)
		}
		frame := encodeHy2UDPMessage(sessID, pktID, uint8(i), uint8(fragCnt), addr, data[start:end])
		var tooLarge *quic.DatagramTooLargeError
		if err := qconn.SendDatagram(frame); err != nil {
			if errors.As(err, &tooLarge) && i == 0 {
				overhead := 8 + 4 + len(addr)
				if nextMax := int(tooLarge.MaxDatagramPayloadSize) - overhead; nextMax >= 64 && nextMax < maxFragPayload {
					maxFragPayload = nextMax
					fragCnt = (len(data) + maxFragPayload - 1) / maxFragPayload
					if fragCnt <= 255 {
						i = -1
						continue
					}
				}
			}
			return
		}
	}
}

func encodeHy2UDPMessage(sessID uint32, pktID uint16, fragID, fragCnt uint8, addr string, data []byte) []byte {
	addrBytes := []byte(addr)
	hdrCap := 8 + 4 + len(addrBytes) + len(data)
	out := make([]byte, 8, hdrCap)
	binary.BigEndian.PutUint32(out[0:4], sessID)
	binary.BigEndian.PutUint16(out[4:6], pktID)
	out[6] = fragID
	out[7] = fragCnt
	out = quicvarint.Append(out, uint64(len(addrBytes)))
	out = append(out, addrBytes...)
	out = append(out, data...)
	return out
}

func parseHy2UDPMessage(msg []byte) (sessID uint32, pktID uint16, fragID, fragCnt uint8, addr string, data []byte, err error) {
	if len(msg) < 9 {
		return 0, 0, 0, 0, "", nil, io.ErrUnexpectedEOF
	}
	sessID = binary.BigEndian.Uint32(msg[0:4])
	pktID = binary.BigEndian.Uint16(msg[4:6])
	fragID = msg[6]
	fragCnt = msg[7]
	addrLen, n, err := quicvarint.Parse(msg[8:])
	if err != nil || addrLen == 0 || addrLen > hy2MaxAddrLen {
		return 0, 0, 0, 0, "", nil, errors.New("invalid hy2 udp addr len")
	}
	rest := msg[8+n:]
	if len(rest) < int(addrLen) {
		return 0, 0, 0, 0, "", nil, io.ErrUnexpectedEOF
	}
	addr = string(rest[:addrLen])
	data = rest[addrLen:]
	return sessID, pktID, fragID, fragCnt, addr, data, nil
}

func readHy2TCPRequest(r io.Reader, vr quicvarint.Reader) (string, error) {
	addrLen, err := quicvarint.Read(vr)
	if err != nil || addrLen == 0 || addrLen > hy2MaxAddrLen {
		return "", errors.New("invalid hy2 tcp address length")
	}
	addrBuf := make([]byte, addrLen)
	if _, err := io.ReadFull(r, addrBuf); err != nil {
		return "", err
	}
	padLen, err := quicvarint.Read(vr)
	if err != nil || padLen > hy2MaxPadLen {
		return "", errors.New("invalid hy2 tcp padding length")
	}
	if padLen > 0 {
		if _, err := io.CopyN(io.Discard, r, int64(padLen)); err != nil {
			return "", err
		}
	}
	return string(addrBuf), nil
}

func writeHy2TCPResponse(w io.Writer, ok bool, msg string) error {
	pad := randomASCIIPadding(16, 64)
	out := make([]byte, 0, 16+len(msg)+len(pad))
	if ok {
		out = append(out, 0x00)
	} else {
		out = append(out, 0x01)
	}
	out = quicvarint.Append(out, uint64(len(msg)))
	out = append(out, msg...)
	out = quicvarint.Append(out, uint64(len(pad)))
	out = append(out, pad...)
	_, err := w.Write(out)
	return err
}

func randomASCIIPadding(minLen, maxLen int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	span := maxLen - minLen
	if span <= 0 {
		span = 1
	}
	var rb [96]byte
	_, _ = rand.Read(rb[:])
	n := minLen + int(rb[0])%span
	if n > len(rb) {
		n = len(rb)
	}
	for i := 0; i < n; i++ {
		rb[i] = alphabet[int(rb[i])%len(alphabet)]
	}
	return string(rb[:n])
}

type hy2StreamConn struct {
	*quic.Stream
	localAddr  net.Addr
	remoteAddr net.Addr
}

func (c *hy2StreamConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *hy2StreamConn) RemoteAddr() net.Addr { return c.remoteAddr }
func (c *hy2StreamConn) CloseWrite() error    { return c.Stream.Close() }
func (c *hy2StreamConn) Close() error {
	c.Stream.CancelRead(0)
	return c.Stream.Close()
}

// salamanderPacketConn implements Hysteria 2 Salamander UDP obfuscation:
// wire packet = `[8-byte random salt][payload XOR BLAKE2b-256(psk || salt)]`.
type salamanderPacketConn struct {
	net.PacketConn
	psk []byte
}

func newSalamanderPacketConn(c net.PacketConn, psk []byte) (net.PacketConn, error) {
	if len(psk) < 4 {
		return nil, errors.New("salamander obfs password must be at least 4 bytes")
	}
	cp := append([]byte(nil), psk...)
	return &salamanderPacketConn{PacketConn: c, psk: cp}, nil
}

func (s *salamanderPacketConn) SetReadBuffer(bytes int) error {
	if uc, ok := s.PacketConn.(interface{ SetReadBuffer(int) error }); ok {
		return uc.SetReadBuffer(bytes)
	}
	return nil
}

func (s *salamanderPacketConn) SetWriteBuffer(bytes int) error {
	if uc, ok := s.PacketConn.(interface{ SetWriteBuffer(int) error }); ok {
		return uc.SetWriteBuffer(bytes)
	}
	return nil
}

func (s *salamanderPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	bp := bufpool.Get(bufpool.MaxUDPSize)
	raw := *bp
	defer bufpool.Put(bp)

	for {
		n, addr, err := s.PacketConn.ReadFrom(raw)
		if err != nil {
			return 0, nil, err
		}
		if n <= hy2SalamanderSalt {
			continue
		}
		key := s.deriveKey(raw[:hy2SalamanderSalt])
		payLen := n - hy2SalamanderSalt
		if payLen > len(p) {
			payLen = len(p)
		}
		src := raw[hy2SalamanderSalt : hy2SalamanderSalt+payLen]
		for i := 0; i < payLen; i++ {
			p[i] = src[i] ^ key[i&31]
		}
		return payLen, addr, nil
	}
}

func (s *salamanderPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	bp := bufpool.Get(hy2SalamanderSalt + len(p))
	out := (*bp)[:hy2SalamanderSalt+len(p)]
	defer bufpool.Put(bp)

	_, _ = rand.Read(out[:hy2SalamanderSalt])
	key := s.deriveKey(out[:hy2SalamanderSalt])
	for i := 0; i < len(p); i++ {
		out[hy2SalamanderSalt+i] = p[i] ^ key[i&31]
	}
	if _, err := s.PacketConn.WriteTo(out, addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *salamanderPacketConn) deriveKey(salt []byte) [32]byte {
	var stackBuf [128]byte
	var in []byte
	if len(s.psk)+hy2SalamanderSalt <= len(stackBuf) {
		in = stackBuf[:len(s.psk)+hy2SalamanderSalt]
	} else {
		in = make([]byte, len(s.psk)+hy2SalamanderSalt)
	}
	copy(in, s.psk)
	copy(in[len(s.psk):], salt[:hy2SalamanderSalt])
	return blake2b.Sum256(in)
}
