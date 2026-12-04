package protocol

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/bufpool"
	"github.com/xmg665/xoga/internal/relay"
	"github.com/xmg665/xoga/internal/sniff"
	"github.com/xmg665/xoga/internal/stats"
)

const (
	anytlsCmdWaste               byte = 0
	anytlsCmdSYN                 byte = 1
	anytlsCmdPSH                 byte = 2
	anytlsCmdFIN                 byte = 3
	anytlsCmdSettings            byte = 4
	anytlsCmdAlert               byte = 5
	anytlsCmdUpdatePaddingScheme byte = 6
	anytlsCmdSYNACK              byte = 7
	anytlsCmdHeartRequest        byte = 8
	anytlsCmdHeartResponse       byte = 9
	anytlsCmdServerSettings      byte = 10

	uotMagicV2     = "sp.v2.udp-over-tcp.arpa"
	uotMagicLegacy = "sp.udp-over-tcp.arpa"
)

// handleAnyTLS implements the official AnyTLS v1 & v2 multiplexed session protocol:
//  1. Auth: `[sha256(password) (32B) | padding0_len (2B BE) | padding0]`
//  2. Session framing: `[cmd (1B) | streamId (4B BE) | dataLen (2B BE) | data]`
//  3. Supports `v=2` `cmdServerSettings` + `cmdSYNACK`, dynamic `paddingScheme` updates,
//     concurrent TCP streams (`SocksAddr`), and `sing-box` `sp.v2.udp-over-tcp.arpa` UDP relay.
func (s *Server) handleAnyTLS(conn net.Conn) {
	br := bufio.NewReaderSize(conn, 4096)

	var authHdr [34]byte
	if _, err := io.ReadFull(br, authHdr[:]); err != nil {
		return
	}

	var passHash [32]byte
	copy(passHash[:], authHdr[0:32])
	pad0Len := int(binary.BigEndian.Uint16(authHdr[32:34]))

	idx := s.userIdx.Load()
	if idx == nil {
		return
	}
	user := idx.BySHA256[passHash]
	if user == nil || user.IsDisabled() {
		return
	}

	if pad0Len > 0 {
		if _, err := io.CopyN(io.Discard, br, int64(pad0Len)); err != nil {
			return
		}
	}
	_ = conn.SetDeadline(time.Time{})

	clientIP := relay.ExtractClientIP(conn.RemoteAddr())
	sessConnID, err := user.AcquireMuxSession(clientIP, s.tracker.IPTTLSeconds(), s.tracker.RedisLimiter(), conn)
	if err != nil {
		return
	}
	defer user.ReleaseMuxSession(sessConnID)

	sess := &anytlsSession{
		srv:         s,
		conn:        conn,
		user:        user,
		ctrlCh:      make(chan anytlsCtrlFrame, 64),
		doneCh:      make(chan struct{}),
		streams:     make(map[uint32]*anytlsStream),
		liveStreams: make(map[*anytlsStream]struct{}),
	}
	sess.lastActive.Store(time.Now().UnixNano())
	if scheme := strings.TrimSpace(s.spec.AnyTLSPaddingScheme); scheme != "" {
		sum := md5.Sum([]byte(scheme))
		sess.paddingScheme = []byte(scheme)
		sess.paddingMD5 = hex.EncodeToString(sum[:])
	}
	go sess.runCtrlWriter()
	defer sess.closeAllStreams()

	idleDur := s.connIdleDur(30*time.Second, 120*time.Second)

	var hdr [7]byte
	for {
		if user.IsDisabled() {
			return
		}
		if err := readFullActive(conn, br, hdr[:], idleDur, &sess.lastActive, user.IsDisabled); err != nil {
			return
		}
		cmd := hdr[0]
		streamID := binary.BigEndian.Uint32(hdr[1:5])
		dataLen := int(binary.BigEndian.Uint16(hdr[5:7]))

		switch cmd {
		case anytlsCmdWaste:
			if dataLen > 0 {
				if err := discardActive(conn, br, dataLen, idleDur, &sess.lastActive, user.IsDisabled); err != nil {
					return
				}
			}

		case anytlsCmdSettings:
			var data []byte
			if dataLen > 0 {
				data = make([]byte, dataLen)
				if err := readFullActive(conn, br, data, idleDur, &sess.lastActive, user.IsDisabled); err != nil {
					return
				}
			}
			sess.seenSettings.Store(true)
			var clientVer int
			var clientPadMD5 string
			for _, line := range strings.Split(string(data), "\n") {
				k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
				if !ok {
					continue
				}
				switch strings.TrimSpace(k) {
				case "v":
					clientVer, _ = strconv.Atoi(strings.TrimSpace(v))
				case "padding-md5":
					clientPadMD5 = strings.ToLower(strings.TrimSpace(v))
				}
			}
			// Send cmdServerSettings & cmdUpdatePaddingScheme synchronously before processing
			// subsequent cmdSYN frames so cmdServerSettings can never race behind cmdSYNACK.
			if clientVer >= 2 {
				sess.peerVersion.Store(int32(clientVer))
				if err := sess.writeFrame(anytlsCmdServerSettings, 0, []byte("v=2")); err != nil {
					return
				}
			}
			if len(sess.paddingScheme) > 0 && clientPadMD5 != sess.paddingMD5 {
				if err := sess.writeFrame(anytlsCmdUpdatePaddingScheme, 0, sess.paddingScheme); err != nil {
					return
				}
			}

		case anytlsCmdHeartRequest:
			if dataLen > 0 {
				if err := discardActive(conn, br, dataLen, idleDur, &sess.lastActive, user.IsDisabled); err != nil {
					return
				}
			}
			sess.enqueueCtrl(anytlsCmdHeartResponse, streamID, nil)

		case anytlsCmdHeartResponse:
			if dataLen > 0 {
				if err := discardActive(conn, br, dataLen, idleDur, &sess.lastActive, user.IsDisabled); err != nil {
					return
				}
			}

		case anytlsCmdSYN:
			if dataLen > 0 {
				if err := discardActive(conn, br, dataLen, idleDur, &sess.lastActive, user.IsDisabled); err != nil {
					return
				}
			}
			if !sess.seenSettings.Load() {
				// Write cmdAlert synchronously before closing the connection so it isn't dropped.
				_ = sess.writeFrame(anytlsCmdAlert, 0, []byte("cmdSettings required before cmdSYN"))
				return
			}
			st, oerr := sess.openStream(streamID)
			if st != nil {
				go sess.serveStream(st)
			} else {
				sess.rejectSYN(streamID, oerr)
			}

		case anytlsCmdPSH:
			if dataLen == 0 {
				continue
			}
			payload := make([]byte, dataLen)
			if err := readFullActive(conn, br, payload, idleDur, &sess.lastActive, user.IsDisabled); err != nil {
				return
			}
			if st := sess.getStream(streamID); st != nil {
				st.pushRx(payload)
			}

		case anytlsCmdFIN:
			if dataLen > 0 {
				if err := discardActive(conn, br, dataLen, idleDur, &sess.lastActive, user.IsDisabled); err != nil {
					return
				}
			}
			sess.finFromPeer(streamID)

		default:
			if dataLen > 0 {
				if err := discardActive(conn, br, dataLen, idleDur, &sess.lastActive, user.IsDisabled); err != nil {
					return
				}
			}
		}
	}
}

type anytlsCtrlFrame struct {
	cmd      byte
	streamID uint32
	data     []byte
}

type anytlsSession struct {
	srv           *Server
	conn          net.Conn
	user          *stats.UserEntry
	paddingScheme []byte
	paddingMD5    string

	seenSettings atomic.Bool
	peerVersion  atomic.Int32
	lastActive   atomic.Int64
	closed       atomic.Bool
	closeOnce    sync.Once

	ctrlCh chan anytlsCtrlFrame
	doneCh chan struct{}

	writeMu sync.Mutex

	streamsMu   sync.RWMutex
	streams     map[uint32]*anytlsStream
	liveStreams map[*anytlsStream]struct{}

	// Receive-side backpressure state (see anytlsStream.pushRx).
	rxBuffered atomic.Int64                 // bytes buffered across all streams, not yet Read
	rxDrainSeq atomic.Uint64                // bumped on every successful stream Read (progress)
	rxWaiter   atomic.Pointer[anytlsStream] // stream the session reader is blocked on, if any
}

// AnyTLS receive buffering limits.
const (
	anytlsStreamRxCap     = 256 << 10 // per-stream unread bytes before the session reader blocks
	anytlsSessionRxBudget = 8 << 20   // per-session unread bytes across all streams
	anytlsMaxStreams      = 1024
)

var (
	// anytlsRxStallTimeout: a blocked session reader kills the target stream if no stream of the
	// session drained any data for this long (wedged consumer), so the session cannot hang forever.
	anytlsRxStallTimeout = 30 * time.Second
	// anytlsRxPollInterval: how often a blocked session reader re-checks session/user state that
	// is not signalled through the stream condition variable.
	anytlsRxPollInterval = time.Second
	// anytlsStreamHandshakeTimeout bounds reading a stream's SOCKS address (and UoT v2 header).
	anytlsStreamHandshakeTimeout = 12 * time.Second
)

// wakeRxWaiter wakes the session reader if it is blocked in pushRx on a stream other than self.
// Must be called WITHOUT holding self.rxMu.
func (s *anytlsSession) wakeRxWaiter(self *anytlsStream) {
	if w := s.rxWaiter.Load(); w != nil && w != self {
		w.wakeRx()
	}
}

// markClosed flags the session closed, closes the conn and wakes a blocked session reader.
func (s *anytlsSession) markClosed() {
	s.closed.Store(true)
	_ = s.conn.Close()
	if w := s.rxWaiter.Load(); w != nil {
		w.wakeRx()
	}
}

func (s *anytlsSession) enqueueCtrl(cmd byte, streamID uint32, data []byte) {
	if s.closed.Load() {
		return
	}
	select {
	case s.ctrlCh <- anytlsCtrlFrame{cmd: cmd, streamID: streamID, data: data}:
	default:
		// Control queue saturated (stalled peer) -> close session cleanly rather than deadlocking reader!
		s.markClosed()
	}
}

func (s *anytlsSession) runCtrlWriter() {
	for {
		select {
		case <-s.doneCh:
			return
		case f := <-s.ctrlCh:
			if err := s.writeFrame(f.cmd, f.streamID, f.data); err != nil {
				return
			}
		}
	}
}

func (s *anytlsSession) writeFrame(cmd byte, streamID uint32, data []byte) error {
	if s.closed.Load() {
		return net.ErrClosed
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.closed.Load() {
		return net.ErrClosed
	}

	var hdr [7]byte
	hdr[0] = cmd
	binary.BigEndian.PutUint32(hdr[1:5], streamID)
	binary.BigEndian.PutUint16(hdr[5:7], uint16(len(data)))

	_ = s.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	var err error
	if len(data) == 0 {
		_, err = s.conn.Write(hdr[:])
	} else {
		bufs := net.Buffers{hdr[:], data}
		_, err = bufs.WriteTo(s.conn)
	}
	if err != nil {
		// Prevent subsequent stream writes from injecting headers into a partially-written frame!
		s.markClosed()
	} else {
		s.lastActive.Store(time.Now().UnixNano())
	}
	return err
}

func (s *anytlsSession) openStream(id uint32) (*anytlsStream, error) {
	s.streamsMu.Lock()
	defer s.streamsMu.Unlock()
	if s.closed.Load() {
		return nil, net.ErrClosed
	}
	if _, dup := s.streams[id]; dup {
		return nil, errAnyTLSDupStream
	}
	if len(s.streams) >= anytlsMaxStreams || len(s.liveStreams) >= anytlsMaxStreams {
		return nil, errAnyTLSTooManyStreams
	}
	st := newAnyTLSStream(s, id)
	s.streams[id] = st
	if s.liveStreams == nil {
		s.liveStreams = make(map[*anytlsStream]struct{})
	}
	s.liveStreams[st] = struct{}{}
	return st, nil
}

var (
	errAnyTLSDupStream      = errors.New("duplicate stream id")
	errAnyTLSTooManyStreams = errors.New("too many streams in session")
)

// rejectSYN tells the client a cmdSYN was refused so it does not wait for a stream that will
// never be served: v2 clients get cmdSYNACK carrying the error text, v1 clients get cmdFIN.
// Duplicate SYNs are intentionally ignored (as upstream sing-anytls does): any reply would be
// keyed by the same stream id and would tear down the live stream on the client.
func (s *anytlsSession) rejectSYN(id uint32, err error) {
	if err == nil || errors.Is(err, errAnyTLSDupStream) || errors.Is(err, net.ErrClosed) {
		return
	}
	if s.peerVersion.Load() >= 2 {
		s.enqueueCtrl(anytlsCmdSYNACK, id, []byte(err.Error()))
	} else {
		s.enqueueCtrl(anytlsCmdFIN, id, nil)
	}
}

func (s *anytlsSession) getStream(id uint32) *anytlsStream {
	s.streamsMu.RLock()
	st := s.streams[id]
	s.streamsMu.RUnlock()
	return st
}

func (s *anytlsSession) removeStream(st *anytlsStream) {
	s.streamsMu.Lock()
	if s.streams[st.id] == st {
		delete(s.streams, st.id)
	}
	delete(s.liveStreams, st)
	s.streamsMu.Unlock()
}

func (s *anytlsSession) finFromPeer(id uint32) {
	s.streamsMu.Lock()
	st := s.streams[id]
	delete(s.streams, id)
	s.streamsMu.Unlock()
	if st != nil {
		st.markPeerEOF()
	}
}

func (s *anytlsSession) closeAllStreams() {
	s.closed.Store(true)
	s.closeOnce.Do(func() {
		close(s.doneCh)
	})
	s.streamsMu.Lock()
	list := make([]*anytlsStream, 0, len(s.liveStreams)+len(s.streams))
	seen := make(map[*anytlsStream]struct{}, len(s.liveStreams)+len(s.streams))
	for st := range s.liveStreams {
		seen[st] = struct{}{}
		list = append(list, st)
	}
	for _, st := range s.streams {
		if _, ok := seen[st]; !ok {
			list = append(list, st)
		}
	}
	s.streams = make(map[uint32]*anytlsStream)
	s.liveStreams = make(map[*anytlsStream]struct{})
	s.streamsMu.Unlock()

	for _, st := range list {
		st.markPeerEOF()
	}
}

func (s *anytlsSession) serveStream(st *anytlsStream) {
	s.user.AcquireAsyncWork()
	defer s.user.ReleaseAsyncWork()
	defer st.Close()

	if err := s.user.AcquireSubStream(); err != nil {
		if s.peerVersion.Load() >= 2 {
			_ = s.writeFrame(anytlsCmdSYNACK, st.id, []byte(err.Error()))
		}
		return
	}
	defer s.user.ReleaseSubStream()

	_ = st.SetReadDeadline(time.Now().Add(anytlsStreamHandshakeTimeout))
	destHost, destPort, err := parseSOCKS5Addr(st)
	if err != nil {
		if s.peerVersion.Load() >= 2 {
			_ = s.writeFrame(anytlsCmdSYNACK, st.id, []byte("invalid destination address"))
		}
		return
	}

	if destHost == uotMagicV2 || destHost == uotMagicLegacy {
		// Keep the handshake read deadline armed: handleUoTStream clears it only after the
		// UoT v2 request header is parsed, so a silent client cannot pin the stream slot forever.
		if s.peerVersion.Load() >= 2 {
			_ = s.writeFrame(anytlsCmdSYNACK, st.id, nil)
		}
		s.handleUoTStream(st, destHost == uotMagicV2)
		return
	}
	_ = st.SetReadDeadline(time.Time{})

	// Pre-check forbidden_ports (and domain-level ACL when domain_sniff cannot rewrite an IP literal)
	// so blocked targets receive clean v2 SYNACK error immediately without blocking Fake-IP / GFW-poisoned SNI.
	aclEng := s.srv.aclEng.Load()
	if aclEng.IsPortForbidden(destPort) {
		if s.peerVersion.Load() >= 2 {
			_ = s.writeFrame(anytlsCmdSYNACK, st.id, []byte("blocked by audit policy"))
		}
		return
	}
	_, hostIsIP := netip.ParseAddr(strings.Trim(destHost, "[]"))
	if hostIsIP != nil || !(s.srv.cfg.DomainSniff || s.srv.cfg.ForceDomainSniff) {
		preRoute := aclEng.DecideForNode(s.srv.cfg.NodeID, destHost, destPort, "", "")
		if preRoute.Action == acl.ActionBlock {
			if s.peerVersion.Load() >= 2 {
				_ = s.writeFrame(anytlsCmdSYNACK, st.id, []byte("blocked by audit policy"))
			}
			return
		}
	}

	// Acknowledge stream (v=2) BEFORE peeking so AnyTLS v2 clients transmit their first payload
	// (TLS ClientHello / HTTP / BitTorrent), enabling full SNI unlock & BitTorrent blocking on both v1 and v2!
	if s.peerVersion.Load() >= 2 {
		if err := s.writeFrame(anytlsCmdSYNACK, st.id, nil); err != nil {
			return
		}
	}

	peeked, perr := s.srv.peekInitialPayload(st)
	if perr != nil {
		return
	}
	sn := sniff.Inspect(peeked)
	effectiveHost := s.srv.resolveEffectiveHost(aclEng, destHost, sn.Domain)
	route := aclEng.DecideForNode(s.srv.cfg.NodeID, effectiveHost, destPort, sn.Domain, sn.Protocol)
	if route.Action == acl.ActionBlock {
		return
	}

	dialCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	remoteConn, derr := relay.DialOutbound(dialCtx, effectiveHost, destPort, route, s.srv.dnsRes, 10*time.Second)
	cancel()
	if derr != nil {
		return
	}
	defer remoteConn.Close()

	idleDur := s.srv.connIdleDur(15*time.Second, 120*time.Second)
	relay.PipeBidirectional(st, remoteConn, peeked, s.user, s.srv.tracker.NodeLimiter, idleDur, false)
}

// handleUoTStream implements `sing-box` UDP-over-TCP v1 & v2 (`sp.v2.udp-over-tcp.arpa`) over an AnyTLS stream.
func (s *anytlsSession) handleUoTStream(st *anytlsStream, isV2 bool) {
	var isConnect bool
	var fixedHost string
	var fixedPort uint16

	if isV2 {
		// The caller left a handshake read deadline armed; it bounds this header read.
		var hdr [1]byte
		if _, err := io.ReadFull(st, hdr[:]); err != nil {
			return
		}
		isConnect = hdr[0] != 0
		var err error
		fixedHost, fixedPort, err = parseSOCKS5Addr(st)
		if err != nil {
			return
		}
	}
	// Header parsed: the per-packet loop below manages its own idle deadlines.
	_ = st.SetReadDeadline(time.Time{})

	idleDur := s.srv.udpIdleDur(10*time.Second, 60*time.Second)

	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())

	var writeMu sync.Mutex
	writeFrameToStream := func(b []byte) error {
		writeMu.Lock()
		_, err := st.Write(b)
		writeMu.Unlock()
		return err
	}

	var sockMu sync.Mutex
	sockets := make(map[string]net.PacketConn)
	streamClosed := false
	var wg sync.WaitGroup

	closeAllSockets := func() {
		sockMu.Lock()
		streamClosed = true
		for _, pc := range sockets {
			_ = pc.Close()
		}
		sockets = nil
		sockMu.Unlock()
	}

	var fixedUDPAddr *net.UDPAddr
	var fixedUDPConn net.PacketConn

	startReader := func(key string, pc net.PacketConn) {
		var directConnectUDP *net.UDPConn
		var wantSrc netip.AddrPort
		if isConnect && fixedUDPAddr != nil {
			if uc, ok := pc.(*net.UDPConn); ok {
				directConnectUDP = uc
				wantSrc = fixedUDPAddr.AddrPort()
			}
		}
		wg.Add(1)
		go func() {
			defer func() {
				_ = pc.Close()
				sockMu.Lock()
				remaining := 0
				if sockets != nil && sockets[key] == pc {
					delete(sockets, key)
					remaining = len(sockets)
				}
				wasClosed := streamClosed
				sockMu.Unlock()
				if !wasClosed && remaining == 0 {
					_ = st.Close()
				}
				wg.Done()
			}()
			bp := bufpool.Get(bufpool.MaxUDPSize)
			buf := *bp
			defer bufpool.Put(bp)

			nextWait := idleDur
			arm := true
			for {
				if s.user.IsDisabled() {
					_ = st.Close()
					return
				}
				if arm {
					_ = pc.SetReadDeadline(time.Now().Add(nextWait))
				}
				arm = true
				var (
					n     int
					raddr net.Addr
					rerr  error
				)
				if directConnectUDP != nil {
					var src netip.AddrPort
					n, src, rerr = directConnectUDP.ReadFromUDPAddrPort(buf)
					if rerr == nil && !vlessUDPSourceMatches(src, wantSrc) {
						// Drop off-path/spoofed packets without refreshing deadlines or billing download bytes.
						arm = false
						continue
					}
				} else {
					n, raddr, rerr = pc.ReadFrom(buf)
				}
				if rerr != nil {
					var ne net.Error
					if errors.As(rerr, &ne) && ne.Timeout() {
						if rem, ok := remainingIdleWait(&lastActive, idleDur); ok {
							nextWait = rem
							continue
						}
					}
					return
				}
				nextWait = idleDur
				var ua *net.UDPAddr
				if directConnectUDP == nil {
					var ok bool
					ua, ok = raddr.(*net.UDPAddr)
					if !ok || ua == nil || ua.IP == nil {
						continue
					}
				}
				lastActive.Store(time.Now().UnixNano())
				if ul := s.user.EffectiveLimiter(); ul != nil {
					ul.Wait(n)
				}
				s.srv.tracker.NodeLimiter.Wait(n)
				s.user.AddDownload(int64(n))

				var frame bytes.Buffer
				if !isConnect && !writeUoTAddr(&frame, ua) {
					continue
				}
				var l2 [2]byte
				binary.BigEndian.PutUint16(l2[:], uint16(n))
				frame.Write(l2[:])
				frame.Write(buf[:n])
				if werr := writeFrameToStream(frame.Bytes()); werr != nil {
					_ = st.Close()
					return
				}
			}
		}()
	}

	getOrDialSocket := func(ctx context.Context, route acl.OutboundTarget, isIPv6 bool) (net.PacketConn, error) {
		key := udpRouteKey(route, isIPv6)
		sockMu.Lock()
		if streamClosed || sockets == nil {
			sockMu.Unlock()
			return nil, net.ErrClosed
		}
		if pc, ok := sockets[key]; ok {
			sockMu.Unlock()
			return pc, nil
		}
		if len(sockets) >= 8 {
			sockMu.Unlock()
			return nil, errors.New("too many UDP route sockets in UoT stream")
		}
		sockMu.Unlock()

		// Dial outside sockMu so slow SOCKS5 UDP ASSOCIATE never blocks sibling goroutines.
		if ctx == nil {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
		}
		newPC, err := relay.DialUDPForRoute(ctx, route, isIPv6, s.srv.dnsRes)
		if err != nil {
			return nil, err
		}

		sockMu.Lock()
		if streamClosed || sockets == nil {
			sockMu.Unlock()
			_ = newPC.Close()
			return nil, net.ErrClosed
		}
		if existing, ok := sockets[key]; ok {
			sockMu.Unlock()
			_ = newPC.Close()
			return existing, nil
		}
		sockets[key] = newPC
		startReader(key, newPC)
		sockMu.Unlock()
		return newPC, nil
	}

	// For connected UoT v2 mode, resolve & dial ONCE up front using the target's route and IP family.
	if isConnect {
		if fixedHost == "" {
			return
		}
		var initRoute acl.OutboundTarget
		if aclEng := s.srv.aclEng.Load(); aclEng != nil {
			initRoute = aclEng.DecideForNode(s.srv.cfg.NodeID, fixedHost, fixedPort, "", "")
		}
		if initRoute.Action == acl.ActionBlock {
			return
		}
		dctx, dcancel := context.WithTimeout(context.Background(), 5*time.Second)
		initDst, rerr := relay.ResolveUDPTargetForRoute(dctx, fixedHost, fixedPort, initRoute, s.srv.dnsRes)
		if rerr != nil {
			dcancel()
			return
		}
		fixedUDPAddr = initDst
		conn, derr := getOrDialSocket(dctx, initRoute, initDst.IP.To4() == nil)
		dcancel()
		if derr != nil {
			return
		}
		fixedUDPConn = conn
	}

	bp := bufpool.Get(bufpool.MaxUDPSize)
	inBuf := *bp
	defer bufpool.Put(bp)

	var udpCache udpTargetCache
	nextWait := idleDur
	for {
		if s.user.IsDisabled() {
			break
		}
		_ = st.SetReadDeadline(time.Now().Add(nextWait))
		host, port := fixedHost, fixedPort
		var l2 [2]byte
		if !isConnect {
			// Read the first byte (address family) separately so we only retry on timeout
			// when 0 bytes of the frame were consumed; any mid-frame timeout breaks cleanly.
			var af [1]byte
			rn, rerr := st.Read(af[:])
			if rn == 0 {
				if errors.Is(rerr, context.DeadlineExceeded) {
					if rem, ok := remainingIdleWait(&lastActive, idleDur); ok {
						nextWait = rem
						continue
					}
				}
				break
			}
			nextWait = idleDur
			_ = st.SetReadDeadline(time.Now().Add(idleDur))
			var aerr error
			host, port, aerr = readUoTAddrWithAF(st, af[0])
			if aerr != nil {
				break
			}
			if _, err := io.ReadFull(st, l2[:]); err != nil {
				break
			}
		} else {
			rn, rerr := st.Read(l2[:1])
			if rn == 0 {
				if errors.Is(rerr, context.DeadlineExceeded) {
					if rem, ok := remainingIdleWait(&lastActive, idleDur); ok {
						nextWait = rem
						continue
					}
				}
				break
			}
			nextWait = idleDur
			_ = st.SetReadDeadline(time.Now().Add(idleDur))
			if _, err := io.ReadFull(st, l2[1:]); err != nil {
				break
			}
		}
		pktLen := int(binary.BigEndian.Uint16(l2[:]))
		if pktLen > len(inBuf) {
			break
		}
		if pktLen > 0 {
			if _, err := io.ReadFull(st, inBuf[:pktLen]); err != nil {
				break
			}
		}
		lastActive.Store(time.Now().UnixNano())

		var (
			dstAddr *net.UDPAddr
			udpConn net.PacketConn
		)
		if isConnect {
			dstAddr = fixedUDPAddr
			udpConn = fixedUDPConn
		} else {
			var route acl.OutboundTarget
			var err error
			dstAddr, route, err = s.srv.resolveUDPTargetCached(context.Background(), &udpCache, host, port)
			if err != nil {
				continue
			}
			udpConn, err = getOrDialSocket(nil, route, dstAddr.IP.To4() == nil)
			if err != nil {
				continue
			}
		}

		if ul := s.user.EffectiveLimiter(); ul != nil {
			ul.Wait(pktLen)
		}
		s.srv.tracker.NodeLimiter.Wait(pktLen)
		s.user.AddUpload(int64(pktLen))
		_, _ = udpConn.WriteTo(inBuf[:pktLen], dstAddr)
	}

	closeAllSockets()
	wg.Wait()
}

func readUoTAddr(r io.Reader) (string, uint16, error) {
	var af [1]byte
	if _, err := io.ReadFull(r, af[:]); err != nil {
		return "", 0, err
	}
	return readUoTAddrWithAF(r, af[0])
}

func readUoTAddrWithAF(r io.Reader, af byte) (string, uint16, error) {
	var host string
	switch af {
	case 0x00: // IPv4
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case 0x01: // IPv6
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case 0x02: // FQDN
		var dl [1]byte
		if _, err := io.ReadFull(r, dl[:]); err != nil {
			return "", 0, err
		}
		d := make([]byte, int(dl[0]))
		if _, err := io.ReadFull(r, d); err != nil {
			return "", 0, err
		}
		host = string(d)
	default:
		return "", 0, errors.New("invalid uot address family")
	}
	var pb [2]byte
	if _, err := io.ReadFull(r, pb[:]); err != nil {
		return "", 0, err
	}
	return host, binary.BigEndian.Uint16(pb[:]), nil
}

func writeUoTAddr(w *bytes.Buffer, ua *net.UDPAddr) bool {
	if ua == nil || ua.IP == nil {
		return false
	}
	if ip4 := ua.IP.To4(); ip4 != nil {
		w.WriteByte(0x00)
		w.Write(ip4)
	} else if ip16 := ua.IP.To16(); ip16 != nil {
		w.WriteByte(0x01)
		w.Write(ip16)
	} else {
		return false
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(ua.Port))
	w.Write(pb[:])
	return true
}

type anytlsStream struct {
	sess       *anytlsSession
	id         uint32
	needSYNACK atomic.Bool

	rxMu       sync.Mutex
	rxCond     *sync.Cond
	rxBuf      bytes.Buffer
	rxDrainSeq atomic.Uint64
	peerEOF    bool
	localClose bool
	readTimer  *time.Timer
	timerGen   uint64 // generation counter to invalidate stale AfterFunc callbacks
	timedOut   bool

	finOnce sync.Once
}

func newAnyTLSStream(sess *anytlsSession, id uint32) *anytlsStream {
	st := &anytlsStream{
		sess: sess,
		id:   id,
	}
	st.rxCond = sync.NewCond(&st.rxMu)
	return st
}

func (s *anytlsStream) pushRx(data []byte) {
	if len(data) == 0 {
		return
	}
	sess := s.sess
	n := len(data)

	s.rxMu.Lock()
	if s.localClose || s.peerEOF {
		// Closed locally (or already finished): drop rather than block the session reader.
		s.rxMu.Unlock()
		return
	}
	if s.rxFitsLocked(n) {
		s.appendRxLocked(data)
		s.rxMu.Unlock()
		return
	}
	s.rxMu.Unlock()

	// Slow path: backpressure. Block the session reader (which stops reading the TLS conn, so
	// TCP flow control throttles the client) until this stream drains, matching sing-anytls.
	// Other streams of the session stall meanwhile. The wait is bounded by:
	//   - local Close / peer FIN / session close (all broadcast rxCond or are polled),
	//   - user disable (polled),
	//   - anytlsRxStallTimeout without ANY drain progress on the session -> kill this stream.
	sess.rxWaiter.Store(s)
	defer sess.rxWaiter.CompareAndSwap(s, nil)

	lastSeq := s.rxDrainSeq.Load()
	stallDeadline := time.Now().Add(anytlsRxStallTimeout)

	s.rxMu.Lock()
	var poke *time.Timer
	pokeStopped := false
	poke = time.AfterFunc(anytlsRxPollInterval, func() {
		s.rxMu.Lock()
		if !pokeStopped {
			s.rxCond.Broadcast()
			poke.Reset(anytlsRxPollInterval)
		}
		s.rxMu.Unlock()
	})
	killSelf := false
	killedByEvict := false
	for {
		if s.localClose || s.peerEOF || sess.closed.Load() || sess.user.IsDisabled() {
			break // drop
		}
		if s.rxFitsLocked(n) {
			s.appendRxLocked(data)
			break
		}
		now := time.Now()
		overStreamCap := s.rxBuf.Len()+n > anytlsStreamRxCap
		if seq := s.rxDrainSeq.Load(); seq != lastSeq {
			lastSeq = seq
			if overStreamCap {
				stallDeadline = now.Add(anytlsRxStallTimeout)
			}
		}
		if !now.Before(stallDeadline) {
			if overStreamCap {
				killSelf = true
				break
			}
			// Session budget exceeded while this stream fits within its per-stream cap:
			// release s.rxMu before scanning sibling streams to avoid lock-order cycles,
			// then abort the stream(s) holding the largest rxBuf until budget is freed.
			s.rxMu.Unlock()
			killedTarget := sess.evictLargestStreamsFor(s, n)
			s.rxMu.Lock()
			if killedTarget {
				killedByEvict = true
				break
			}
			stallDeadline = time.Now().Add(anytlsRxStallTimeout)
			continue
		}
		s.rxCond.Wait()
	}
	pokeStopped = true
	poke.Stop()
	s.rxMu.Unlock()
	if killSelf && !killedByEvict {
		s.abortOnStall()
	}
}

func (s *anytlsStream) abortOnStall() int64 {
	s.rxMu.Lock()
	hadPeerEOF := s.peerEOF
	freed := int64(s.rxBuf.Len())
	s.peerEOF = true
	s.localClose = true
	if s.readTimer != nil {
		s.readTimer.Stop()
	}
	s.resetRxLocked()
	s.rxCond.Broadcast()
	s.rxMu.Unlock()

	s.sess.removeStream(s)
	s.finOnce.Do(func() {
		if !hadPeerEOF && !s.sess.closed.Load() {
			s.sess.enqueueCtrl(anytlsCmdFIN, s.id, nil)
		}
	})
	s.sess.wakeRxWaiter(s)
	return freed
}

func (s *anytlsSession) evictLargestStreamsFor(target *anytlsStream, need int) (killedTarget bool) {
	if used := s.rxBuffered.Load(); used == 0 || used+int64(need) <= anytlsSessionRxBudget {
		return false
	}
	s.streamsMu.RLock()
	list := make([]*anytlsStream, 0, len(s.liveStreams))
	for st := range s.liveStreams {
		list = append(list, st)
	}
	s.streamsMu.RUnlock()

	type cand struct {
		st  *anytlsStream
		buf int
	}
	cands := make([]cand, 0, len(list))
	targetBuf := 0
	targetSeen := false
	targetClosed := false
	for _, st := range list {
		st.rxMu.Lock()
		closed := st.localClose
		peerEOF := st.peerEOF
		l := st.rxBuf.Len()
		st.rxMu.Unlock()
		if st == target {
			targetSeen = true
			targetBuf = l
			targetClosed = closed || peerEOF
		}
		if !closed && l > 0 {
			cands = append(cands, cand{st: st, buf: l})
		}
	}
	if !targetSeen {
		target.rxMu.Lock()
		targetClosed = target.localClose || target.peerEOF
		targetBuf = target.rxBuf.Len()
		target.rxMu.Unlock()
	}
	if targetClosed {
		return false
	}
	if targetBuf+need > anytlsStreamRxCap {
		target.abortOnStall()
		return true
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].buf != cands[j].buf {
			return cands[i].buf > cands[j].buf
		}
		if (cands[i].st == target) != (cands[j].st == target) {
			return cands[j].st == target
		}
		return cands[i].st.id < cands[j].st.id
	})
	if len(cands) == 0 || cands[0].st == target {
		if used := s.rxBuffered.Load(); used == 0 || used+int64(need) <= anytlsSessionRxBudget {
			return false
		}
		target.abortOnStall()
		return true
	}
	for _, c := range cands {
		if used := s.rxBuffered.Load(); used == 0 || used+int64(need) <= anytlsSessionRxBudget {
			return false
		}
		if c.st == target {
			target.abortOnStall()
			return true
		}
		c.st.abortOnStall()
	}
	if used := s.rxBuffered.Load(); used == 0 || used+int64(need) <= anytlsSessionRxBudget {
		return false
	}
	target.abortOnStall()
	return true
}

// rxFitsLocked reports whether n more bytes may be buffered without exceeding the per-stream cap
// or the per-session budget. A frame is always admitted into an empty session so a single frame
// can never deadlock. Caller holds rxMu.
func (s *anytlsStream) rxFitsLocked(n int) bool {
	if s.rxBuf.Len()+n > anytlsStreamRxCap {
		return false
	}
	used := s.sess.rxBuffered.Load()
	return used == 0 || used+int64(n) <= anytlsSessionRxBudget
}

func (s *anytlsStream) appendRxLocked(data []byte) {
	_, _ = s.rxBuf.Write(data)
	s.sess.rxBuffered.Add(int64(len(data)))
	s.rxCond.Broadcast()
}

// resetRxLocked discards buffered data and returns it to the session budget. Caller holds rxMu.
func (s *anytlsStream) resetRxLocked() {
	if l := s.rxBuf.Len(); l > 0 {
		s.sess.rxBuffered.Add(-int64(l))
	}
	s.rxBuf = bytes.Buffer{}
}

// wakeRx wakes any goroutine waiting on this stream's rxCond (e.g. a blocked pushRx).
func (s *anytlsStream) wakeRx() {
	s.rxMu.Lock()
	s.rxCond.Broadcast()
	s.rxMu.Unlock()
}

func (s *anytlsStream) markPeerEOF() {
	s.rxMu.Lock()
	s.peerEOF = true
	s.rxCond.Broadcast()
	s.rxMu.Unlock()
}

func (s *anytlsStream) Read(p []byte) (int, error) {
	s.rxMu.Lock()
	for s.rxBuf.Len() == 0 {
		if s.localClose {
			s.rxMu.Unlock()
			return 0, net.ErrClosed
		}
		if s.peerEOF {
			s.rxMu.Unlock()
			return 0, io.EOF
		}
		if s.timedOut {
			s.rxMu.Unlock()
			return 0, context.DeadlineExceeded
		}
		s.rxCond.Wait()
	}
	n, err := s.rxBuf.Read(p)
	if n > 0 {
		s.sess.rxBuffered.Add(-int64(n))
		s.rxDrainSeq.Add(1)
		s.sess.rxDrainSeq.Add(1)
		s.rxCond.Broadcast() // wake a pushRx blocked on this stream's cap
	}
	if s.rxBuf.Len() == 0 && s.rxBuf.Cap() > 16384 {
		s.rxBuf = bytes.Buffer{}
	}
	s.rxMu.Unlock()
	if n > 0 {
		s.sess.wakeRxWaiter(s)
	}
	return n, err
}

func (s *anytlsStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	total := 0
	const maxChunk = 32768
	for len(p) > 0 {
		part := p
		if len(part) > maxChunk {
			part = p[:maxChunk]
		}
		p = p[len(part):]
		if err := s.sess.writeFrame(anytlsCmdPSH, s.id, part); err != nil {
			return total, err
		}
		total += len(part)
	}
	return total, nil
}

// sendFINOnce transmits `anytlsCmdFIN` when closing locally if peer has not already sent `cmdFIN`.
// Note: `anytlsStream` intentionally does NOT implement `CloseWrite()` because per AnyTLS spec,
// `cmdFIN` is a non-echoed full close (implementing `CloseWrite()` caused 15s-300s hangs on server EOF).
func (s *anytlsStream) sendFINOnce() {
	s.finOnce.Do(func() {
		s.rxMu.Lock()
		gotPeerFIN := s.peerEOF
		s.rxMu.Unlock()
		if !gotPeerFIN && !s.sess.closed.Load() {
			s.sess.enqueueCtrl(anytlsCmdFIN, s.id, nil)
		}
	})
}

func (s *anytlsStream) Close() error {
	s.sendFINOnce()
	s.sess.removeStream(s)
	s.rxMu.Lock()
	s.localClose = true
	if s.readTimer != nil {
		s.readTimer.Stop()
	}
	s.resetRxLocked()
	s.rxCond.Broadcast()
	s.rxMu.Unlock()
	// Freed session budget may unblock a pushRx waiting on another stream.
	s.sess.wakeRxWaiter(s)
	return nil
}

func (s *anytlsStream) LocalAddr() net.Addr  { return s.sess.conn.LocalAddr() }
func (s *anytlsStream) RemoteAddr() net.Addr { return s.sess.conn.RemoteAddr() }

func (s *anytlsStream) SetDeadline(t time.Time) error {
	return s.SetReadDeadline(t)
}

func (s *anytlsStream) SetReadDeadline(t time.Time) error {
	s.rxMu.Lock()
	defer s.rxMu.Unlock()
	if s.readTimer != nil {
		s.readTimer.Stop()
		s.readTimer = nil
	}
	s.timerGen++ // invalidate any in-flight AfterFunc callback
	s.timedOut = false
	if t.IsZero() {
		return nil
	}
	dur := time.Until(t)
	if dur <= 0 {
		s.timedOut = true
		s.rxCond.Broadcast()
		return nil
	}
	gen := s.timerGen
	s.readTimer = time.AfterFunc(dur, func() {
		s.rxMu.Lock()
		if s.timerGen == gen { // only fire if no newer SetReadDeadline has been called
			s.timedOut = true
			s.rxCond.Broadcast()
		}
		s.rxMu.Unlock()
	})
	return nil
}

func (s *anytlsStream) SetWriteDeadline(_ time.Time) error { return nil }
