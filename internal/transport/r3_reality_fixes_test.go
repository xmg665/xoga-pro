package transport

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/reality"
)

// realityTestClientRand intercepts the 2nd 32-byte read inside reality.Client's makeClientHello
// (`hello.sessionId`) so our wire wrapper can seal REALITY metadata into both the wire record and
// `hello.sessionId` in memory before ServerHello transcript hashing runs.
type realityTestClientRand struct {
	mu             sync.Mutex
	reads32        int
	sessionIDSlice []byte
}

func (r *realityTestClientRand) Read(b []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(b) == 32 {
		r.reads32++
		if r.reads32 == 2 {
			clear(b)
			r.sessionIDSlice = b
			return 32, nil
		}
	}
	return rand.Read(b)
}

type realityClientAuthConn struct {
	net.Conn
	serverPriv    *ecdh.PrivateKey
	shortID       [8]byte
	clientRand    *realityTestClientRand
	wroteHello    bool
	sawPSKModeDHE atomic.Bool
}

func (c *realityClientAuthConn) Write(p []byte) (int, error) {
	if c.wroteHello {
		return c.Conn.Write(p)
	}
	c.wroteHello = true

	if len(p) < 5+40 || p[0] != 22 || p[5] != 1 {
		return 0, errors.New("expected TLS ClientHello record on first write")
	}
	recLen := int(binary.BigEndian.Uint16(p[3:5]))
	if 5+recLen > len(p) {
		return 0, errors.New("truncated TLS ClientHello record")
	}

	rawHello := bytes.Clone(p[5 : 5+recLen])
	if int(rawHello[38]) != 32 {
		return 0, errors.New("expected 32-byte legacy_session_id in TLS 1.3 ClientHello")
	}
	clear(rawHello[39:71])

	peerPubBytes, hasPSKModeDHE, err := extractClientHelloRealityFields(rawHello)
	if err != nil {
		return 0, err
	}
	if hasPSKModeDHE {
		c.sawPSKModeDHE.Store(true)
	}

	peerPub, err := ecdh.X25519().NewPublicKey(peerPubBytes)
	if err != nil {
		return 0, err
	}
	shared, err := c.serverPriv.ECDH(peerPub)
	if err != nil {
		return 0, err
	}
	authKey, err := hkdf.Key(sha256.New, shared, rawHello[6:26], "REALITY", 32)
	if err != nil {
		return 0, err
	}
	block, err := aes.NewCipher(authKey)
	if err != nil {
		return 0, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return 0, err
	}

	var plain [16]byte
	plain[0], plain[1], plain[2] = 1, 8, 24
	binary.BigEndian.PutUint32(plain[4:8], uint32(time.Now().Unix()))
	copy(plain[8:16], c.shortID[:])

	ciphertext := aead.Seal(nil, rawHello[26:38], plain[:], rawHello)
	c.clientRand.mu.Lock()
	if len(c.clientRand.sessionIDSlice) == 32 {
		copy(c.clientRand.sessionIDSlice, ciphertext)
	}
	c.clientRand.mu.Unlock()

	out := bytes.Clone(p)
	copy(out[5+39:5+71], ciphertext)
	if _, err := c.Conn.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

func extractClientHelloRealityFields(rawHello []byte) (peerX25519 []byte, hasPSKModeDHE bool, err error) {
	pos := 39 + int(rawHello[38])
	if pos+2 > len(rawHello) {
		return nil, false, errors.New("short ClientHello before cipher_suites")
	}
	csLen := int(binary.BigEndian.Uint16(rawHello[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(rawHello) {
		return nil, false, errors.New("short ClientHello before compression_methods")
	}
	compLen := int(rawHello[pos])
	pos += 1 + compLen
	if pos+2 > len(rawHello) {
		return nil, false, errors.New("short ClientHello before extensions")
	}
	extTotal := int(binary.BigEndian.Uint16(rawHello[pos : pos+2]))
	pos += 2
	end := pos + extTotal
	if end > len(rawHello) {
		return nil, false, errors.New("ClientHello extensions exceed message length")
	}

	var mlkemX25519 []byte
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(rawHello[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(rawHello[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			return nil, false, errors.New("ClientHello extension truncated")
		}
		extData := rawHello[pos : pos+extLen]
		pos += extLen

		switch extType {
		case 45: // psk_key_exchange_modes
			if len(extData) >= 2 {
				modesLen := int(extData[0])
				for i := 0; i < modesLen && 1+i < len(extData); i++ {
					if extData[1+i] == 1 { // psk_dhe_ke (pskModeDHE)
						hasPSKModeDHE = true
					}
				}
			}
		case 51: // key_share
			if len(extData) < 2 {
				continue
			}
			ksEnd := 2 + int(binary.BigEndian.Uint16(extData[0:2]))
			if ksEnd > len(extData) {
				continue
			}
			kp := 2
			for kp+4 <= ksEnd {
				group := binary.BigEndian.Uint16(extData[kp : kp+2])
				klen := int(binary.BigEndian.Uint16(extData[kp+2 : kp+4]))
				kp += 4
				if kp+klen > ksEnd {
					break
				}
				kdata := extData[kp : kp+klen]
				kp += klen
				if group == 0x11ec && klen == 1184+32 && mlkemX25519 == nil {
					mlkemX25519 = bytes.Clone(kdata[1184:])
				} else if group == 0x001d && klen == 32 && peerX25519 == nil {
					peerX25519 = bytes.Clone(kdata)
				}
			}
		}
	}
	if peerX25519 == nil {
		peerX25519 = mlkemX25519
	}
	if len(peerX25519) != 32 {
		return nil, false, errors.New("no X25519 key_share found in ClientHello")
	}
	return peerX25519, hasPSKModeDHE, nil
}

func startTLS13NoTicketDest(t *testing.T, serverName string, idleTimeout *atomic.Int64) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: serverName},
		DNSNames:     []string{serverName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	tcfg := &tls.Config{
		Certificates:           []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		NextProtos:             []string{"h2", "http/1.1"},
		SessionTicketsDisabled: true, // Sends middlebox ChangeCipherSpec (handshakeLen[1]=6) and NO NewSessionTicket (handshakeLen[6]=0)!
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tcfg)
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
			go func(tc *tls.Conn) {
				defer tc.Close()
				_ = tc.SetDeadline(time.Now().Add(3 * time.Second))
				if err := tc.Handshake(); err != nil {
					return
				}
				idle := time.Duration(idleTimeout.Load())
				if idle <= 0 {
					idle = 5 * time.Second
				}
				_ = tc.SetDeadline(time.Now().Add(idle))
				_, _ = io.Copy(io.Discard, tc)
			}(c.(*tls.Conn))
		}
	}()
	return ln.Addr().String()
}

// Fix 1 (GitHub Issue #1): REALITY listener must set SessionTicketsDisabled: true on reality.Config
// so clients offering psk_dhe_ke (pskModeDHE via ClientSessionCache / Xray / Mihomo / sing-box / uTLS)
// succeed against TLS 1.3 Dest servers that send no NewSessionTicket (handshakeLen[6] == 0, like www.yahoo.co.jp:443)
// instead of failing at conn.go:575 with "payload[0]: 4, padding: -144" (EOF).
func TestR3RealitySessionTicketsDisabledWithPSKClientAndNoTicketDest(t *testing.T) {
	const sni = "www.yahoo.co.jp"
	var destIdle atomic.Int64
	destIdle.Store(int64(100 * time.Millisecond))
	destAddr := startTLS13NoTicketDest(t, sni, &destIdle)

	serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const shortIDHex = "0123456789abcdef"
	var shortID [8]byte
	if _, err := hex.Decode(shortID[:], []byte(shortIDHex)); err != nil {
		t.Fatal(err)
	}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rln, err := BuildRealityListener(rawLn, RealityOptions{
		Dest:             destAddr,
		PrivateKey:       base64.RawURLEncoding.EncodeToString(serverPriv.Bytes()),
		ShortIDs:         []string{shortIDHex},
		ServerNames:      []string{sni},
		HandshakeTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rln.Close()

	// Wait briefly for DetectPostHandshakeRecordsLens to record []int{} for h2 (ALPN=2), then restore normal Dest idle.
	detectKey := destAddr + " " + sni + " 2"
	detectDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(detectDeadline) {
		if v, ok := reality.GlobalPostHandshakeRecordsLens.Load(detectKey); ok {
			if _, ready := v.([]int); ready {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	destIdle.Store(int64(5 * time.Second))

	srvErrCh := make(chan error, 2)
	go func() {
		for i := 0; i < 2; i++ {
			sc, err := rln.Accept()
			if err != nil {
				srvErrCh <- err
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var req [4]byte
				if _, rerr := io.ReadFull(c, req[:]); rerr != nil {
					srvErrCh <- rerr
					return
				}
				if string(req[:]) != "ping" {
					srvErrCh <- errors.New("unexpected client payload: " + string(req[:]))
					return
				}
				_, werr := c.Write([]byte("pong"))
				srvErrCh <- werr
			}(sc)
		}
	}()

	sessionCache := reality.NewLRUClientSessionCache(32)
	for attempt := 0; attempt < 2; attempt++ {
		tcpConn, err := net.Dial("tcp", rawLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		cr := &realityTestClientRand{}
		authConn := &realityClientAuthConn{
			Conn:       tcpConn,
			serverPriv: serverPriv,
			shortID:    shortID,
			clientRand: cr,
		}
		cli := reality.Client(authConn, &reality.Config{
			ServerName:         sni,
			NextProtos:         []string{"h2", "http/1.1"},
			InsecureSkipVerify: true,
			ClientSessionCache: sessionCache,
			Rand:               cr,
		})
		_ = cli.SetDeadline(time.Now().Add(5 * time.Second))
		if err := cli.Handshake(); err != nil {
			_ = cli.Close()
			t.Fatalf("attempt #%d: REALITY handshake with psk_dhe_ke + no-ticket Dest failed: %v", attempt+1, err)
		}
		if !authConn.sawPSKModeDHE.Load() {
			_ = cli.Close()
			t.Fatalf("attempt #%d: expected ClientHello to include psk_dhe_ke (pskModeDHE)", attempt+1)
		}
		if _, err := cli.Write([]byte("ping")); err != nil {
			_ = cli.Close()
			t.Fatalf("attempt #%d: client write failed: %v", attempt+1, err)
		}
		var resp [4]byte
		if _, err := io.ReadFull(cli, resp[:]); err != nil {
			_ = cli.Close()
			t.Fatalf("attempt #%d: client read failed: %v", attempt+1, err)
		}
		if string(resp[:]) != "pong" {
			_ = cli.Close()
			t.Fatalf("attempt #%d: got %q, want pong", attempt+1, resp)
		}
		_ = cli.Close()

		if serr := <-srvErrCh; serr != nil {
			t.Fatalf("attempt #%d: server handler error: %v", attempt+1, serr)
		}
	}

	// Verify completed REALITY handshakes untracked their temporary camouflage Dest sockets cleanly
	// (note: realityGuardListener.Accept holds 1 pre-acquired sem slot while waiting for the next conn).
	guard := rln.(*realityListener).guard
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		guard.mu.Lock()
		remHC := len(guard.tracked)
		remTC := len(guard.trackedTargets)
		guard.mu.Unlock()
		if remHC == 0 && remTC == 0 && len(guard.sem) <= 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	guard.mu.Lock()
	remHC, remTC := len(guard.tracked), len(guard.trackedTargets)
	guard.mu.Unlock()
	t.Fatalf("leaked tracked state after valid REALITY handshakes: tracked=%d trackedTargets=%d sem=%d",
		remHC, remTC, len(guard.sem))
}

// Fix 2A: hc.guard must be initialized inside newRealityHandshakeConn BEFORE time.AfterFunc is armed,
// eliminating the data race when the backstop timer fires immediately.
func TestR3RealityHandshakeConnGuardInitRaceFree(t *testing.T) {
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()

	g := newRealityGuardListener(rawLn, 10*time.Millisecond, 64)
	// Force timeout+1s <= 0 so time.AfterFunc(0, ...) fires concurrently with Accept()!
	g.timeout = -time.Second

	const total = 24
	accepted := make(chan struct{})
	go func() {
		defer close(accepted)
		for i := 0; i < total; i++ {
			c, aerr := g.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				time.Sleep(time.Millisecond)
				_ = conn.Close()
			}(c)
		}
	}()

	var wg sync.WaitGroup
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cli, derr := net.Dial("tcp", rawLn.Addr().String())
			if derr == nil {
				time.Sleep(2 * time.Millisecond)
				_ = cli.Close()
			}
		}()
	}
	wg.Wait()
	<-accepted
	_ = g.Close()
}

// Fix 2B: Pre-ReadFrom stalled Dest sockets (Dest accepts TCP then never sends ServerHello) must
// time out via realityTargetConn's initial deadline and be force-closed on rln.Close() without leaking.
func TestR3RealityPreReadFromStalledDestExpiresAndClosesOnShutdown(t *testing.T) {
	t.Run("StalledDestBeforeServerHelloTimesOutCleanly", func(t *testing.T) {
		destLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer destLn.Close()

		var activeDest atomic.Int32
		destClosed := make(chan struct{}, 8)
		holdDest := make(chan struct{})
		defer close(holdDest)
		go func() {
			for {
				dc, aerr := destLn.Accept()
				if aerr != nil {
					return
				}
				activeDest.Add(1)
				go func(c net.Conn) {
					defer func() {
						activeDest.Add(-1)
						_ = c.Close()
						destClosed <- struct{}{}
					}()
					// Drain client bytes (including FIN), never send ServerHello, wait until server closes target!
					_, _ = io.Copy(io.Discard, c)
					// Even after client FIN (target.CloseWrite), wait for target.Close() by reading 1 more byte
					// ONLY if EOF wasn't from full close — wait: TCP half-close gives EOF too, so detect full close
					// by setting keepalive or checking when realityGuardListener untracks target!
					<-holdDest
				}(dc)
			}
		}()

		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		rln, err := BuildRealityListener(rawLn, RealityOptions{
			Dest:             destLn.Addr().String(),
			PrivateKey:       testRealityKey(t),
			ServerNames:      []string{"example.com"},
			HandshakeTimeout: 250 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rln.Close()
		go func() {
			for {
				c, aerr := rln.Accept()
				if aerr != nil {
					return
				}
				_ = c.Close()
			}
		}()

		// Unauthenticated probe sends HTTP request + immediate FIN (CloseWrite) while Dest stalls before ServerHello.
		cli, err := net.Dial("tcp", rawLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()
		if _, err := cli.Write([]byte("GET / HTTP/1.0\r\n\r\n")); err != nil {
			t.Fatal(err)
		}
		_ = cli.(*net.TCPConn).CloseWrite()

		guard := rln.(*realityListener).guard
		// Wait until target was dialed.
		dialWait := time.Now().Add(time.Second)
		for activeDest.Load() == 0 && time.Now().Before(dialWait) {
			time.Sleep(10 * time.Millisecond)
		}
		if activeDest.Load() == 0 {
			t.Fatal("expected Dest to accept camouflage dial")
		}

		// Within ~250ms HandshakeTimeout (well before 2s), realityTargetConn's initial deadline must
		// unblock target.Read in reality.Server, close target, and untrack both hc and tc
		// (Accept holds at most 1 pre-acquired sem slot while parked waiting for the next client).
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			guard.mu.Lock()
			remHC := len(guard.tracked)
			remTC := len(guard.trackedTargets)
			guard.mu.Unlock()
			if remHC == 0 && remTC == 0 && len(guard.sem) <= 1 {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		guard.mu.Lock()
		remHC, remTC := len(guard.tracked), len(guard.trackedTargets)
		guard.mu.Unlock()
		t.Fatalf("stalled pre-ReadFrom Dest leaked sockets: tracked=%d trackedTargets=%d sem=%d",
			remHC, remTC, len(guard.sem))
	})

	t.Run("ListenerCloseForceClosesStalledPreReadFromTargetImmediately", func(t *testing.T) {
		destLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer destLn.Close()

		targetEOF := make(chan struct{}, 2)
		go func() {
			for {
				dc, aerr := destLn.Accept()
				if aerr != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					// Client does NOT send FIN, so io.Copy returns ONLY when realityTargetConn is force-closed!
					_, _ = io.Copy(io.Discard, c)
					targetEOF <- struct{}{}
				}(dc)
			}
		}()

		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		rln, err := BuildRealityListener(rawLn, RealityOptions{
			Dest:             destLn.Addr().String(),
			PrivateKey:       testRealityKey(t),
			ServerNames:      []string{"example.com"},
			HandshakeTimeout: 30 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				c, aerr := rln.Accept()
				if aerr != nil {
					return
				}
				_ = c.Close()
			}
		}()

		cli, err := net.Dial("tcp", rawLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()
		_, _ = cli.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))

		guard := rln.(*realityListener).guard
		wait := time.Now().Add(time.Second)
		for time.Now().Before(wait) {
			guard.mu.Lock()
			tcCount := len(guard.trackedTargets)
			guard.mu.Unlock()
			if tcCount >= 1 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}

		start := time.Now()
		if err := rln.Close(); err != nil {
			t.Fatalf("rln.Close: %v", err)
		}

		select {
		case <-targetEOF:
			if el := time.Since(start); el > time.Second {
				t.Fatalf("rln.Close took %v to close pre-ReadFrom target", el)
			}
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("pre-ReadFrom stalled target was NOT closed by rln.Close()")
		}
	})
}

// Fix 2C: During hc.ReadFrom(target) fallback, SetDeadline refreshes both read and write deadlines on
// target, and ReadFrom's defer arms target.SetWriteDeadline(now + drainTimeout) so a stalled upload
// io.Copy(target, hc) unwinds in drainTimeout instead of hanging on a zero TCP window.
func TestR3RealityFallbackTargetWriteDeadlineRefreshAndDrainUnwind(t *testing.T) {
	t.Run("StalledFallbackUploadUnwindsAfterDestFINWithinDrainTimeout", func(t *testing.T) {
		destLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer destLn.Close()

		holdDest := make(chan struct{})
		defer close(holdDest)
		go func() {
			for {
				dc, aerr := destLn.Accept()
				if aerr != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					if tc, ok := c.(*net.TCPConn); ok {
						_ = tc.SetReadBuffer(4096)
					}
					var hdr [6]byte
					_, _ = io.ReadFull(c, hdr[:])
					_, _ = c.Write([]byte("ok\n"))
					// Half-close write so hc.ReadFrom(target) hits EOF, while refusing to read upload bytes
					// so TCP receive window fills to 0 and target.Write stalls!
					if tc, ok := c.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
					<-holdDest
				}(dc)
			}
		}()

		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		rln, err := BuildRealityListener(rawLn, RealityOptions{
			Dest:                 destLn.Addr().String(),
			PrivateKey:           testRealityKey(t),
			ServerNames:          []string{"example.com"},
			HandshakeTimeout:     5 * time.Second,
			FallbackIdleTimeout:  30 * time.Second,
			FallbackDrainTimeout: 200 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rln.Close()
		go func() {
			for {
				c, aerr := rln.Accept()
				if aerr != nil {
					return
				}
				_ = c.Close()
			}
		}()

		cli, err := net.Dial("tcp", rawLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()
		if _, err := cli.Write([]byte("probe\n")); err != nil {
			t.Fatal(err)
		}
		// Pump a large upload burst asynchronously so io.Copy(target, hc) blocks inside target.Write!
		go func() {
			chunk := bytes.Repeat([]byte("X"), 64*1024)
			for i := 0; i < 128; i++ {
				if _, werr := cli.Write(chunk); werr != nil {
					return
				}
			}
		}()

		_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
		var reply [3]byte
		if _, err := io.ReadFull(cli, reply[:]); err != nil || string(reply[:]) != "ok\n" {
			t.Fatalf("fallback reply = %q, err = %v", reply, err)
		}

		// Stalled target.Write must abort within ~200ms drainTimeout (NOT 30s FallbackIdleTimeout!).
		guard := rln.(*realityListener).guard
		start := time.Now()
		deadline := start.Add(2 * time.Second)
		for time.Now().Before(deadline) {
			guard.mu.Lock()
			remHC := len(guard.tracked)
			remTC := len(guard.trackedTargets)
			guard.mu.Unlock()
			if remHC == 0 && remTC == 0 && len(guard.fallbackSem) == 0 {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		guard.mu.Lock()
		remHC, remTC := len(guard.tracked), len(guard.trackedTargets)
		guard.mu.Unlock()
		t.Fatalf("stalled fallback target.Write did not unwind in drainTimeout: tracked=%d trackedTargets=%d fallbackSem=%d",
			remHC, remTC, len(guard.fallbackSem))
	})

	t.Run("ActiveFallbackRefreshesTargetWriteDeadlinePastHandshakeTimeout", func(t *testing.T) {
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		rln, err := BuildRealityListener(rawLn, RealityOptions{
			Dest:                 startRealityEchoDest(t),
			PrivateKey:           testRealityKey(t),
			ServerNames:          []string{"example.com"},
			HandshakeTimeout:     200 * time.Millisecond,
			FallbackIdleTimeout:  2 * time.Second,
			FallbackDrainTimeout: 100 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rln.Close()
		go func() {
			for {
				c, aerr := rln.Accept()
				if aerr != nil {
					return
				}
				_ = c.Close()
			}
		}()

		cli, err := net.Dial("tcp", rawLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()

		expectEcho(t, cli, "first\n", time.Second)
		time.Sleep(350 * time.Millisecond) // Past initial 200ms target deadline set in DialContext!
		expectEcho(t, cli, "after-handshake-timeout\n", time.Second)
	})
}
