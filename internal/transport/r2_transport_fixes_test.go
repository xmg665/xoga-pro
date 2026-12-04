package transport

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/xmg665/xoga/internal/config"
)

// Bug 1A + Fix 3: When an unauthenticated probe sends bytes and holds its write half open while
// Dest replies and sends FIN, reality.Server's upload goroutine must unwind within FallbackDrainTimeout
// instead of hanging forever in c.Conn.Read with a zero deadline.
func TestR2RealityFallbackHalfOpenClientUnwindsPromptly(t *testing.T) {
	if DefaultRealityFallbackIdleTimeout != 30*time.Second {
		t.Fatalf("DefaultRealityFallbackIdleTimeout = %v, want 30s", DefaultRealityFallbackIdleTimeout)
	}
	if DefaultRealityFallbackDrainTimeout != 5*time.Second {
		t.Fatalf("DefaultRealityFallbackDrainTimeout = %v, want 5s", DefaultRealityFallbackDrainTimeout)
	}

	destLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer destLn.Close()

	const reply = "HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhello"
	go func() {
		for {
			dc, err := destLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 64)
				_, _ = c.Read(buf)
				_, _ = c.Write([]byte(reply))
				// Immediately close (FIN) Dest -> triggers hc.ReadFrom return while client keeps write half open.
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
		HandshakeTimeout:     10 * time.Second,
		FallbackIdleTimeout:  5 * time.Second,
		FallbackDrainTimeout: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rln.Close()
	go func() {
		for {
			c, err := rln.Accept()
			if err != nil {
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

	// Send 1 non-TLS request and intentionally DO NOT CloseWrite().
	if _, err := cli.Write([]byte("GET / HTTP/1.0\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, len(reply))
	if _, err := io.ReadFull(cli, got); err != nil {
		t.Fatalf("read fallback reply: %v", err)
	}
	if string(got) != reply {
		t.Fatalf("fallback reply = %q, want %q", got, reply)
	}

	// Wait for the server to finish unwinding its upload goroutine and close the connection.
	guard := rln.(*realityListener).guard
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		guard.mu.Lock()
		rem := len(guard.tracked)
		guard.mu.Unlock()
		if rem == 0 && len(guard.fallbackSem) == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	guard.mu.Lock()
	rem := len(guard.tracked)
	guard.mu.Unlock()
	t.Fatalf("half-open fallback leaked connection: tracked=%d fallbackSem=%d", rem, len(guard.fallbackSem))
}

// Bug 1B + Fix 1: Closing the REALITY listener must immediately force-close both active
// camouflage-fallback connections and in-flight handshaking connections.
func TestR2RealityCloseCleansUpActiveFallbackAndInFlightHandshakes(t *testing.T) {
	destLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer destLn.Close()

	destClosed := make(chan struct{}, 4)
	go func() {
		for {
			dc, err := destLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 32)
				if n, rerr := c.Read(buf); n > 0 && rerr == nil {
					_, _ = c.Write([]byte("banner\n"))
				}
				_, _ = io.Copy(io.Discard, c)
				destClosed <- struct{}{}
			}(dc)
		}
	}()

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rln, err := BuildRealityListener(rawLn, RealityOptions{
		Dest:                destLn.Addr().String(),
		PrivateKey:          testRealityKey(t),
		ServerNames:         []string{"example.com"},
		HandshakeTimeout:    30 * time.Second,
		FallbackIdleTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := rln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	// 1) Active camouflage-fallback connection.
	fbCli, err := net.Dial("tcp", rawLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer fbCli.Close()
	if _, err := fbCli.Write([]byte("probe\n")); err != nil {
		t.Fatal(err)
	}
	_ = fbCli.SetReadDeadline(time.Now().Add(2 * time.Second))
	banner := make([]byte, len("banner\n"))
	if _, err := io.ReadFull(fbCli, banner); err != nil {
		t.Fatalf("read fallback banner: %v", err)
	}

	// 2) Silent in-flight handshaking connection.
	hsCli, err := net.Dial("tcp", rawLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer hsCli.Close()
	time.Sleep(50 * time.Millisecond)

	// Close the listener: both orphan sockets and the Dest relay must close immediately.
	if err := rln.Close(); err != nil {
		t.Fatalf("rln.Close: %v", err)
	}

	for name, c := range map[string]net.Conn{"fallback": fbCli, "handshaking": hsCli} {
		_ = c.SetReadDeadline(time.Now().Add(1 * time.Second))
		_, rerr := c.Read(make([]byte, 1))
		if rerr == nil {
			t.Fatalf("%s conn remained readable after rln.Close()", name)
		}
		var ne net.Error
		if errors.As(rerr, &ne) && ne.Timeout() {
			t.Fatalf("%s conn was NOT closed by rln.Close() (timed out waiting for EOF)", name)
		}
	}

	select {
	case <-destClosed:
	case <-time.After(1 * time.Second):
		t.Fatal("Dest connection was not closed promptly on rln.Close()")
	}
}

// Bug 1 Fix 2 + Fix 3: Concurrent fallback relays are bounded by MaxFallbackConns, and rolling
// idle timeouts keep active fallback transfers alive while expiring idle ones.
func TestR2RealityFallbackCapAndRollingIdle(t *testing.T) {
	t.Run("FallbackSemaphoreCap", func(t *testing.T) {
		destLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer destLn.Close()
		go func() {
			for {
				dc, err := destLn.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					_, _ = io.Copy(c, c)
				}(dc)
			}
		}()

		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		rln, err := BuildRealityListener(rawLn, RealityOptions{
			Dest:                destLn.Addr().String(),
			PrivateKey:          testRealityKey(t),
			ServerNames:         []string{"example.com"},
			HandshakeTimeout:    5 * time.Second,
			FallbackIdleTimeout: 10 * time.Second,
			MaxFallbackConns:    2,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rln.Close()
		go func() {
			for {
				c, err := rln.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}()

		c1, err := net.Dial("tcp", rawLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c1.Close()
		expectEcho(t, c1, "fb1\n", 2*time.Second)

		c2, err := net.Dial("tcp", rawLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c2.Close()
		expectEcho(t, c2, "fb2\n", 2*time.Second)

		// Wait briefly so both c1 and c2 are parked inside ReadFrom holding the 2 fallback slots.
		guard := rln.(*realityListener).guard
		deadline := time.Now().Add(time.Second)
		for len(guard.fallbackSem) < 2 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if len(guard.fallbackSem) != 2 {
			t.Fatalf("expected 2 held fallback slots, got %d", len(guard.fallbackSem))
		}

		// 3rd fallback connection exceeds MaxFallbackConns=2 -> closed on ReadFrom entry.
		c3, err := net.Dial("tcp", rawLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c3.Close()
		_, _ = c3.Write([]byte("fb3\n"))
		_ = c3.SetReadDeadline(time.Now().Add(1 * time.Second))
		// Drain initial s2cSaved echo if any, then expect immediate EOF/close (NOT timeout!).
		_, rerr := io.Copy(io.Discard, c3)
		var ne net.Error
		if errors.As(rerr, &ne) && ne.Timeout() {
			t.Fatal("excess fallback conn was not closed when fallback semaphore was full")
		}

		// Free one slot and verify a new fallback probe works again.
		_ = c1.Close()
		deadline = time.Now().Add(time.Second)
		for len(guard.fallbackSem) >= 2 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		c4, err := net.Dial("tcp", rawLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c4.Close()
		expectEcho(t, c4, "fb4\n", 2*time.Second)
	})

	t.Run("RollingIdleExpiresSilentFallback", func(t *testing.T) {
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		rln, err := BuildRealityListener(rawLn, RealityOptions{
			Dest:                 startRealityEchoDest(t),
			PrivateKey:           testRealityKey(t),
			ServerNames:          []string{"example.com"},
			HandshakeTimeout:     5 * time.Second,
			FallbackIdleTimeout:  250 * time.Millisecond,
			FallbackDrainTimeout: 100 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rln.Close()
		go func() {
			for {
				c, err := rln.Accept()
				if err != nil {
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

		// Keep active across 4 * 100ms = 400ms (> 250ms idle timeout).
		for i := 0; i < 4; i++ {
			expectEcho(t, cli, "tick\n", time.Second)
			time.Sleep(100 * time.Millisecond)
		}

		// Go completely idle -> server must close after ~250ms.
		_ = cli.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		_, err = cli.Read(make([]byte, 1))
		if err == nil {
			t.Fatal("expected idle fallback connection to close")
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Fatal("idle fallback connection never timed out on server")
		}
	})
}

// Bug 2 (tls.go): ACME HTTP server timeouts & deduplicated ALPN replacement without prepended "h2".
func TestR2TLSACMEALPNAndServerTimeouts(t *testing.T) {
	srv := newACMEHTTPServer()
	if srv.ReadHeaderTimeout != 5*time.Second ||
		srv.ReadTimeout != 10*time.Second ||
		srv.WriteTimeout != 10*time.Second ||
		srv.IdleTimeout != 15*time.Second {
		t.Fatalf("unexpected ACME HTTP server timeouts: ReadHeader=%v Read=%v Write=%v Idle=%v",
			srv.ReadHeaderTimeout, srv.ReadTimeout, srv.WriteTimeout, srv.IdleTimeout)
	}

	// Point ACME listener at an ephemeral port so unit tests never bind privileged :80.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ephemeralAddr := probeLn.Addr().String()
	_ = probeLn.Close()

	acmeHubMu.Lock()
	origAddr := acmeListenAddr
	acmeListenAddr = ephemeralAddr
	acmeHubMu.Unlock()
	defer func() {
		acmeHubMu.Lock()
		acmeListenAddr = origAddr
		acmeHubMu.Unlock()
	}()

	cfg := config.Default()
	cfg.RawPath = filepath.Join(t.TempDir(), "xoga.conf")
	cfg.CertMode = "http"
	cfg.CertDomain = "wss-acme.example.com"

	// WSS requests ["http/1.1"]: must NOT retain autocert's default leading "h2"!
	tpWS, err := BuildTLSConfigWithALPN(cfg, "", []string{"http/1.1"})
	if err != nil {
		t.Fatal(err)
	}
	defer tpWS.Close()
	wantWS := []string{"http/1.1", acme.ALPNProto}
	if !slices.Equal(tpWS.Config().NextProtos, wantWS) {
		t.Fatalf("ACME WSS NextProtos = %v, want %v", tpWS.Config().NextProtos, wantWS)
	}

	// Deduplication when acme.ALPNProto is already present.
	tpDedup, err := BuildTLSConfigWithALPN(cfg, "", []string{"http/1.1", acme.ALPNProto, "http/1.1"})
	if err != nil {
		t.Fatal(err)
	}
	defer tpDedup.Close()
	if !slices.Equal(tpDedup.Config().NextProtos, wantWS) {
		t.Fatalf("ACME dedup NextProtos = %v, want %v", tpDedup.Config().NextProtos, wantWS)
	}

	// Empty nextProtos keeps default ["h2", "http/1.1", acme.ALPNProto].
	tpDef, err := BuildTLSConfigWithALPN(cfg, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tpDef.Close()
	wantDef := []string{"h2", "http/1.1", acme.ALPNProto}
	if !slices.Equal(tpDef.Config().NextProtos, wantDef) {
		t.Fatalf("ACME default NextProtos = %v, want %v", tpDef.Config().NextProtos, wantDef)
	}
}

func writeTestCertPEM(t *testing.T, certPath, keyPath, cn string, mtime time.Time) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(certPath, mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

func certCommonName(t *testing.T, c *tls.Certificate) string {
	t.Helper()
	if c == nil || len(c.Certificate) == 0 {
		t.Fatal("nil or empty tls.Certificate")
	}
	x, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return x.Subject.CommonName
}

// Bug 2 (tls.go): GetCertificate must never block concurrent TLS handshakes while one goroutine
// performs filesystem Stat / LoadX509KeyPair reload I/O.
func TestR2CertReloaderLocklessConcurrentGetCertificate(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")

	t0 := time.Now().Truncate(time.Second)
	writeTestCertPEM(t, certPath, keyPath, "v1.example.com", t0)

	r, err := newCertReloader(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	gotInit, err := r.GetCertificate(nil)
	if err != nil || certCommonName(t, gotInit) != "v1.example.com" {
		t.Fatalf("initial cert = %v, err = %v", gotInit, err)
	}

	// Write v2 cert with newer mtime and force nextCheck expiry.
	writeTestCertPEM(t, certPath, keyPath, "v2.example.com", t0.Add(2*time.Minute))

	statEntered := make(chan struct{})
	releaseStat := make(chan struct{})
	var blockedOnce atomic.Bool
	r.statFn = func(path string) (os.FileInfo, error) {
		if blockedOnce.CompareAndSwap(false, true) {
			close(statEntered)
			<-releaseStat
		}
		return os.Stat(path)
	}
	r.nextCheck.Store(0)

	reloadDone := make(chan *tls.Certificate, 1)
	go func() {
		c, err := r.GetCertificate(nil)
		if err != nil {
			t.Errorf("reloading GetCertificate error: %v", err)
		}
		reloadDone <- c
	}()

	select {
	case <-statEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("reloader did not enter statFn")
	}

	// While reloadMu is held inside blocked filesystem I/O, 32 concurrent handshakes MUST return
	// the cached v1 cert immediately without blocking!
	const workers = 32
	var wg sync.WaitGroup
	wg.Add(workers)
	fastDone := make(chan struct{})
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			c, err := r.GetCertificate(nil)
			if err != nil {
				t.Errorf("concurrent GetCertificate err: %v", err)
				return
			}
			if cn := certCommonName(t, c); cn != "v1.example.com" {
				t.Errorf("concurrent GetCertificate CN = %q, want v1.example.com", cn)
			}
		}()
	}
	go func() {
		wg.Wait()
		close(fastDone)
	}()

	select {
	case <-fastDone:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("concurrent GetCertificate calls blocked on filesystem reload!")
	}

	// Unblock disk I/O and verify atomic swap to v2.example.com.
	close(releaseStat)
	select {
	case c := <-reloadDone:
		if cn := certCommonName(t, c); cn != "v2.example.com" {
			t.Fatalf("reloaded cert CN = %q, want v2.example.com", cn)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("reloading GetCertificate did not finish")
	}

	gotAfter, err := r.GetCertificate(nil)
	if err != nil || certCommonName(t, gotAfter) != "v2.example.com" {
		t.Fatalf("post-reload cert CN = %q, err = %v", certCommonName(t, gotAfter), err)
	}
}

func makeMaskedWSFrame(opcode byte, mask [4]byte, payload []byte) []byte {
	var out []byte
	out = append(out, 0x80|(opcode&0x0F))
	n := len(payload)
	switch {
	case n < 126:
		out = append(out, 0x80|byte(n))
	case n <= 65535:
		out = append(out, 0x80|126, byte(n>>8), byte(n))
	default:
		var lenBuf [8]byte
		binary.BigEndian.PutUint64(lenBuf[:], uint64(n))
		out = append(out, 0x80|127)
		out = append(out, lenBuf[:]...)
	}
	out = append(out, mask[:]...)
	maskedPayload := make([]byte, len(payload))
	for i := range payload {
		maskedPayload[i] = payload[i] ^ mask[i&3]
	}
	return append(out, maskedPayload...)
}

func readServerWSFrame(t *testing.T, br *bufio.Reader) (byte, []byte) {
	t.Helper()
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		t.Fatalf("read server WS frame header: %v", err)
	}
	if hdr[1]&0x80 != 0 {
		t.Fatalf("server WS frame must not be masked: %x", hdr)
	}
	var plen int
	switch hdr[1] & 0x7F {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			t.Fatal(err)
		}
		plen = int(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			t.Fatal(err)
		}
		plen = int(binary.BigEndian.Uint64(ext[:]))
	default:
		plen = int(hdr[1] & 0x7F)
	}
	payload := make([]byte, plen)
	if _, err := io.ReadFull(br, payload); err != nil {
		t.Fatalf("read server WS frame payload: %v", err)
	}
	return hdr[0] & 0x0F, payload
}

// Bug 3A (ws.go): Close frame (0x8) must discard Close payload from w.br, latch sticky readEOF,
// and emit at most one Close reply (0x88, 0x00).
func TestR2WSConnCloseFrameDiscardsPayloadLatchesEOFAndRepliesOnce(t *testing.T) {
	t.Run("DiscardsExactClosePayload", func(t *testing.T) {
		srvConn, cliConn := net.Pipe()
		defer srvConn.Close()
		defer cliConn.Close()

		w := &wsConn{
			Conn:      srvConn,
			rawWriter: srvConn,
			br:        bufio.NewReaderSize(srvConn, 256),
		}

		// Close payload: status 1000 (0x03, 0xe8) + "normal"
		closePayload := append([]byte{0x03, 0xe8}, []byte("normal")...)
		mask := [4]byte{0xaa, 0xbb, 0xcc, 0xdd}
		go func() {
			_, _ = cliConn.Write(makeMaskedWSFrame(0x8, mask, closePayload))
		}()

		replyCh := make(chan []byte, 1)
		go func() {
			var b [2]byte
			_, err := io.ReadFull(cliConn, b[:])
			if err == nil {
				replyCh <- b[:]
			} else {
				replyCh <- nil
			}
		}()

		buf := make([]byte, 32)
		n, err := w.Read(buf)
		if n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("first Read on Close = (%d, %v), want (0, io.EOF)", n, err)
		}
		if w.br.Buffered() != 0 {
			t.Fatalf("Close payload left %d unread bytes in w.br", w.br.Buffered())
		}

		select {
		case rep := <-replyCh:
			if !bytes.Equal(rep, []byte{0x88, 0x00}) {
				t.Fatalf("Close reply = %x, want 8800", rep)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("did not receive Close reply 0x88 0x00")
		}
	})

	t.Run("StickyReadEOFIgnoresTrailingDataAndRepliesOnce", func(t *testing.T) {
		srvConn, cliConn := net.Pipe()
		defer srvConn.Close()
		defer cliConn.Close()

		w := &wsConn{
			Conn:      srvConn,
			rawWriter: srvConn,
			br:        bufio.NewReaderSize(srvConn, 256),
		}

		mask := [4]byte{1, 2, 3, 4}
		var wire bytes.Buffer
		wire.Write(makeMaskedWSFrame(0x8, mask, []byte{0x03, 0xe8, 'b', 'y', 'e'}))
		wire.Write(makeMaskedWSFrame(0x2, mask, []byte("must-never-be-read")))

		go func() {
			_, _ = cliConn.Write(wire.Bytes())
		}()

		// Drain server replies in background and count Close frames.
		var closeCount atomic.Int32
		replyReadDone := make(chan struct{})
		go func() {
			defer close(replyReadDone)
			br := bufio.NewReader(cliConn)
			for {
				var hdr [2]byte
				if _, err := io.ReadFull(br, hdr[:]); err != nil {
					return
				}
				if hdr[0] == 0x88 && hdr[1] == 0x00 {
					closeCount.Add(1)
				}
			}
		}()

		buf := make([]byte, 64)
		for i := 0; i < 3; i++ {
			n, err := w.Read(buf)
			if n != 0 || !errors.Is(err, io.EOF) {
				t.Fatalf("Read #%d = (%d, %q, %v), want (0, io.EOF)", i+1, n, buf[:n], err)
			}
		}

		_ = srvConn.Close()
		<-replyReadDone
		if got := closeCount.Load(); got != 1 {
			t.Fatalf("Close reply count = %d, want 1", got)
		}
	})
}

// Bug 3B (ws.go): Ping (0x9) must never block wsConn.Read when Write or WritePrependWSFrame
// is stalled holding writeMu; the writer's unlockWrite() flushes the queued Pong.
func TestR2WSConnPingDoesNotBlockReadWhenWriteBlocked(t *testing.T) {
	for _, mode := range []string{"Write", "WritePrependWSFrame"} {
		t.Run(mode, func(t *testing.T) {
			srvConn, cliConn := net.Pipe()
			defer srvConn.Close()
			defer cliConn.Close()

			w := &wsConn{
				Conn:      srvConn,
				rawWriter: srvConn,
				br:        bufio.NewReaderSize(srvConn, 256),
			}

			const outMsg = "stalled-download-payload"
			writeDone := make(chan error, 1)
			go func() {
				if mode == "Write" {
					_, err := w.Write([]byte(outMsg))
					writeDone <- err
				} else {
					buf := make([]byte, 10+len(outMsg))
					copy(buf[10:], outMsg)
					writeDone <- w.WritePrependWSFrame(buf, 10)
				}
			}()
			time.Sleep(50 * time.Millisecond) // writer now holds writeMu, blocked on unbuffered net.Pipe

			mask := [4]byte{0x12, 0x34, 0x56, 0x78}
			go func() {
				_, _ = cliConn.Write(makeMaskedWSFrame(0x9, mask, []byte("cdn-ping")))
				_, _ = cliConn.Write(makeMaskedWSFrame(0x2, mask, []byte("client-upload")))
			}()

			readDone := make(chan string, 1)
			go func() {
				buf := make([]byte, 32)
				n, err := w.Read(buf)
				if err != nil {
					readDone <- "err:" + err.Error()
					return
				}
				readDone <- string(buf[:n])
			}()

			select {
			case got := <-readDone:
				if got != "client-upload" {
					t.Fatalf("Read got %q, want %q", got, "client-upload")
				}
			case <-time.After(1500 * time.Millisecond):
				t.Fatalf("wsConn.Read froze on writeMu while %s was blocked!", mode)
			}

			// Drain client side: stalled binary frame first, then queued Pong flushed by unlockWrite.
			_ = cliConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			br := bufio.NewReader(cliConn)
			op1, p1 := readServerWSFrame(t, br)
			if op1 != 0x2 || string(p1) != outMsg {
				t.Fatalf("frame 1 = (op=%x, %q), want (2, %q)", op1, p1, outMsg)
			}
			op2, p2 := readServerWSFrame(t, br)
			if op2 != 0xA || string(p2) != "cdn-ping" {
				t.Fatalf("frame 2 = (op=%x, %q), want (0xA, \"cdn-ping\")", op2, p2)
			}
			if err := <-writeDone; err != nil {
				t.Fatalf("%s returned unexpected error: %v", mode, err)
			}
		})
	}
}
