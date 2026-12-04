package protocol

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/panel"
	"github.com/xmg665/xoga/internal/stats"
)

type scriptedErrListener struct {
	mu    sync.Mutex
	errs  []error
	calls atomic.Int32
}

func (l *scriptedErrListener) Accept() (net.Conn, error) {
	l.calls.Add(1)
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.errs) == 0 {
		return nil, net.ErrClosed
	}
	err := l.errs[0]
	l.errs = l.errs[1:]
	return nil, err
}
func (l *scriptedErrListener) Close() error   { return nil }
func (l *scriptedErrListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

func TestAcceptLoopRetriesTemporaryAndExitsOnPermanent(t *testing.T) {
	emfile := &net.OpError{Op: "accept", Net: "tcp", Err: os.NewSyscallError("accept4", syscall.EMFILE)}
	ln := &scriptedErrListener{errs: []error{emfile, emfile, errors.New("permanent failure")}}
	s := &Server{cfg: config.Default(), tcpLn: ln}
	s.wg.Add(1)
	done := make(chan struct{})
	go func() {
		s.acceptLoop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("acceptLoop did not exit on permanent accept error")
	}
	if got := ln.calls.Load(); got != 3 {
		t.Fatalf("expected 2 retries + 1 permanent failure (3 Accept calls), got %d", got)
	}
}

func TestWaitConnHandlersBounded(t *testing.T) {
	s := &Server{cfg: config.Default()}
	s.connWg.Add(1)
	go func() {
		time.Sleep(100 * time.Millisecond)
		s.connWg.Done()
	}()
	if !s.waitConnHandlers(3 * time.Second) {
		t.Fatal("waitConnHandlers should succeed once the handler finishes")
	}

	stuck := make(chan struct{})
	defer close(stuck)
	s2 := &Server{cfg: config.Default()}
	s2.connWg.Add(1)
	go func() {
		<-stuck
		s2.connWg.Done()
	}()
	start := time.Now()
	if s2.waitConnHandlers(100 * time.Millisecond) {
		t.Fatal("waitConnHandlers must report false for a stuck handler")
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("waitConnHandlers not bounded: took %v", el)
	}
}

// Close must force-close in-flight connections and wait for their handleConn goroutines to exit.
func TestCloseWaitsForHandleConnGoroutines(t *testing.T) {
	port := freeLocalPort(t, "tcp")
	cfg := config.Default()
	cfg.ListenIP = "127.0.0.1"
	cfg.ListenPort = port
	tr := stats.NewTracker(cfg)
	users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{
		{ID: 31, UUIDOrPass: "b831381d-6324-4d53-ad4f-8cda48b30811", RemainBytes: -1},
	})
	spec := &panel.NodeSpec{Protocol: "vless", ListenIP: "127.0.0.1", ServerPort: port, Network: "tcp"}
	srv, err := NewServer(cfg, spec, tr, BuildUserIndexForProtocol("vless", users, 0), acl.NewEngine(false, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		srv.Close()
		t.Fatal(err)
	}
	defer c.Close()
	time.Sleep(100 * time.Millisecond) // handler is now blocked reading the VLESS header

	start := time.Now()
	srv.Close()
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("Close took %v", el)
	}
	if !srv.waitConnHandlers(10 * time.Millisecond) {
		t.Fatal("handleConn goroutine still running after Close returned")
	}
}

func startTestHy2Server(t *testing.T, secret string) (*Server, int) {
	t.Helper()
	port := freeLocalPort(t, "udp")
	cfg := config.Default()
	cfg.ListenIP = "127.0.0.1"
	cfg.ListenPort = port
	cfg.CertMode = "self"
	tr := stats.NewTracker(cfg)
	users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 41, UUIDOrPass: secret, RemainBytes: -1}})
	spec := &panel.NodeSpec{
		Protocol:   "hysteria2",
		ListenIP:   "127.0.0.1",
		ServerPort: port,
		Network:    "quic",
		TLSMode:    1,
		ServerName: "localhost",
	}
	srv, err := NewServer(cfg, spec, tr, BuildUserIndexForProtocol("hysteria2", users, 0), acl.NewEngine(false, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	return srv, port
}

// The hysteria2 accept loop must exit when its QUIC listener is closed (quic.ErrServerClosed)
// instead of spinning every 20ms forever.
func TestHysteria2AcceptLoopExitsOnServerClosed(t *testing.T) {
	srv, _ := startTestHy2Server(t, "hy2-accept-exit")
	_ = srv.hy2Listener.Close() // unexpected close, srv.closed is still false
	done := make(chan struct{})
	go func() {
		srv.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("hysteria2 accept loop kept running after quic listener closed")
	}
}

// Dial failures must be reported to hysteria2 clients with a generic message, never the raw
// internal error (resolver / outbound / address details).
func TestHysteria2DialErrorMessageIsGeneric(t *testing.T) {
	secret := "hy2-generic-dial-err"
	_, port := startTestHy2Server(t, secret)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	qconn, err := quic.DialAddr(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{http3.NextProtoH3},
	}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer qconn.CloseWithError(0, "")

	cConn := (&http3.Transport{}).NewClientConn(qconn)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://hysteria/auth", nil)
	req.Header.Set("Hysteria-Auth", secret)
	resp, err := cConn.RoundTrip(req)
	if err != nil || resp.StatusCode != 233 {
		t.Fatalf("hy2 auth failed: resp=%v err=%v", resp, err)
	}
	resp.Body.Close()

	qstr, err := qconn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	target := net.JoinHostPort("127.0.0.1", strconv.Itoa(freeLocalPort(t, "tcp")))
	var tcpReq []byte
	tcpReq = quicvarint.Append(tcpReq, hy2FrameTCPRequest)
	tcpReq = quicvarint.Append(tcpReq, uint64(len(target)))
	tcpReq = append(tcpReq, target...)
	tcpReq = quicvarint.Append(tcpReq, 0)
	if _, err := qstr.Write(tcpReq); err != nil {
		t.Fatal(err)
	}
	var st [1]byte
	if _, err := io.ReadFull(qstr, st[:]); err != nil {
		t.Fatal(err)
	}
	if st[0] != 0x01 {
		t.Fatalf("expected error status 0x01, got 0x%02x", st[0])
	}
	qr := quicvarint.NewReader(qstr)
	msgLen, err := quicvarint.Read(qr)
	if err != nil {
		t.Fatal(err)
	}
	msg := make([]byte, msgLen)
	if _, err := io.ReadFull(qstr, msg); err != nil {
		t.Fatal(err)
	}
	if string(msg) != "connect failed" {
		t.Fatalf("dial error leaked to client: %q", msg)
	}
}
