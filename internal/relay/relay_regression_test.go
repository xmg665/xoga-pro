package relay

import (
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xmg665/xoga/internal/acl"
)

func newSSPipePair(t *testing.T, hdr []byte) (client, server *ssClientConn, c1, c2 net.Conn) {
	t.Helper()
	key := sha256.Sum256([]byte("relay-regression"))
	c1, c2 = net.Pipe()
	client = &ssClientConn{Conn: c1, keyLen: 32, isChaCha: true, masterKey: key[:], pendingHdr: hdr}
	// SS AEAD streams are symmetric, so a second ssClientConn (without header) acts as the server.
	server = &ssClientConn{Conn: c2, keyLen: 32, isChaCha: true, masterKey: key[:]}
	return client, server, c1, c2
}

// #10: once the target header is on the wire, a Write blocked on a stalled peer must not stall Read.
func TestSSClientReadNotBlockedByStalledWrite(t *testing.T) {
	hdr := []byte{0x01, 127, 0, 0, 1, 0x00, 0x50}
	client, server, c1, c2 := newSSPipePair(t, hdr)
	defer c1.Close()
	defer c2.Close()

	// Server-speaks-first: Read flushes the header (salt + len chunk + payload chunk).
	hdrFrame := make([]byte, 32+2+16+len(hdr)+16)
	got := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(c2, hdrFrame)
		got <- err
	}()
	if err := client.flushTargetHeaderIfNeeded(); err != nil {
		t.Fatal(err)
	}
	if err := <-got; err != nil {
		t.Fatal(err)
	}
	if !client.hdrSent.Load() {
		t.Fatal("hdrSent not set after header flush")
	}

	// Upload Write that blocks forever because nobody reads c2 (holds writeMu).
	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		_, _ = client.Write(make([]byte, 4096))
	}()
	time.Sleep(50 * time.Millisecond)

	go func() { _, _ = server.Write([]byte("pong")) }()
	readRes := make(chan string, 1)
	go func() {
		buf := make([]byte, 16)
		n, err := client.Read(buf)
		if err != nil {
			readRes <- "err: " + err.Error()
			return
		}
		readRes <- string(buf[:n])
	}()
	select {
	case s := <-readRes:
		if s != "pong" {
			t.Fatalf("unexpected read %q", s)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ssClientConn.Read blocked behind a stalled Write (writeMu coupling)")
	}
	_ = c1.Close()
	<-writeDone
}

func readWSFrame(t *testing.T, br *bufio.Reader) (byte, []byte) {
	t.Helper()
	var h [2]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		t.Fatal(err)
	}
	op := h[0] & 0x0F
	l := int(h[1] & 0x7F)
	switch l {
	case 126:
		var b [2]byte
		_, _ = io.ReadFull(br, b[:])
		l = int(b[0])<<8 | int(b[1])
	case 127:
		t.Fatal("unexpected 64-bit frame")
	}
	var mk [4]byte
	if h[1]&0x80 != 0 {
		_, _ = io.ReadFull(br, mk[:])
	}
	p := make([]byte, l)
	if _, err := io.ReadFull(br, p); err != nil {
		t.Fatal(err)
	}
	if h[1]&0x80 != 0 {
		for i := range p {
			p[i] ^= mk[i&3]
		}
	}
	return op, p
}

// #10: answering a Ping must never block the reader on writeMu held by a stalled Write; the Pong
// is queued and flushed by the writer once it gets through.
func TestWSClientPingDoesNotBlockReaderOnStalledWrite(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	wsc := &wsClientConn{Conn: c1, br: bufio.NewReader(c1)}

	writeDone := make(chan error, 1)
	go func() {
		_, err := wsc.Write([]byte("upload-data"))
		writeDone <- err
	}()
	time.Sleep(50 * time.Millisecond) // writer now holds writeMu, blocked on the pipe

	go func() {
		_, _ = c2.Write([]byte{0x89, 0x04, 'p', 'i', 'n', 'g'})
		_, _ = c2.Write([]byte{0x82, 0x05, 'h', 'e', 'l', 'l', 'o'})
	}()
	readRes := make(chan string, 1)
	go func() {
		buf := make([]byte, 16)
		n, err := wsc.Read(buf)
		if err != nil {
			readRes <- "err: " + err.Error()
			return
		}
		readRes <- string(buf[:n])
	}()
	select {
	case s := <-readRes:
		if s != "hello" {
			t.Fatalf("unexpected read %q", s)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("wsClientConn.Read blocked on writeMu while answering Ping")
	}

	// Now drain the peer side: the stalled data frame, then the queued Pong.
	br := bufio.NewReader(c2)
	op, p := readWSFrame(t, br)
	if op != 0x2 || string(p) != "upload-data" {
		t.Fatalf("first frame op=%x payload=%q", op, p)
	}
	op, p = readWSFrame(t, br)
	if op != 0xA || string(p) != "ping" {
		t.Fatalf("expected queued pong, got op=%x payload=%q", op, p)
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
}

// #10: with no writer active the Pong is still sent immediately by the reader.
func TestWSClientPingAnsweredImmediatelyWhenIdle(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	wsc := &wsClientConn{Conn: c1, br: bufio.NewReader(c1)}
	go func() {
		_, _ = c2.Write([]byte{0x89, 0x02, 'h', 'i'})
	}()
	go func() {
		buf := make([]byte, 8)
		_, _ = wsc.Read(buf)
	}()
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	op, p := readWSFrame(t, bufio.NewReader(c2))
	if op != 0xA || string(p) != "hi" {
		t.Fatalf("expected pong 'hi', got op=%x payload=%q", op, p)
	}
}

// #12 (low): ACL-blocked candidates must not consume the 3-attempt dial limit.
func TestDialCandidateBlockedIPsDoNotConsumeLimit(t *testing.T) {
	cands := []netip.Addr{
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("10.0.0.1"),
		netip.MustParseAddr("192.168.1.1"),
		netip.MustParseAddr("198.51.100.9"),
	}
	var dialed []string
	_, err := dialCandidateAddrs(
		context.Background(),
		cands,
		443,
		acl.OutboundNode{Type: "direct"},
		acl.OutboundTarget{Action: acl.ActionDirect, ForbidPrivate: true},
		3*time.Second,
		func(ctx context.Context, d *net.Dialer, network, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			if d.Timeout < 2*time.Second {
				t.Errorf("single allowed candidate should get the whole budget, got %v", d.Timeout)
			}
			return nil, errors.New("synthetic dial failure")
		},
	)
	if err == nil {
		t.Fatal("expected error")
	}
	if len(dialed) != 1 || dialed[0] != "198.51.100.9:443" {
		t.Fatalf("expected the public candidate to be dialed, got %v", dialed)
	}

	// All blocked -> policy error, no dial.
	dialed = nil
	_, err = dialCandidateAddrs(context.Background(), cands[:3], 443, acl.OutboundNode{Type: "direct"},
		acl.OutboundTarget{Action: acl.ActionDirect, ForbidPrivate: true}, time.Second,
		func(ctx context.Context, d *net.Dialer, network, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			return nil, errors.New("unexpected")
		})
	if err == nil || len(dialed) != 0 {
		t.Fatalf("expected policy error without dialing, err=%v dialed=%v", err, dialed)
	}
}

// #11: the splice fast path may only continue after a read-side slice timeout; a timeout observed
// at/after the dst write deadline means pipe data may be lost and must terminate the stream.
func TestSpliceTimeoutClassification(t *testing.T) {
	timeoutErr := &net.OpError{Op: "readfrom", Net: "tcp", Err: os.ErrDeadlineExceeded}
	now := time.Now()
	if !spliceTimeoutIsReadSide(timeoutErr, now.Add(time.Second), now) {
		t.Fatal("timeout before write deadline must be classified as read-side")
	}
	if spliceTimeoutIsReadSide(timeoutErr, now, now) || spliceTimeoutIsReadSide(timeoutErr, now.Add(-time.Second), now) {
		t.Fatal("timeout at/after write deadline must be classified as write-side")
	}
	if spliceTimeoutIsReadSide(errors.New("connection reset by peer"), now.Add(time.Second), now) {
		t.Fatal("non-timeout errors are never read-side timeouts")
	}
	if !isHardCopyErr(&stalledWriteError{err: timeoutErr}) {
		t.Fatal("stalled write must be a hard error")
	}
	for _, e := range []error{nil, io.EOF, io.ErrUnexpectedEOF, net.ErrClosed, timeoutErr} {
		if isHardCopyErr(e) {
			t.Fatalf("%v must not be a hard error", e)
		}
	}
}

// resetConn simulates a client whose upload fails with a hard (non-EOF) error such as RST.
type resetConn struct {
	net.Conn
	calls atomic.Int32
}

func (r *resetConn) Read(p []byte) (int, error) {
	r.calls.Add(1)
	return 0, errors.New("read: connection reset by peer")
}

// low #6: a hard upload error must abort the download promptly instead of lingering until the
// remote closes or the idle timeout expires.
func TestUploadHardErrorAbortsDownloadPromptly(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	serverConn := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		serverConn <- c // silent remote: never sends, never closes
	}()
	remote, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	srv := <-serverConn
	defer srv.Close()

	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	client := &resetConn{Conn: p1}

	done := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(done)
		PipeBidirectional(client, remote, nil, nil, nil, 30*time.Second, false)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("download lingered after hard upload error")
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("PipeBidirectional took %v after hard upload error", el)
	}
}
