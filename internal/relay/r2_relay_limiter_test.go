package relay

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/dns"
	"github.com/xmg665/xoga/internal/limiter"
	"github.com/xmg665/xoga/internal/stats"
)

type brokenWriteConn struct {
	net.Conn
	writeErr error
}

func (b *brokenWriteConn) Write(_ []byte) (int, error) {
	return 0, b.writeErr
}

type stallTimeoutWriteConn struct {
	net.Conn
}

func (s *stallTimeoutWriteConn) Write(_ []byte) (int, error) {
	return 0, &net.OpError{Op: "write", Net: "tcp", Err: os.ErrDeadlineExceeded}
}

type slowCloseWriteConn struct {
	net.Conn
	closeWriteCalls atomic.Int32
	flushCalls      atomic.Int32
}

func (s *slowCloseWriteConn) CanHalfCloseWrite() bool { return true }

func (s *slowCloseWriteConn) CloseWrite() error {
	s.closeWriteCalls.Add(1)
	time.Sleep(5 * time.Second)
	return nil
}

func (s *slowCloseWriteConn) FlushResponseHeader() error {
	s.flushCalls.Add(1)
	return nil
}

type deadlineCountConn struct {
	net.Conn
	readDLCalls  atomic.Int32
	writeDLCalls atomic.Int32
}

func (d *deadlineCountConn) SetReadDeadline(t time.Time) error {
	d.readDLCalls.Add(1)
	return d.Conn.SetReadDeadline(t)
}

func (d *deadlineCountConn) SetWriteDeadline(t time.Time) error {
	d.writeDLCalls.Add(1)
	return d.Conn.SetWriteDeadline(t)
}

// Bug 1: tryCopyFromRawTCP propagates hard read/write/stall errors, and PipeBidirectional
// fast-aborts broken downloads without blocking in tryHalfCloseWrite(clientConn).
func TestR2RawTCPErrorPropagationAndBrokenDownloadFastAbort(t *testing.T) {
	t.Run("RawTCPClientRSTAbortsSilentDownload", func(t *testing.T) {
		remLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer remLn.Close()
		remHold := make(chan struct{})
		defer close(remHold)
		go func() {
			c, aerr := remLn.Accept()
			if aerr != nil {
				return
			}
			defer c.Close()
			<-remHold
		}()

		cliLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer cliLn.Close()

		srvCliCh := make(chan net.Conn, 1)
		go func() {
			c, aerr := cliLn.Accept()
			if aerr == nil {
				srvCliCh <- c
			}
		}()

		extCli, err := net.Dial("tcp", cliLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		srvCli := <-srvCliCh
		defer srvCli.Close()

		remConn, err := net.Dial("tcp", remLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer remConn.Close()

		done := make(chan struct{})
		start := time.Now()
		go func() {
			defer close(done)
			// enableZeroCopy=false ensures raw *net.TCPConn srvCli exercises tryCopyFromRawTCP on Unix!
			PipeBidirectional(srvCli, remConn, nil, nil, nil, 30*time.Second, false)
		}()

		time.Sleep(30 * time.Millisecond)
		// Send payload then immediate TCP RST from client
		_, _ = extCli.Write([]byte("ping"))
		_ = extCli.(*net.TCPConn).SetLinger(0)
		_ = extCli.Close()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("PipeBidirectional lingered on silent download after raw TCP client RST")
		}
		if el := time.Since(start); el > 1500*time.Millisecond {
			t.Fatalf("expected fast abort on raw TCP client RST, took %v", el)
		}
	})

	t.Run("RawTCPBrokenDstWriteAndWriteTimeoutClassifyAsHardErrors", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		accepted := make(chan *net.TCPConn, 2)
		go func() {
			for i := 0; i < 2; i++ {
				c, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				accepted <- c.(*net.TCPConn)
			}
		}()

		// 1) Broken dst.Write returns hard error
		w1, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w1.Write([]byte("hello"))
		src1 := <-accepted
		defer src1.Close()
		defer w1.Close()

		p1, p2 := net.Pipe()
		defer p1.Close()
		defer p2.Close()

		wantErr := errors.New("broken destination write")
		handled, gotErr := tryCopyFromRawTCP(
			context.Background(),
			&brokenWriteConn{Conn: p1, writeErr: wantErr},
			src1,
			4096,
			nil,
			nil,
			true,
			5*time.Second,
			nil,
			nil,
			nil,
			nil,
		)
		if runtime.GOOS != "windows" {
			if !handled || !errors.Is(gotErr, wantErr) || !isHardCopyErr(gotErr) {
				t.Fatalf("expected (true, %v) hard error, got handled=%v err=%v", wantErr, handled, gotErr)
			}
		}

		// 2) Write deadline expiry returns *stalledWriteError (hard error)
		w2, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w2.Write([]byte("world"))
		src2 := <-accepted
		defer src2.Close()
		defer w2.Close()

		handled2, gotErr2 := tryCopyFromRawTCP(
			context.Background(),
			&stallTimeoutWriteConn{Conn: p1},
			src2,
			4096,
			nil,
			nil,
			true,
			5*time.Second,
			nil,
			nil,
			nil,
			nil,
		)
		if runtime.GOOS != "windows" {
			var sw *stalledWriteError
			if !handled2 || !errors.As(gotErr2, &sw) || !isHardCopyErr(gotErr2) {
				t.Fatalf("expected stalledWriteError from tryCopyFromRawTCP, got handled=%v err=%v", handled2, gotErr2)
			}
		}
	})

	t.Run("BrokenDownloadSkipsClientHalfCloseAndAbortsUploadPromptly", func(t *testing.T) {
		remLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer remLn.Close()
		go func() {
			c, aerr := remLn.Accept()
			if aerr != nil {
				return
			}
			time.Sleep(30 * time.Millisecond)
			_ = c.(*net.TCPConn).SetLinger(0)
			_ = c.Close()
		}()

		remConn, err := net.Dial("tcp", remLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer remConn.Close()

		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		wrappedCli := &slowCloseWriteConn{Conn: c1}

		done := make(chan struct{})
		start := time.Now()
		go func() {
			defer close(done)
			PipeBidirectional(wrappedCli, remConn, nil, nil, nil, 30*time.Second, false)
		}()

		select {
		case <-done:
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("PipeBidirectional blocked on tryHalfCloseWrite or lingered after broken download")
		}
		if el := time.Since(start); el > time.Second {
			t.Fatalf("broken download fast-abort too slow: %v", el)
		}
		if wrappedCli.closeWriteCalls.Load() != 0 {
			t.Fatalf("expected tryHalfCloseWrite(clientConn) to be skipped on broken download, called %d times", wrappedCli.closeWriteCalls.Load())
		}
		if wrappedCli.flushCalls.Load() != 0 {
			t.Fatalf("expected FlushResponseHeader to be skipped on broken download, called %d times", wrappedCli.flushCalls.Load())
		}
	})
}

// Bug 2: Cancellable WaitContext wired into PipeBidirectional & tryCopyFromRawTCP, plus
// Bucket.WaitContext entry cancellation and contention refund safety.
func TestR2WaitContextCancellationKickBillingAndBucketContention(t *testing.T) {
	t.Run("KickDuringRateLimitWaitSkipsBillingAndRefundsNodeLimiter", func(t *testing.T) {
		for _, mode := range []string{"initialPayload", "rawTCP", "buffered"} {
			t.Run(mode, func(t *testing.T) {
				tr := stats.NewTracker(config.Default())
				entries, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{
					ID:         9001,
					UUIDOrPass: "b831381d-6324-4d53-ad4f-8cda48b30811",
					SpeedLimit: 1024,
				}})
				user := entries[0]
				nodeLim := limiter.NewBucketBps(1024) // 32 KiB => ~32s wait if not cancelled

				c1, c2 := net.Pipe()
				defer c1.Close()
				defer c2.Close()

				remLn, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer remLn.Close()

				var dstBytes atomic.Int64
				srvDone := make(chan struct{})
				go func() {
					defer close(srvDone)
					sc, aerr := remLn.Accept()
					if aerr != nil {
						return
					}
					defer sc.Close()
					if mode == "rawTCP" {
						// Remote sends 32 KiB download chunk -> exercises tryCopyFromRawTCP WaitContext!
						_, _ = sc.Write(bytes.Repeat([]byte("D"), 32*1024))
						time.Sleep(2 * time.Second)
						return
					}
					n, _ := io.Copy(io.Discard, sc)
					dstBytes.Add(n)
				}()

				remConn, err := net.Dial("tcp", remLn.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer remConn.Close()

				var cliReceived atomic.Int64
				if mode == "rawTCP" {
					go func() {
						n, _ := io.Copy(io.Discard, c2)
						cliReceived.Add(n)
					}()
				} else if mode == "buffered" {
					go func() {
						_, _ = c2.Write(bytes.Repeat([]byte("U"), 32*1024))
					}()
				}

				var initPayload []byte
				if mode == "initialPayload" {
					initPayload = bytes.Repeat([]byte("I"), 32*1024)
				}

				done := make(chan struct{})
				start := time.Now()
				go func() {
					defer close(done)
					PipeBidirectional(c1, remConn, initPayload, user, nodeLim, 30*time.Second, false)
				}()

				time.Sleep(60 * time.Millisecond)
				user.DisableAndKick()

				select {
				case <-done:
				case <-time.After(time.Second):
					t.Fatalf("%s: PipeBidirectional stayed asleep in rate limiter after DisableAndKick", mode)
				}
				if el := time.Since(start); el > 800*time.Millisecond {
					t.Fatalf("%s: expected instant wakeup on kick, took %v", mode, el)
				}

				_ = remConn.Close()
				_ = c1.Close()
				_ = c2.Close()

				// Verify kicked user was NOT billed for unsent bytes
				if delta := tr.HarvestTraffic(0); len(delta) != 0 {
					t.Fatalf("%s: kicked user was billed for unsent bytes: %+v", mode, delta)
				}
				if dstBytes.Load() != 0 || cliReceived.Load() != 0 {
					t.Fatalf("%s: unsent bytes leaked after kick: dst=%d cli=%d", mode, dstBytes.Load(), cliReceived.Load())
				}

				// Verify shared nodeLim refunded the ~32s reservation so other users aren't stalled
				probeStart := time.Now()
				if err := nodeLim.WaitContext(context.Background(), 64); err != nil {
					t.Fatal(err)
				}
				if probeElapsed := time.Since(probeStart); probeElapsed > 250*time.Millisecond {
					t.Fatalf("%s: shared nodeLim retained phantom debt (%v) after kick", mode, probeElapsed)
				}
			})
		}
	})

	t.Run("PeerAbortCancelsUploadRateLimitWaitWithoutBilling", func(t *testing.T) {
		tr := stats.NewTracker(config.Default())
		entries, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{
			ID:         9004,
			UUIDOrPass: "b831381d-6324-4d53-ad4f-8cda48b30811",
			SpeedLimit: 1024,
		}})
		user := entries[0]
		nodeLim := limiter.NewBucketBps(1024)

		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		remLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer remLn.Close()

		var remGot atomic.Int64
		go func() {
			sc, aerr := remLn.Accept()
			if aerr != nil {
				return
			}
			// Wait until upload is parked in WaitContext, then reset remote connection!
			time.Sleep(80 * time.Millisecond)
			_ = sc.(*net.TCPConn).SetLinger(0)
			_ = sc.Close()
		}()

		remConn, err := net.Dial("tcp", remLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer remConn.Close()

		go func() {
			_, _ = c2.Write(bytes.Repeat([]byte("P"), 32*1024))
		}()

		done := make(chan struct{})
		start := time.Now()
		go func() {
			defer close(done)
			PipeBidirectional(c1, remConn, nil, user, nodeLim, 30*time.Second, false)
		}()

		select {
		case <-done:
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("PipeBidirectional upload WaitContext did not cancel on broken download abort")
		}
		if el := time.Since(start); el > time.Second {
			t.Fatalf("peer abort took too long to cancel WaitContext: %v", el)
		}
		if delta := tr.HarvestTraffic(0); len(delta) != 0 || remGot.Load() != 0 {
			t.Fatalf("expected 0 billed/sent bytes on aborted WaitContext, got delta=%+v rem=%d", delta, remGot.Load())
		}
	})

	t.Run("HalfClosedRequestStillCompletesRateLimitedDownload", func(t *testing.T) {
		echoLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer echoLn.Close()
		wantResp := bytes.Repeat([]byte("R"), 16*1024)
		go func() {
			c, aerr := echoLn.Accept()
			if aerr != nil {
				return
			}
			defer c.Close()
			_, _ = io.ReadAll(c)
			_, _ = c.Write(wantResp)
		}()

		pLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pLn.Close()

		user := stats.NewUserEntry(9002, "b831381d-6324-4d53-ad4f-8cda48b30811", 512*1024, 0, 0, false)
		nodeLim := limiter.NewBucketBps(512 * 1024)

		go func() {
			cli, aerr := pLn.Accept()
			if aerr != nil {
				return
			}
			defer cli.Close()
			rem, derr := net.Dial("tcp", echoLn.Addr().String())
			if derr != nil {
				return
			}
			defer rem.Close()
			PipeBidirectional(cli, rem, nil, user, nodeLim, 10*time.Second, false)
		}()

		cli, err := net.Dial("tcp", pLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()

		if _, err := cli.Write([]byte("REQ")); err != nil {
			t.Fatal(err)
		}
		_ = cli.(*net.TCPConn).CloseWrite()

		got, err := io.ReadAll(cli)
		if err != nil {
			t.Fatalf("read half-closed response: %v", err)
		}
		if !bytes.Equal(got, wantResp) {
			t.Fatalf("response truncated on half-close with rate limit: got %d want %d", len(got), len(wantResp))
		}
	})

	t.Run("NoDisabledWatcherGoroutineLeak", func(t *testing.T) {
		baseG := runtime.NumGoroutine()
		user := stats.NewUserEntry(9003, "b831381d-6324-4d53-ad4f-8cda48b30811", 0, 0, 0, false)
		for i := 0; i < 20; i++ {
			c1, c2 := net.Pipe()
			r1, r2 := net.Pipe()
			_ = c2.Close()
			_ = r2.Close()
			PipeBidirectional(c1, r1, nil, user, nil, 5*time.Second, false)
			_ = c1.Close()
			_ = r1.Close()
		}
		time.Sleep(30 * time.Millisecond)
		if leaked := runtime.NumGoroutine() - baseG; leaked > 4 {
			t.Fatalf("DisabledDone watcher goroutines leaked: baseline=%d current=%d", baseG, runtime.NumGoroutine())
		}
	})

	t.Run("BucketWaitContextEntryCancelAndContentionRefund", func(t *testing.T) {
		// 1) Already-cancelled context MUST fail even when request fits inside the 250ms burst window!
		bBurst := limiter.NewBucketBps(1_000_000)
		cancelledCtx, cancel0 := context.WithCancel(context.Background())
		cancel0()
		if err := bBurst.WaitContext(cancelledCtx, 1024); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled even within burst window, got %v", err)
		}

		// 2) High-contention concurrent cancellation (exceeding 2s maxQueueDelayNano) neither drifts nor underflows!
		b := limiter.NewBucketBps(4096) // 16 KiB = 4s per worker
		ctx, cancel := context.WithCancel(context.Background())
		const workers = 32
		var wg sync.WaitGroup
		errs := make(chan error, workers)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs <- b.WaitContext(ctx, 16*1024)
			}()
		}
		time.Sleep(40 * time.Millisecond)
		cancelStart := time.Now()
		cancel()
		wg.Wait()
		if el := time.Since(cancelStart); el > 500*time.Millisecond {
			t.Fatalf("contended WaitContext took %v to unwind after cancel", el)
		}
		close(errs)
		for err := range errs {
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("expected context.Canceled from worker, got %v", err)
			}
		}

		// Verify no forward drift: a tiny 256B wait on fresh context must return promptly
		freshStart := time.Now()
		if err := b.WaitContext(context.Background(), 256); err != nil {
			t.Fatal(err)
		}
		if el := time.Since(freshStart); el > 200*time.Millisecond {
			t.Fatalf("Bucket drifted forward after concurrent cancel: 256B waited %v", el)
		}

		// Verify no underflow past 250ms burst floor: 2048B @ 4096 B/s = 500ms -> >= ~200ms after burst
		throttleStart := time.Now()
		if err := b.WaitContext(context.Background(), 2048); err != nil {
			t.Fatal(err)
		}
		if el := time.Since(throttleStart); el < 150*time.Millisecond {
			t.Fatalf("Bucket underflowed burst floor after concurrent cancel: 2048B @ 4096 B/s took only %v", el)
		}
	})
}

// Bug 3: SetReadDeadline / SetWriteDeadline calls are coalesced under load.
func TestR2DeadlineCoalescingReducesTimerChurn(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	r1, r2 := net.Pipe()
	defer r1.Close()
	defer r2.Close()

	cliCount := &deadlineCountConn{Conn: c1}
	remCount := &deadlineCountConn{Conn: r1}

	done := make(chan struct{})
	go func() {
		defer close(done)
		PipeBidirectional(cliCount, remCount, nil, nil, nil, 30*time.Second, false)
	}()

	const chunks = 200
	chunk := bytes.Repeat([]byte("X"), 512)
	wantBytes := chunks * len(chunk)
	recvDone := make(chan int, 1)
	go func() {
		buf := make([]byte, wantBytes)
		n, _ := io.ReadFull(r2, buf)
		_ = r2.Close()
		recvDone <- n
	}()

	for i := 0; i < chunks; i++ {
		if _, err := c2.Write(chunk); err != nil {
			t.Fatalf("chunk %d write failed: %v", i, err)
		}
	}
	_ = c2.Close()

	if got := <-recvDone; got != wantBytes {
		t.Fatalf("transferred %d bytes, want %d", got, wantBytes)
	}
	<-done
	if rCalls := cliCount.readDLCalls.Load(); rCalls > 5 {
		t.Fatalf("SetReadDeadline was not coalesced: %d calls for %d fast chunks", rCalls, chunks)
	}
	if wCalls := remCount.writeDLCalls.Load(); wCalls > 5 {
		t.Fatalf("SetWriteDeadline was not coalesced: %d calls for %d fast chunks", wCalls, chunks)
	}
}

// Bug 4: wsClientConn Close frame handling, socks5UDPPacketConn.ReadFrom short buffer,
// and SOCKS5 UDP ASSOCIATE domain BND.ADDR custom resolver priority.
func TestR2OutboundWSCloseShortBufferAndSOCKS5BNDResolver(t *testing.T) {
	t.Run("WSClientCloseFrameDrainsPayloadLatchesEOFAndRepliesClose", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		wsc := &wsClientConn{Conn: c1, br: bufio.NewReader(c1)}
		closeReplyCh := make(chan []byte, 1)
		peerDone := make(chan struct{})
		go func() {
			defer close(peerDone)
			// Single write so w.br buffers Data frame "abc" + Close frame (status 1000 + "bye!") + trailing "junk"
			wire := append([]byte(nil), 0x82, 0x03, 'a', 'b', 'c')
			wire = append(wire, 0x88, 0x06, 0x03, 0xE8, 'b', 'y', 'e', '!')
			wire = append(wire, 0x82, 0x04, 'j', 'u', 'n', 'k')
			_, _ = c2.Write(wire)

			_ = c2.SetReadDeadline(time.Now().Add(time.Second))
			var hdr [2]byte
			if _, err := io.ReadFull(c2, hdr[:]); err != nil {
				return
			}
			op := hdr[0] & 0x0F
			plen := int(hdr[1] & 0x7F)
			var mkey [4]byte
			if hdr[1]&0x80 != 0 {
				if _, err := io.ReadFull(c2, mkey[:]); err != nil {
					return
				}
			}
			payload := make([]byte, plen)
			if _, err := io.ReadFull(c2, payload); err != nil {
				return
			}
			if hdr[1]&0x80 != 0 {
				for i := range payload {
					payload[i] ^= mkey[i&3]
				}
			}
			if op == 0x8 {
				closeReplyCh <- payload
			}
		}()

		var buf [16]byte
		n, err := wsc.Read(buf[:])
		if err != nil || string(buf[:n]) != "abc" {
			t.Fatalf("expected data frame 'abc', got %q err=%v", buf[:n], err)
		}

		// Close frame read: drains 6-byte Close payload, sends Close reply, returns (0, io.EOF)
		n, err = wsc.Read(buf[:])
		if n != 0 || err != io.EOF {
			t.Fatalf("expected (0, io.EOF) on Close frame, got (%d, %v)", n, err)
		}

		select {
		case code := <-closeReplyCh:
			if !bytes.Equal(code, []byte{0x03, 0xE8}) {
				t.Fatalf("expected Close reply echoing status 1000, got %x", code)
			}
		case <-time.After(time.Second):
			t.Fatal("did not receive best-effort WebSocket Close reply")
		}

		// Subsequent Reads MUST return sticky (0, io.EOF) without reading trailing frames
		for i := 0; i < 3; i++ {
			n, err = wsc.Read(buf[:])
			if n != 0 || err != io.EOF {
				t.Fatalf("subsequent Read #%d after Close returned (%d, %v), want (0, io.EOF)", i+1, n, err)
			}
		}
		<-peerDone
	})

	t.Run("SOCKS5UDPPacketConnReadFromShortBuffer", func(t *testing.T) {
		relayPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer relayPC.Close()

		clientPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer clientPC.Close()

		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		spc := &socks5UDPPacketConn{
			PacketConn: clientPC,
			ctrlConn:   c1,
			relayAddr:  relayPC.LocalAddr().(*net.UDPAddr),
		}

		// Build SOCKS5 UDP packet from 198.51.100.42:5353 with 10-byte payload "0123456789"
		pkt := []byte{0x00, 0x00, 0x00, 0x01, 198, 51, 100, 42, 0x14, 0xE9}
		pkt = append(pkt, []byte("0123456789")...)
		if _, err := relayPC.WriteTo(pkt, clientPC.LocalAddr()); err != nil {
			t.Fatal(err)
		}

		_ = spc.SetReadDeadline(time.Now().Add(time.Second))
		shortBuf := make([]byte, 4)
		n, addr, err := spc.ReadFrom(shortBuf)
		if !errors.Is(err, io.ErrShortBuffer) {
			t.Fatalf("expected io.ErrShortBuffer on short buffer, got %v", err)
		}
		if n != 4 || string(shortBuf) != "0123" {
			t.Fatalf("expected 4 copied bytes '0123', got n=%d %q", n, shortBuf[:n])
		}
		if addr == nil || addr.String() != "198.51.100.42:5353" {
			t.Fatalf("unexpected source addr: %v", addr)
		}

		// Full buffer still returns nil error
		if _, err := relayPC.WriteTo(pkt, clientPC.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		fullBuf := make([]byte, 16)
		n2, addr2, err2 := spc.ReadFrom(fullBuf)
		if err2 != nil || n2 != 10 || string(fullBuf[:n2]) != "0123456789" || addr2.String() != "198.51.100.42:5353" {
			t.Fatalf("full ReadFrom failed: n=%d payload=%q addr=%v err=%v", n2, fullBuf[:n2], addr2, err2)
		}
	})

	t.Run("WSClientCloseFrameWhileWriteStalledDoesNotBlockRead", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		wsc := &wsClientConn{Conn: c1, br: bufio.NewReader(c1)}

		writeDone := make(chan struct{})
		go func() {
			defer close(writeDone)
			_, _ = wsc.Write([]byte("stalled-upload"))
		}()
		time.Sleep(40 * time.Millisecond) // writer holds writeMu on unbuffered net.Pipe

		// Send masked Close frame (status 1001 = 0x03 0xE9, mask = 1,2,3,4)
		go func() {
			_, _ = c2.Write([]byte{0x88, 0x82, 1, 2, 3, 4, 0x03 ^ 1, 0xE9 ^ 2})
		}()

		readDone := make(chan error, 1)
		go func() {
			var b [8]byte
			_, err := wsc.Read(b[:])
			readDone <- err
		}()

		select {
		case err := <-readDone:
			if err != io.EOF {
				t.Fatalf("expected io.EOF, got %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("wsClientConn.Read blocked on writeMu when handling Close frame")
		}
		_ = c1.Close()
		<-writeDone
	})

	t.Run("SOCKS5UDPAssociateDomainBNDAddrUsesCustomResolver", func(t *testing.T) {
		// Mock DNS server resolving "bnd-relay.test.invalid" -> 198.51.100.77 (distinct from 127.0.0.1 SOCKS5 TCP peer!)
		dnsPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer dnsPC.Close()

		var customQueries atomic.Int32
		go func() {
			buf := make([]byte, 512)
			for {
				n, addr, rerr := dnsPC.ReadFrom(buf)
				if rerr != nil {
					return
				}
				customQueries.Add(1)
				resp := make([]byte, 0, n+32)
				resp = append(resp, buf[0], buf[1], 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
				resp = append(resp, buf[12:n]...)
				resp = append(resp, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04)
				resp = append(resp, 198, 51, 100, 77)
				_, _ = dnsPC.WriteTo(resp, addr)
			}
		}()

		socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer socksLn.Close()
		holdCh := make(chan struct{})
		defer close(holdCh)

		const bndDomain = "bnd-relay.test.invalid"
		const relayPort = 54321
		go func() {
			c, aerr := socksLn.Accept()
			if aerr != nil {
				return
			}
			defer c.Close()
			buf := make([]byte, 64)
			_, _ = c.Read(buf)
			_, _ = c.Write([]byte{0x05, 0x00})
			_, _ = c.Read(buf)

			reply := make([]byte, 0, 7+len(bndDomain))
			reply = append(reply, 0x05, 0x00, 0x00, 0x03, byte(len(bndDomain)))
			reply = append(reply, bndDomain...)
			var pb [2]byte
			binary.BigEndian.PutUint16(pb[:], uint16(relayPort))
			reply = append(reply, pb[:]...)
			_, _ = c.Write(reply)
			<-holdCh
		}()

		res := dns.NewResolver("", "", []string{dnsPC.LocalAddr().String()}, "ipv4_only")
		route := acl.OutboundTarget{
			Action: acl.ActionProxy,
			Outbounds: []acl.OutboundNode{
				{Type: "socks5", Server: "127.0.0.1", Port: socksLn.Addr().(*net.TCPAddr).Port},
			},
		}
		pc, err := DialUDPForRoute(context.Background(), route, false, res)
		if err != nil {
			t.Fatalf("DialUDPForRoute failed: %v", err)
		}
		defer pc.Close()

		if customQueries.Load() == 0 {
			t.Fatal("expected custom dns.Resolver to be queried for SOCKS5 domain BND.ADDR before DefaultResolver")
		}
		spc, ok := pc.(*socks5UDPPacketConn)
		if !ok || spc.relayAddr == nil || spc.relayAddr.String() != "198.51.100.77:54321" {
			t.Fatalf("expected relayAddr 198.51.100.77:54321 from custom resolver, got %+v", pc)
		}
	})
}
