package relay

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/stats"
)

type closeTrackConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *closeTrackConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// Fix 3: When a user is kicked mid-stream (`<-user.DisabledDone()`), PipeBidirectional must set
// abortUpload + abortDownload, cancel relayCtx, AND immediately close both clientConn and remoteConn
// so half-closed uploads or untracked mux substreams close remoteConn in milliseconds instead of
// lingering up to idleTimeout (300s).
func TestR3PipeBidirectionalMidStreamKickClosesBothConnsImmediately(t *testing.T) {
	for _, tc := range []struct {
		name           string
		enableZeroCopy bool
	}{
		{name: "RawTCPCopy", enableZeroCopy: false},
		{name: "SpliceZeroCopy", enableZeroCopy: true},
	} {
		t.Run("HalfClosedClientUpload_"+tc.name, func(t *testing.T) {
			tr := stats.NewTracker(config.Default())
			users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{
				ID:         3001,
				UUIDOrPass: "b831381d-6324-4d53-ad4f-8cda48b30811",
			}})
			user := users[0]

			remLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer remLn.Close()

			remSawClientEOF := make(chan struct{})
			holdRem := make(chan struct{})
			defer close(holdRem)
			go func() {
				sc, aerr := remLn.Accept()
				if aerr != nil {
					return
				}
				defer sc.Close()
				// Read client request + FIN (CloseWrite) forwarded by upload goroutine.
				data, rerr := io.ReadAll(sc)
				if rerr != nil || string(data) != "GET /longpoll HTTP/1.1\r\n\r\n" {
					return
				}
				close(remSawClientEOF)
				// Hold remote write half open silently until subtest teardown unless remoteConn is closed by kick!
				<-holdRem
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
			defer extCli.Close()
			srvCli := <-srvCliCh
			defer srvCli.Close()

			remConn, err := net.Dial("tcp", remLn.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer remConn.Close()

			relayDone := make(chan struct{})
			go func() {
				defer close(relayDone)
				PipeBidirectional(srvCli, remConn, nil, user, nil, 300*time.Second, tc.enableZeroCopy)
			}()

			// Client sends request and half-closes upload; upload goroutine finishes and exits, leaving
			// ONLY download parked on silent remConn with a 300s idleTimeout!
			if _, err := extCli.Write([]byte("GET /longpoll HTTP/1.1\r\n\r\n")); err != nil {
				t.Fatal(err)
			}
			if err := extCli.(*net.TCPConn).CloseWrite(); err != nil {
				t.Fatal(err)
			}

			select {
			case <-remSawClientEOF:
			case <-time.After(2 * time.Second):
				t.Fatal("remote server did not receive client request + half-close")
			}

			// Kick user mid-stream without having registered srvCli/remConn in user.activeConns.
			kickAt := time.Now()
			user.DisableAndKick()

			select {
			case <-relayDone:
				if el := time.Since(kickAt); el > 500*time.Millisecond {
					t.Fatalf("PipeBidirectional took %v after DisableAndKick (want <500ms)", el)
				}
			case <-time.After(1500 * time.Millisecond):
				t.Fatal("PipeBidirectional lingered on half-closed stream after mid-stream DisableAndKick!")
			}

			// Verify both remConn and srvCli were closed immediately by the <-dc watcher!
			if _, err := remConn.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("expected remConn to be closed on kick, Write err = %v", err)
			}
			_ = extCli.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			if _, err := extCli.Read(make([]byte, 1)); err == nil {
				t.Fatal("expected extCli to observe immediate EOF/close on kick")
			}
		})
	}

	t.Run("UntrackedMuxSubstreamClosesClientAndRemoteImmediately", func(t *testing.T) {
		tr := stats.NewTracker(config.Default())
		users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{
			ID:         3002,
			UUIDOrPass: "b831381d-6324-4d53-ad4f-8cda48b30812",
		}})
		user := users[0]

		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		r1, r2 := net.Pipe()
		defer r1.Close()
		defer r2.Close()

		muxCli := &closeTrackConn{Conn: c1}
		muxRem := &closeTrackConn{Conn: r1}

		relayDone := make(chan struct{})
		go func() {
			defer close(relayDone)
			PipeBidirectional(muxCli, muxRem, nil, user, nil, 300*time.Second, false)
		}()

		time.Sleep(40 * time.Millisecond)
		kickAt := time.Now()
		user.DisableAndKick()

		select {
		case <-relayDone:
			if el := time.Since(kickAt); el > 500*time.Millisecond {
				t.Fatalf("mux PipeBidirectional took %v after DisableAndKick", el)
			}
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("mux substream PipeBidirectional lingered after mid-stream DisableAndKick!")
		}

		if !muxCli.closed.Load() {
			t.Fatal("expected mux clientConn.Close() to be called immediately on kick")
		}
		if !muxRem.closed.Load() {
			t.Fatal("expected mux remoteConn.Close() to be called immediately on kick")
		}
	})
}

func findLocalNonLoopbackIPv4() net.IP {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, aerr := iface.Addrs()
		if aerr != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip4 := ip.To4(); ip4 != nil && !ip4.IsLoopback() && !ip4.IsUnspecified() && !ip4.IsLinkLocalUnicast() {
				return ip4
			}
		}
	}
	return nil
}

// Fix 4: A local SOCKS5 proxy on 127.0.0.1 returning a non-loopback BND.ADDR in UDP ASSOCIATE must
// bind its local UDP socket to 0.0.0.0:0 / [::]:0 (keyed off bndIP.IsLoopback(), NOT peerIP.IsLoopback())
// so sending UDP datagrams to BND.ADDR succeeds without Linux EINVAL.
func TestR3SOCKS5UDPAssociateLoopbackPeerWithNonLoopbackBNDAddr(t *testing.T) {
	t.Run("NonLoopbackBNDAddrBindsWildcardAndRelaysWithoutEINVAL", func(t *testing.T) {
		// If the host has a non-loopback interface IPv4, run a real UDP echo relay on that IP to
		// prove WriteTo + ReadFrom succeed end-to-end without Linux sendto EINVAL!
		nonLoopIP := findLocalNonLoopbackIPv4()
		var relayUDP net.PacketConn
		bndIP := net.IPv4(198, 51, 100, 88)
		bndPort := 54321

		if nonLoopIP != nil {
			pc, err := net.ListenPacket("udp4", net.JoinHostPort(nonLoopIP.String(), "0"))
			if err == nil {
				relayUDP = pc
				defer relayUDP.Close()
				bndIP = nonLoopIP
				bndPort = relayUDP.LocalAddr().(*net.UDPAddr).Port
				go func() {
					buf := make([]byte, 2048)
					for {
						n, clientAddr, rerr := relayUDP.ReadFrom(buf)
						if rerr != nil {
							return
						}
						if n < 10 || buf[2] != 0x00 || buf[3] != 0x01 {
							continue
						}
						// Echo SOCKS5 UDP datagram back with "pong:" prefix on payload.
						out := make([]byte, 0, n+5)
						out = append(out, buf[:10]...)
						out = append(out, "pong:"...)
						out = append(out, buf[10:n]...)
						_, _ = relayUDP.WriteTo(out, clientAddr)
					}
				}()
			}
		}

		socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer socksLn.Close()

		holdCtrl := make(chan struct{})
		defer close(holdCtrl)
		go func() {
			c, aerr := socksLn.Accept()
			if aerr != nil {
				return
			}
			defer c.Close()
			buf := make([]byte, 64)
			if _, rerr := c.Read(buf); rerr != nil {
				return
			}
			_, _ = c.Write([]byte{0x05, 0x00})
			if _, rerr := c.Read(buf); rerr != nil {
				return
			}
			var reply [10]byte
			reply[0], reply[1], reply[2], reply[3] = 0x05, 0x00, 0x00, 0x01
			copy(reply[4:8], bndIP.To4())
			binary.BigEndian.PutUint16(reply[8:10], uint16(bndPort))
			_, _ = c.Write(reply[:])
			<-holdCtrl
		}()

		route := acl.OutboundTarget{
			Action: acl.ActionProxy,
			Outbounds: []acl.OutboundNode{
				{Type: "socks5", Server: "127.0.0.1", Port: socksLn.Addr().(*net.TCPAddr).Port},
			},
		}
		pc, err := DialUDPForRoute(context.Background(), route, false, nil)
		if err != nil {
			t.Fatalf("DialUDPForRoute failed: %v", err)
		}
		defer pc.Close()

		localUA, ok := pc.LocalAddr().(*net.UDPAddr)
		if !ok || !localUA.IP.IsUnspecified() {
			t.Fatalf("expected wildcard local UDP bind (0.0.0.0) for non-loopback BND.ADDR %s, got %v", bndIP, pc.LocalAddr())
		}

		if relayUDP != nil {
			dst := &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}
			if _, err := pc.WriteTo([]byte("hello"), dst); err != nil {
				t.Fatalf("WriteTo non-loopback BND.ADDR %s:%d failed (EINVAL regression?): %v", bndIP, bndPort, err)
			}
			_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
			got := make([]byte, 64)
			n, from, err := pc.ReadFrom(got)
			if err != nil {
				t.Fatalf("ReadFrom SOCKS5 UDP relay failed: %v", err)
			}
			if string(got[:n]) != "pong:hello" || from.String() != dst.String() {
				t.Fatalf("ReadFrom = (%q, %v), want (%q, %v)", got[:n], from, "pong:hello", dst)
			}
		}
	})

	t.Run("LoopbackBNDAddrStillBindsLoopback", func(t *testing.T) {
		relayUDP, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer relayUDP.Close()
		relayPort := relayUDP.LocalAddr().(*net.UDPAddr).Port

		go func() {
			buf := make([]byte, 2048)
			for {
				n, clientAddr, rerr := relayUDP.ReadFrom(buf)
				if rerr != nil {
					return
				}
				if n >= 10 {
					_, _ = relayUDP.WriteTo(buf[:n], clientAddr)
				}
			}
		}()

		socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer socksLn.Close()

		holdCtrl := make(chan struct{})
		defer close(holdCtrl)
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
			// Return 0.0.0.0:<port> so bndIP inherits 127.0.0.1 from peerIP and binds 127.0.0.1:0!
			var reply [10]byte
			reply[0], reply[1], reply[2], reply[3] = 0x05, 0x00, 0x00, 0x01
			binary.BigEndian.PutUint16(reply[8:10], uint16(relayPort))
			_, _ = c.Write(reply[:])
			<-holdCtrl
		}()

		route := acl.OutboundTarget{
			Action: acl.ActionProxy,
			Outbounds: []acl.OutboundNode{
				{Type: "socks5", Server: "127.0.0.1", Port: socksLn.Addr().(*net.TCPAddr).Port},
			},
		}
		pc, err := DialUDPForRoute(context.Background(), route, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()

		localUA, ok := pc.LocalAddr().(*net.UDPAddr)
		if !ok || !localUA.IP.IsLoopback() {
			t.Fatalf("expected loopback local UDP bind (127.0.0.1) for loopback BND.ADDR, got %v", pc.LocalAddr())
		}
		dst := &net.UDPAddr{IP: net.IPv4(8, 8, 4, 4), Port: 53}
		if _, err := pc.WriteTo([]byte("loop-ok"), dst); err != nil {
			t.Fatal(err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		got := make([]byte, 32)
		n, from, err := pc.ReadFrom(got)
		if err != nil || string(got[:n]) != "loop-ok" || from.String() != dst.String() {
			t.Fatalf("loopback ReadFrom = (%q, %v, %v)", got[:n], from, err)
		}
	})
}
