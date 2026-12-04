package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// UDP exchange must ignore stray / forged replies (wrong ID or question) and keep waiting for the
// genuine answer instead of failing (and negatively caching) on the first bad packet.
func TestExchangeUDPIgnoresMismatchedReplies(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			req := append([]byte(nil), buf[:n]...)
			good := buildMockDNSResponse(req, [4]byte{203, 0, 113, 7}, [16]byte{})

			badID := append([]byte(nil), good...)
			binary.BigEndian.PutUint16(badID[0:2], binary.BigEndian.Uint16(good[0:2])^0xFFFF)
			_, _ = pc.WriteTo(badID, addr)

			// Same ID but different question name (forged answer for another domain).
			otherReq, _, _ := encodeDNSQuery("evil.example", qTypeA)
			copy(otherReq[0:2], req[0:2])
			_, _ = pc.WriteTo(buildMockDNSResponse(otherReq, [4]byte{6, 6, 6, 6}, [16]byte{}), addr)

			_, _ = pc.WriteTo([]byte{0x01, 0x02}, addr) // garbage
			time.Sleep(20 * time.Millisecond)
			_, _ = pc.WriteTo(good, addr)
		}
	}()

	r := NewResolver("", "", []string{pc.LocalAddr().String()}, "ipv4_only")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addrs, err := r.ResolveAll(ctx, "good.example", 0, false)
	if err != nil {
		t.Fatalf("resolve failed despite genuine reply: %v", err)
	}
	if len(addrs) != 1 || addrs[0] != netip.MustParseAddr("203.0.113.7") {
		t.Fatalf("unexpected answer %v", addrs)
	}
}

func TestUpstreamQuerySemaphoreFailsFast(t *testing.T) {
	// Blackhole UDP server: never answers, so the first query holds its slot.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	r := NewResolver("", "", []string{pc.LocalAddr().String()}, "ipv4_only")
	r.upstreamSem = make(chan struct{}, 1)

	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = r.ResolveAll(ctx, "slow-1.example", 0, false)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for len(r.upstreamSem) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("first query never acquired the upstream slot")
		}
		time.Sleep(5 * time.Millisecond)
	}

	start := time.Now()
	_, err = r.ResolveAll(context.Background(), "slow-2.example", 0, false)
	if !errors.Is(err, errDNSBusy) {
		t.Fatalf("expected errDNSBusy, got %v", err)
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("busy rejection was not fail-fast: %v", time.Since(start))
	}
	// Busy rejections must not be negatively cached.
	r.cacheMu.RLock()
	for k := range r.negCache {
		if k.domain == "slow-2.example" {
			r.cacheMu.RUnlock()
			t.Fatal("errDNSBusy was negatively cached")
		}
	}
	r.cacheMu.RUnlock()

	<-firstDone
	if n := len(r.upstreamSem); n != 0 {
		t.Fatalf("upstream slot leaked: %d in use", n)
	}
}

func TestDNSErrorsRedactDoHTokens(t *testing.T) {
	// Closed port -> connection refused; the error must not leak path/query secrets.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	doh := "https://" + addr + "/SECRET-PATH-TOKEN/dns-query?key=SECRETQUERY"
	r := NewResolver("", "", []string{doh, "udp://127.0.0.1:1"}, "ipv4_only")
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	_, err = r.ResolveAll(ctx, "leak.example", 0, false)
	if err == nil {
		t.Fatal("expected resolution failure")
	}
	msg := err.Error()
	if strings.Contains(msg, "SECRET") {
		t.Fatalf("error leaks DoH secret: %s", msg)
	}

	if got := redactServer(doh); got != "https://"+addr+"/[redacted]" {
		t.Fatalf("redactServer=%q", got)
	}
	if got := redactServer("https://dns.google"); got != "https://dns.google" {
		t.Fatalf("redactServer bare host=%q", got)
	}
	if got := redactServer("1.1.1.1:53"); got != "1.1.1.1:53" {
		t.Fatalf("redactServer plain=%q", got)
	}
}
