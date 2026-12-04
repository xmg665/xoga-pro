package stats

import (
	"bufio"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/xmg665/xoga/internal/config"
)

func TestR2HarvestTrafficCoalescesDuplicateUserIDDeterministically(t *testing.T) {
	tr := NewTracker(config.Default())

	// Seed users 20, 5, 12
	entries, _, _, _ := tr.ReconcileUsers([]SyncUserSpec{
		{ID: 20, UUIDOrPass: "u20-v1"},
		{ID: 5, UUIDOrPass: "u5-v1"},
		{ID: 12, UUIDOrPass: "u12-v1"},
	})
	byID := make(map[int]*UserEntry, len(entries))
	for _, u := range entries {
		byID[u.ID] = u
	}

	// Keep active sessions on user 20 and user 5 so retired entries stay alive across kick/rotation.
	if _, err := byID[20].AcquireSession(netip.Addr{}, 60, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := byID[5].AcquireSession(netip.Addr{}, 60, nil, nil); err != nil {
		t.Fatal(err)
	}

	byID[20].AddUpload(10_000)
	byID[20].AddDownload(20_000)
	byID[5].AddUpload(1_000)
	byID[5].AddDownload(2_000)

	// Reconcile: kick user 20 (moves 10k/20k into retiredTraffic and entry into retiredUsers),
	// rotate user 5 (carries 1k/2k to new entry and moves old entry into retiredUsers), keep user 12.
	entries2, _, _, _ := tr.ReconcileUsers([]SyncUserSpec{
		{ID: 5, UUIDOrPass: "u5-v2"},
		{ID: 12, UUIDOrPass: "u12-v1"},
	})

	// Late trailing bytes arrive on kicked user 20 and rotated old user 5.
	byID[20].AddUpload(300)
	byID[20].AddDownload(400)
	byID[20].ReleaseSession(0)

	byID[5].AddUpload(700)
	byID[5].AddDownload(800)
	byID[5].ReleaseSession(0)

	// User 20 is re-added on a subsequent sync before PushTraffic runs, and accrues new active traffic!
	entries3, _, _, _ := tr.ReconcileUsers([]SyncUserSpec{
		{ID: 5, UUIDOrPass: "u5-v2"},
		{ID: 12, UUIDOrPass: "u12-v1"},
		{ID: 20, UUIDOrPass: "u20-v2"},
	})
	_ = entries2
	for _, u := range entries3 {
		switch u.ID {
		case 5:
			u.AddUpload(50)
			u.AddDownload(60)
		case 12:
			u.AddUpload(900)
			u.AddDownload(100)
		case 20:
			u.AddUpload(11)
			u.AddDownload(22)
		}
	}
	// Also simulate a rolled-back unmatched delta in retiredTraffic for user 12.
	tr.retiredMu.Lock()
	tr.retiredTraffic = append(tr.retiredTraffic, TrafficDelta{UserID: 12, Upload: 100, Download: 50})
	tr.retiredMu.Unlock()

	got := tr.HarvestTraffic(0)
	want := []TrafficDelta{
		{UserID: 5, Upload: 1750, Download: 2860},
		{UserID: 12, Upload: 1000, Download: 150},
		{UserID: 20, Upload: 10311, Download: 20422},
	}
	if len(got) != len(want) {
		t.Fatalf("HarvestTraffic emitted %d entries (expected %d coalesced entries): %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("index %d: got %+v, want %+v (full=%+v)", i, got[i], want[i], got)
		}
	}
}

func TestR2ReadRESPLineBulkStringBounds(t *testing.T) {
	errCases := []struct {
		name string
		raw  string
	}{
		{name: "neg-two", raw: "$-2\r\n"},
		{name: "neg-large", raw: "$-999999\r\n"},
		{name: "over-4mib", raw: "$4194305\r\n"},
		{name: "huge-1gib", raw: "$1073741824\r\n"},
		{name: "overflow-int", raw: "$99999999999999999999999999999\r\n"},
		{name: "non-numeric", raw: "$notanumber\r\n"},
		{name: "bad-crlf", raw: "$5\r\nhelloXX"},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			br := bufio.NewReader(strings.NewReader(tc.raw))
			if got, err := readRESPLine(br); err == nil {
				t.Fatalf("expected error for %q, got %q", tc.raw, got)
			}
		})
	}

	// Null bulk string ($-1)
	if got, err := readRESPLine(bufio.NewReader(strings.NewReader("$-1\r\n"))); err != nil || got != "$-1" {
		t.Fatalf("expected $-1 nil, got %q err=%v", got, err)
	}
	// Empty bulk string ($0)
	if got, err := readRESPLine(bufio.NewReader(strings.NewReader("$0\r\n\r\n"))); err != nil || got != "" {
		t.Fatalf("expected empty bulk string, got %q err=%v", got, err)
	}
	// Valid bulk string
	if got, err := readRESPLine(bufio.NewReader(strings.NewReader("$5\r\nhello\r\n"))); err != nil || got != "hello" {
		t.Fatalf("expected \"hello\", got %q err=%v", got, err)
	}

	// Rogue Redis TCP server replying with a 1 GiB bulk length must fail cleanly without OOM.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var sink [256]byte
				_, _ = conn.Read(sink[:])
				_, _ = conn.Write([]byte("$1073741824\r\n"))
			}(c)
		}
	}()

	cfg := config.Default()
	cfg.RedisIPLimitEnable = true
	cfg.RedisIPLimitAddr = ln.Addr().String()
	lim := newRedisIPLimiter(cfg)
	if _, err := lim.CheckAndTouch(1, "1.2.3.4", 2, 60); err == nil {
		t.Fatal("expected error from rogue oversized Redis bulk string")
	}
}
