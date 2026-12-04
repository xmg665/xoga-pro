package stats

import (
	"bufio"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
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

type trackingCloser struct {
	closed atomic.Bool
}

func (c *trackingCloser) Close() error {
	c.closed.Store(true)
	return nil
}

func TestR3AtomicQuotaReenableAndSubStreamQuotaEnforcement(t *testing.T) {
	t.Run("AcquireSubStreamChecksExhaustedQuota", func(t *testing.T) {
		u := NewUserEntry(101, "secret-101", 0, 0, 4, false)
		u.SetRemainingQuota(512)

		if err := u.AcquireSubStream(); err != nil {
			t.Fatalf("expected substream with remaining quota to succeed, got %v", err)
		}
		u.ReleaseSubStream()

		// Simulate transient race window where quotaRem <= 0 before disabled flag is stored.
		u.quotaRem.Store(0)
		if u.IsDisabled() {
			t.Fatal("expected disabled=false for race-window simulation")
		}
		if err := u.AcquireSubStream(); err != ErrUserDisabled {
			t.Fatalf("expected AcquireSubStream to reject quotaRem==0 with ErrUserDisabled, got %v", err)
		}
		if got := u.activeTCP.Load(); got != 0 {
			t.Fatalf("rejected AcquireSubStream leaked activeTCP=%d", got)
		}

		// Also verify negative quotaRem and full AddDownload exhaustion.
		u.SetRemainingQuota(256)
		u.AddDownload(300)
		if err := u.AcquireSubStream(); err != ErrUserDisabled {
			t.Fatalf("expected ErrUserDisabled after quota exhaustion, got %v", err)
		}
	})

	t.Run("ReenableRefusesOverQuotaUser", func(t *testing.T) {
		u := NewUserEntry(102, "secret-102", 0, 0, 0, false)
		u.SetRemainingQuota(1024)
		u.AddUpload(1024)
		if !u.IsDisabled() {
			t.Fatal("expected user to be disabled after exhausting 1024B quota")
		}
		genBefore := u.quotaGen.Load()

		// Reenable() must refuse while hasQuota && quotaRem <= 0.
		u.Reenable()
		if !u.IsDisabled() {
			t.Fatal("Reenable() falsely re-enabled user with quotaRem == 0")
		}
		if got := u.quotaGen.Load(); got != genBefore {
			t.Fatalf("refused Reenable() bumped quotaGen from %d to %d", genBefore, got)
		}

		u.AddDownload(128) // quotaRem < 0
		u.Reenable()
		if !u.IsDisabled() {
			t.Fatal("Reenable() falsely re-enabled user with quotaRem < 0")
		}

		// Once quota is replenished (> 0) or switched to unlimited (< 0), re-enable succeeds with single gen bump.
		u.setRemainingQuotaAndReenable(4096)
		if u.IsDisabled() {
			t.Fatal("expected user to be re-enabled after positive quota replenishment")
		}
		if got := u.quotaGen.Load(); got != genBefore+1 {
			t.Fatalf("expected single quotaGen increment (+1), got %d -> %d", genBefore, got)
		}

		u.DisableAndKick()
		genBeforeUnlimited := u.quotaGen.Load()
		u.setRemainingQuotaAndReenable(-1)
		if u.IsDisabled() || u.hasQuota.Load() {
			t.Fatalf("expected unlimited user to be enabled with hasQuota=false (disabled=%v hasQuota=%v)", u.IsDisabled(), u.hasQuota.Load())
		}
		if got := u.quotaGen.Load(); got != genBeforeUnlimited+1 {
			t.Fatalf("expected single quotaGen increment (+1) for unlimited transition, got %d -> %d", genBeforeUnlimited, got)
		}
	})

	t.Run("ConcurrentReconcileUsersAndTrafficDrainRace", func(t *testing.T) {
		tr := NewTracker(config.Default())
		const uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
		entries, _, _, _ := tr.ReconcileUsers([]SyncUserSpec{
			{ID: 1, UUIDOrPass: uuid, RemainBytes: 1000},
		})
		u := entries[0]

		for iter := 0; iter < 1000; iter++ {
			// Reset harvested traffic so panel RemainBytes controls fresh budget each round.
			_ = tr.HarvestTraffic(0)
			tr.ReconcileUsers([]SyncUserSpec{
				{ID: 1, UUIDOrPass: uuid, RemainBytes: 2000},
			})

			cl := &trackingCloser{}
			cid, err := u.AcquireSession(netip.MustParseAddr("1.2.3.4"), 60, nil, cl)
			if err != nil {
				t.Fatalf("iter %d: AcquireSession failed on fresh quota: %v", iter, err)
			}

			var wg sync.WaitGroup
			wg.Add(3)
			go func() {
				defer wg.Done()
				// Reconcile grants 4000 total bytes while traffic workers drain >= 4000 bytes!
				tr.ReconcileUsers([]SyncUserSpec{
					{ID: 1, UUIDOrPass: uuid, RemainBytes: 4000},
				})
			}()
			go func() {
				defer wg.Done()
				for i := 0; i < 25; i++ {
					u.AddUpload(100)
				}
			}()
			go func() {
				defer wg.Done()
				for i := 0; i < 25; i++ {
					u.AddDownload(100)
				}
			}()
			wg.Wait()

			// Total accrued traffic is 5000 bytes against panel RemainBytes 4000 -> quotaRem MUST equal -1000 and user MUST be disabled & kicked!
			if !u.hasQuota.Load() || u.quotaRem.Load() != -1000 {
				t.Fatalf("iter %d: expected exact quotaRem == -1000 after draining 5000B against 4000B cap, got hasQuota=%v quotaRem=%d",
					iter, u.hasQuota.Load(), u.quotaRem.Load())
			}
			if !u.IsDisabled() {
				t.Fatalf("iter %d: race left exhausted user (quotaRem=%d) enabled!", iter, u.quotaRem.Load())
			}
			if !cl.closed.Load() {
				t.Fatalf("iter %d: race cancelled disableOnQuotaExhausted kick; active session remained open!", iter)
			}
			if err := u.AcquireSubStream(); err != ErrUserDisabled {
				t.Fatalf("iter %d: expected AcquireSubStream to return ErrUserDisabled, got %v", iter, err)
			}
			u.ReleaseSession(cid)
		}
	})

	t.Run("HarvestAndRollbackPreserveExactAnchoredQuota", func(t *testing.T) {
		tr := NewTracker(config.Default())
		const uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
		entries, _, _, _ := tr.ReconcileUsers([]SyncUserSpec{
			{ID: 7, UUIDOrPass: uuid, RemainBytes: 10_000},
		})
		u := entries[0]

		u.AddUpload(3_000)
		u.AddDownload(1_000)
		if got := u.quotaRem.Load(); got != 6_000 {
			t.Fatalf("expected quotaRem=6000, got %d", got)
		}

		// Harvest 4,000B, then simulate failed PushTraffic -> RollbackTraffic restores unpushed bytes.
		batch := tr.HarvestTraffic(0)
		tr.RollbackTraffic(batch)

		// Panel pull runs while push failed (panel still reports 10,000B) -> remaining must stay 6,000B!
		tr.ReconcileUsers([]SyncUserSpec{
			{ID: 7, UUIDOrPass: uuid, RemainBytes: 10_000},
		})
		if got := u.quotaRem.Load(); got != 6_000 || u.IsDisabled() {
			t.Fatalf("after RollbackTraffic + ReconcileUsers: got quotaRem=%d disabled=%v, want 6000/false", got, u.IsDisabled())
		}

		// Now harvest & succeed pushing 4,000B -> panel updates RemainBytes to 6,000B -> remaining stays 6,000B!
		_ = tr.HarvestTraffic(0)
		tr.ReconcileUsers([]SyncUserSpec{
			{ID: 7, UUIDOrPass: uuid, RemainBytes: 6_000},
		})
		if got := u.quotaRem.Load(); got != 6_000 || u.IsDisabled() {
			t.Fatalf("after successful push + ReconcileUsers: got quotaRem=%d disabled=%v, want 6000/false", got, u.IsDisabled())
		}
	})
}
