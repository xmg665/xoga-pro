package stats

import (
	"bufio"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xmg665/xoga/internal/config"
)

func sumHarvest(deltas []TrafficDelta, id int) (up, down int64) {
	for _, d := range deltas {
		if d.UserID == id {
			up += d.Upload
			down += d.Download
		}
	}
	return
}

// #18: bytes added to a kicked/removed entry by still-closing relays must be harvested.
func TestRetiredEntryTrafficAfterKickIsHarvested(t *testing.T) {
	tr := NewTracker(config.Default())
	entries, _, _, _ := tr.ReconcileUsers([]SyncUserSpec{{ID: 7, UUIDOrPass: "pw-7"}})
	u := entries[0]
	if _, err := u.AcquireSession(netip.Addr{}, 60, nil, nil); err != nil {
		t.Fatal(err)
	}
	u.AddUpload(100)

	// Panel removes the user: final bytes captured, sessions kicked.
	tr.ReconcileUsers(nil)
	// In-flight relay copies finish after the kick and still account bytes on the old entry.
	u.AddUpload(50)
	u.AddDownload(25)

	up, down := sumHarvest(tr.HarvestTraffic(0), 7)
	if up != 150 || down != 25 {
		t.Fatalf("expected 150/25 harvested (pre+post kick), got %d/%d", up, down)
	}
	// Still one open session: the entry must be retained for more late bytes.
	u.AddDownload(10)
	u.ReleaseSession(0)
	if _, down := sumHarvest(tr.HarvestTraffic(0), 7); down != 10 {
		t.Fatalf("late bytes after first harvest lost: got down=%d", down)
	}
	tr.retiredMu.Lock()
	n := len(tr.retiredUsers)
	tr.retiredMu.Unlock()
	if n != 0 {
		t.Fatalf("drained retired entry must be dropped, %d retained", n)
	}
}

func TestRotatedEntryTrafficAfterKickIsHarvested(t *testing.T) {
	tr := NewTracker(config.Default())
	entries, _, _, _ := tr.ReconcileUsers([]SyncUserSpec{{ID: 9, UUIDOrPass: "old-secret"}})
	old := entries[0]
	if _, err := old.AcquireSession(netip.Addr{}, 60, nil, nil); err != nil {
		t.Fatal(err)
	}
	old.AddUpload(1000)
	entries, _, updated, _ := tr.ReconcileUsers([]SyncUserSpec{{ID: 9, UUIDOrPass: "new-secret"}})
	if updated != 1 || entries[0] == old {
		t.Fatal("expected credential rotation to swap the entry")
	}
	old.AddUpload(300) // late bytes on the kicked entry
	old.ReleaseSession(0)
	entries[0].AddDownload(5)

	up, down := sumHarvest(tr.HarvestTraffic(0), 9)
	if up != 1300 || down != 5 {
		t.Fatalf("expected 1300/5, got %d/%d", up, down)
	}
	if up, down := sumHarvest(tr.HarvestTraffic(0), 9); up != 0 || down != 0 {
		t.Fatalf("double harvest: %d/%d", up, down)
	}
}

func TestRetiredEntryDroppedAfterMaxAge(t *testing.T) {
	tr := NewTracker(config.Default())
	u := NewUserEntry(3, "x", 0, 0, 0, false)
	u.activeTCP.Store(1) // leaked counter never released
	tr.retireEntry(3, u)
	tr.retiredMu.Lock()
	tr.retiredUsers[0].retired = time.Now().Add(-retiredUserMaxAge - time.Second)
	tr.retiredMu.Unlock()
	u.AddUpload(4)
	if up, _ := sumHarvest(tr.HarvestTraffic(0), 3); up != 4 {
		t.Fatalf("final swap missing: %d", up)
	}
	tr.retiredMu.Lock()
	defer tr.retiredMu.Unlock()
	if len(tr.retiredUsers) != 0 {
		t.Fatal("stale retired entry not dropped")
	}
}

// #19a: the connecting IP present in the panel alive list must not count against itself.
func TestDeviceLimitDoesNotCountConnectingIPTwice(t *testing.T) {
	u := NewUserEntry(1, "p", 0, 2, 0, false)
	u.SetRemoteAliveIPs([]string{"1.1.1.1", "2.2.2.2"})
	// 2.2.2.2 is already one of the 2 cluster devices; reconnecting here must be allowed.
	if err := u.checkAndTouchIP(netip.MustParseAddr("2.2.2.2"), 60, nil); err != nil {
		t.Fatalf("reconnecting known device rejected: %v", err)
	}
	// A third distinct device must still be rejected.
	if err := u.checkAndTouchIP(netip.MustParseAddr("3.3.3.3"), 60, nil); err != ErrIPLimit {
		t.Fatalf("expected ErrIPLimit for 3rd device, got %v", err)
	}
}

// fakeRedis is a tiny RESP server supporting the commands redisIPLimiter uses.
type fakeRedis struct {
	ln    net.Listener
	mu    sync.Mutex
	zsets map[string]map[string]bool
}

func newFakeRedis(t *testing.T) *fakeRedis {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRedis{ln: ln, zsets: map[string]map[string]bool{}}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeRedis) serve(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "*") {
			continue
		}
		argc, _ := strconv.Atoi(line[1:])
		args := make([]string, 0, argc)
		for i := 0; i < argc; i++ {
			bl, err := br.ReadString('\n')
			if err != nil {
				return
			}
			n, _ := strconv.Atoi(strings.TrimSpace(bl[1:]))
			buf := make([]byte, n+2)
			if _, err := io.ReadFull(br, buf); err != nil {
				return
			}
			args = append(args, string(buf[:n]))
		}
		f.mu.Lock()
		reply := ":1\r\n"
		switch strings.ToUpper(args[0]) {
		case "ZREMRANGEBYSCORE":
			reply = ":0\r\n"
		case "ZADD":
			if f.zsets[args[1]] == nil {
				f.zsets[args[1]] = map[string]bool{}
			}
			if f.zsets[args[1]][args[3]] {
				reply = ":0\r\n"
			}
			f.zsets[args[1]][args[3]] = true
		case "ZCARD":
			reply = ":" + strconv.Itoa(len(f.zsets[args[1]])) + "\r\n"
		case "ZREM":
			delete(f.zsets[args[1]], args[2])
		}
		f.mu.Unlock()
		_, _ = conn.Write([]byte(reply))
	}
}

func (f *fakeRedis) has(key, member string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.zsets[key][member]
}

// #19b: when Redis admits (ZADDs) an IP but the local/panel view denies it, the Redis slot is released.
func TestDeviceLimitLocalDenyReleasesRedisSlot(t *testing.T) {
	fr := newFakeRedis(t)
	cfg := config.Default()
	cfg.RedisIPLimitEnable = true
	cfg.RedisIPLimitAddr = fr.ln.Addr().String()
	lim := newRedisIPLimiter(cfg)

	u := NewUserEntry(42, "p", 0, 1, 0, false)
	// Panel says another device (not in this Redis cluster's view) is online -> local check denies.
	u.SetRemoteAliveCount(1)
	if err := u.checkAndTouchIP(netip.MustParseAddr("5.5.5.5"), 60, lim); err != ErrIPLimit {
		t.Fatalf("expected local ErrIPLimit, got %v", err)
	}
	if fr.has("xoga:ip:42", "5.5.5.5") {
		t.Fatal("locally rejected IP leaked a Redis device slot")
	}

	// An IP that Redis already knew (not newly added) must not be removed on local deny.
	fr.mu.Lock()
	fr.zsets["xoga:ip:43"] = map[string]bool{"6.6.6.6": true}
	fr.mu.Unlock()
	u2 := NewUserEntry(43, "p", 0, 1, 0, false)
	u2.SetRemoteAliveCount(5)
	_ = u2.checkAndTouchIP(netip.MustParseAddr("6.6.6.6"), 60, lim)
	if !fr.has("xoga:ip:43", "6.6.6.6") {
		t.Fatal("pre-existing Redis member removed by local deny")
	}
}

func dyTestTracker(trigger, speed float64, triggerSec, dur int) *Tracker {
	cfg := config.Default()
	cfg.DyLimitEnable = true
	cfg.DyLimitTriggerSpeed = trigger // Mbps
	cfg.DyLimitSpeed = speed          // Mbps
	cfg.DyLimitTriggerTime = triggerSec
	cfg.DyLimitTime = dur
	return NewTracker(cfg)
}

// #20: a delayed tick must measure throughput over the real elapsed window.
func TestDynamicLimitUsesElapsedTime(t *testing.T) {
	tr := dyTestTracker(10, 1, 3, 60) // trigger 10 Mbps = 1.25 MB/s
	entries, _, _, _ := tr.ReconcileUsers([]SyncUserSpec{{ID: 1, UUIDOrPass: "p"}})
	u := entries[0]
	t0 := time.Unix(1_700_000_000, 0)
	tr.tickDynamicSpeedLimitAt(t0)

	// 20s gap (blocked by a panel sync) with 2 MB total = 100 KB/s, far below the trigger.
	u.AddDownload(2_000_000)
	tr.tickDynamicSpeedLimitAt(t0.Add(20 * time.Second))
	if got := u.overSpeedSec.Load(); got != 0 {
		t.Fatalf("delayed tick misjudged as over-speed: overSpeedSec=%d", got)
	}
	if u.throttledUntil.Load() != 0 {
		t.Fatal("user throttled on a delayed tick")
	}

	// Sustained 2 MB/s over a 3s (delayed) window counts as 3 over-speed seconds -> throttled.
	u.AddDownload(6_000_000)
	tr.tickDynamicSpeedLimitAt(t0.Add(23 * time.Second))
	if u.throttledUntil.Load() == 0 {
		t.Fatal("sustained over-speed across a delayed tick not throttled")
	}
	// A coalesced tick right after must not see an inflated rate (clamped to >=1s).
	u.throttledUntil.Store(0)
	u.Limiter.SetBytesPerSec(0)
	u.AddDownload(1_000_000)
	tr.tickDynamicSpeedLimitAt(t0.Add(23*time.Second + 10*time.Millisecond))
	if got := u.overSpeedSec.Load(); got != 0 {
		t.Fatalf("coalesced tick inflated rate: overSpeedSec=%d", got)
	}
}

// #20: the dynamic penalty must never raise a user whose base limit is already lower.
func TestDynamicPenaltyNeverRaisesLowerBaseLimit(t *testing.T) {
	tr := dyTestTracker(1, 50, 1, 60) // penalty 50 Mbps
	base := int64(2 * 125000)         // 2 Mbps base
	entries, _, _, _ := tr.ReconcileUsers([]SyncUserSpec{{ID: 1, UUIDOrPass: "p", SpeedLimit: base}})
	u := entries[0]
	t0 := time.Unix(1_700_000_000, 0)
	tr.tickDynamicSpeedLimitAt(t0)
	u.AddDownload(10_000_000)
	tr.tickDynamicSpeedLimitAt(t0.Add(time.Second))
	if u.throttledUntil.Load() == 0 {
		t.Fatal("expected throttle")
	}
	if got := u.Limiter.BytesPerSec(); got != base {
		t.Fatalf("penalty raised limiter above base: got %d want %d", got, base)
	}

	// Panel lowers the base limit during a penalty: the lower limit applies immediately.
	tr2 := dyTestTracker(1, 5, 1, 60)
	entries, _, _, _ = tr2.ReconcileUsers([]SyncUserSpec{{ID: 2, UUIDOrPass: "q"}})
	u2 := entries[0]
	tr2.tickDynamicSpeedLimitAt(t0)
	u2.AddDownload(10_000_000)
	tr2.tickDynamicSpeedLimitAt(t0.Add(time.Second))
	if u2.Limiter.BytesPerSec() != 5*125000 {
		t.Fatalf("unexpected penalty %d", u2.Limiter.BytesPerSec())
	}
	tr2.ReconcileUsers([]SyncUserSpec{{ID: 2, UUIDOrPass: "q", SpeedLimit: 125000}})
	if got := u2.Limiter.BytesPerSec(); got != 125000 {
		t.Fatalf("lowered base not applied during penalty: %d", got)
	}
}
