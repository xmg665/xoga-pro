package daemon

import (
	"context"
	"fmt"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/dns"
	"github.com/xmg665/xoga/internal/panel"
	"github.com/xmg665/xoga/internal/stats"
)

func freeLocalPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestR2DynamicSpeedLimitTicksWhilePanelSyncBlocks(t *testing.T) {
	port := freeLocalPort(t)

	cfg := config.Default()
	cfg.NodeID = 701
	cfg.ForceCloseSSL = true
	cfg.DyLimitEnable = true
	cfg.DyLimitTriggerSpeed = 1 // 1 Mbps = 125,000 B/s
	cfg.DyLimitSpeed = 0.2      // 0.2 Mbps = 25,000 B/s
	cfg.DyLimitTriggerTime = 2
	cfg.DyLimitTime = 60

	inSecondPull := make(chan struct{})
	releasePull := make(chan struct{})
	var pullCount atomic.Int32

	cli := &blockingPullClient{
		fakePanelClient: &fakePanelClient{
			spec: &panel.NodeSpec{
				Protocol:   "vless",
				ListenIP:   "127.0.0.1",
				ServerPort: port,
				Network:    "tcp",
			},
			users: []stats.SyncUserSpec{{ID: 1, UUIDOrPass: "b831381d-6324-4d53-ad4f-8cda48b30811"}},
		},
		onFetchConfig: func(ctx context.Context) {
			if pullCount.Add(1) == 2 {
				close(inSecondPull)
				select {
				case <-releasePull:
				case <-ctx.Done():
				}
			}
		},
	}

	tr := stats.NewTracker(cfg)
	seeded, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 1, UUIDOrPass: "b831381d-6324-4d53-ad4f-8cda48b30811"}})
	u := seeded[0]

	w := &nodeWorker{
		nodeID:               701,
		cfg:                  cfg,
		client:               cli,
		tracker:              tr,
		dnsRes:               dns.NewResolver("", "", nil, "ipv4_only"),
		baseACL:              acl.NewEngine(false, "", "", "", nil),
		aclPool:              newSharedACLPool(),
		pullIntervalOverride: 40 * time.Millisecond,
		pushIntervalOverride: 10 * time.Second,
		dyTickInterval:       25 * time.Millisecond,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sem := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.runLoop(ctx, sem)
	}()

	// Wait until runLoop is blocked inside the 2nd syncFromPanel call!
	select {
	case <-inSecondPull:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for second panel pull")
	}

	// While runLoop's main select is completely blocked in syncFromPanel, feed over-speed traffic
	// and verify the dedicated dynamic speed-limit goroutine still ticks and throttles user 1!
	throttled := false
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		u.AddDownload(500_000)
		if u.Limiter.BytesPerSec() == 25_000 {
			throttled = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	close(releasePull)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("runLoop did not exit cleanly after ctx cancel")
	}

	if !throttled {
		t.Fatalf("expected user to be throttled to 25000 B/s while syncFromPanel blocked, got %d B/s", u.Limiter.BytesPerSec())
	}
}

type blockingPullClient struct {
	*fakePanelClient
	onFetchConfig func(ctx context.Context)
}

func (b *blockingPullClient) FetchNodeConfig(ctx context.Context) (*panel.NodeSpec, error) {
	if b.onFetchConfig != nil {
		b.onFetchConfig(ctx)
	}
	return b.fakePanelClient.FetchNodeConfig(ctx)
}

func TestR2ExplicitVsDynamicPanelIntervalsAndTickerReset(t *testing.T) {
	t.Run("ExplicitCheckAndSubmitIntervalsIgnorePanelBaseConfig", func(t *testing.T) {
		cfg := config.Default()
		cfg.ApplyKV("check_interval", "60")
		cfg.ApplyKV("submit_interval", "60")
		if !cfg.CheckIntervalExplicit || !cfg.SubmitIntervalExplicit {
			t.Fatal("expected CheckIntervalExplicit and SubmitIntervalExplicit to be true")
		}
		w := &nodeWorker{
			nodeID: 1,
			cfg:    cfg,
			curSpec: &panel.NodeSpec{
				PullInterval: 15,
				PushInterval: 20,
			},
		}
		if got := w.effectivePullDuration(); got != 60*time.Second {
			t.Fatalf("explicit check_interval=60 overridden by panel: got %v", got)
		}
		if got := w.effectivePushDuration(); got != 60*time.Second {
			t.Fatalf("explicit submit_interval=60 overridden by panel: got %v", got)
		}
	})

	t.Run("RuntimePanelIntervalUpdateResetsPullAndPushTickers", func(t *testing.T) {
		port := freeLocalPort(t)
		cfg := config.Default() // CheckIntervalExplicit=false, SubmitIntervalExplicit=false
		cfg.NodeID = 702
		cfg.ForceCloseSSL = true

		cli := &fakePanelClient{
			spec: &panel.NodeSpec{
				Protocol:       "vless",
				ListenIP:       "127.0.0.1",
				ServerPort:     port,
				Network:        "tcp",
				PullInterval:   15,  // 15 * 2ms = 30ms
				PushInterval:   200, // 200 * 2ms = 400ms initially
				ConfigChecksum: "c1",
			},
			users: []stats.SyncUserSpec{{ID: 1, UUIDOrPass: "b831381d-6324-4d53-ad4f-8cda48b30811"}},
		}

		tr := stats.NewTracker(cfg)
		seeded, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 1, UUIDOrPass: "b831381d-6324-4d53-ad4f-8cda48b30811"}})
		u := seeded[0]

		w := &nodeWorker{
			nodeID:       702,
			cfg:          cfg,
			client:       cli,
			tracker:      tr,
			dnsRes:       dns.NewResolver("", "", nil, "ipv4_only"),
			baseACL:      acl.NewEngine(false, "", "", "", nil),
			aclPool:      newSharedACLPool(),
			intervalUnit: 2 * time.Millisecond,
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		sem := make(chan struct{}, 1)
		done := make(chan struct{})
		go func() {
			defer close(done)
			w.runLoop(ctx, sem)
		}()

		// Wait for at least 2 config pulls (initial + 1 ticker pull at 30ms).
		for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); {
			if cli.fetchConfigCalls.Load() >= 2 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if cli.fetchConfigCalls.Load() < 2 {
			t.Fatalf("expected initial panel PullInterval (30ms) to trigger pull, got %d", cli.fetchConfigCalls.Load())
		}

		// Now update panel PushInterval from 200 (400ms) -> 10 (20ms) and PullInterval -> 10 (20ms) at runtime!
		cli.mu.Lock()
		cli.spec = &panel.NodeSpec{
			Protocol:       "vless",
			ListenIP:       "127.0.0.1",
			ServerPort:     port,
			Network:        "tcp",
			PullInterval:   10,
			PushInterval:   10,
			ConfigChecksum: "c2",
		}
		cli.mu.Unlock()

		// Feed traffic so PushTraffic actually sends when pushTicker fires after Reset(20ms).
		pushed := false
		for dl := time.Now().Add(250 * time.Millisecond); time.Now().Before(dl); {
			u.AddUpload(4096)
			if cli.pushTrafficCalls.Load() >= 2 {
				pushed = true
				break
			}
			time.Sleep(10 * time.Millisecond)
		}

		cancel()
		<-done

		if !pushed {
			t.Fatalf("expected runtime PushInterval update to Reset pushTicker to 20ms and fire >=2 pushes inside 250ms, got %d", cli.pushTrafficCalls.Load())
		}
		if got := w.effectivePullDuration(); got != 20*time.Millisecond {
			t.Fatalf("expected updated pull duration 20ms, got %v", got)
		}
		if got := w.effectivePushDuration(); got != 20*time.Millisecond {
			t.Fatalf("expected updated push duration 20ms, got %v", got)
		}
	})
}

func TestR2PlaintextHTTPWebAPIWarningOnce(t *testing.T) {
	shouldWarn := map[string]string{
		"http://panel.example.com":                         "panel.example.com",
		"HTTP://panel.example.com:8080/api?key=TOP_SECRET": "panel.example.com:8080",
		"http://admin:PASS_SECRET@10.0.0.5:8080/mod_mu":    "10.0.0.5:8080",
	}
	for raw, wantHost := range shouldWarn {
		host, warn := plainHTTPWebAPIHost(raw)
		if !warn || host != wantHost {
			t.Fatalf("plainHTTPWebAPIHost(%q) = (%q, %v), want (%q, true)", raw, host, warn, wantHost)
		}
	}

	safeURLs := []string{
		"https://panel.example.com",
		"http://127.0.0.1:8080",
		"http://127.0.0.53:9000",
		"http://[::1]:8080",
		"http://[::ffff:127.0.0.1]:8080",
		"http://localhost:8080",
		"http://api.localhost:8080",
		"http://localhost.:8080",
	}
	for _, raw := range safeURLs {
		if host, warn := plainHTTPWebAPIHost(raw); warn {
			t.Fatalf("plainHTTPWebAPIHost(%q) unexpectedly warned (host=%q)", raw, host)
		}
	}

	// Verify multi-node Agent logs the warning ONCE across NewAgent + applyRuntimeTuning, without leaking secrets.
	cfg := config.Default()
	cfg.NodeIDs = []int{1, 2, 3}
	cfg.NodeID = 1
	cfg.WebAPIURL = "http://admin:USER_SECRET@panel.example.com:8080/api?token=QUERY_SECRET"
	cfg.WebAPIKey = "API_KEY_SECRET"

	var mu sync.Mutex
	var msgs []string
	ag, err := newAgentWithWarn(cfg, func(format string, args ...any) {
		mu.Lock()
		msgs = append(msgs, fmt.Sprintf(format, args...))
		mu.Unlock()
	})
	if err != nil {
		t.Fatal(err)
	}
	ag.applyRuntimeTuning()
	ag.warnPlaintextWebAPI()

	mu.Lock()
	defer mu.Unlock()
	if len(msgs) != 1 {
		t.Fatalf("expected exactly 1 plaintext HTTP warning across multi-node startup, got %d: %v", len(msgs), msgs)
	}
	if strings.Contains(msgs[0], "USER_SECRET") || strings.Contains(msgs[0], "QUERY_SECRET") || strings.Contains(msgs[0], "API_KEY_SECRET") {
		t.Fatalf("plaintext HTTP warning leaked secret: %q", msgs[0])
	}
	if !strings.Contains(msgs[0], "panel.example.com:8080") {
		t.Fatalf("expected host in warning message, got %q", msgs[0])
	}
}

func TestR3ClampHugeSyncIntervalsNoOverflowOrTickerPanic(t *testing.T) {
	overflowCandidates := []int{
		maxSyncIntervalSeconds + 1,
		1_000_000,
		int(math.MaxInt64/int64(time.Second)) + 1, // 9,223,372,037s * time.Second wraps negative in int64!
		math.MaxInt,
	}

	for _, huge := range overflowCandidates {
		// 1. Huge config check_interval / submit_interval
		cfg := config.Default()
		cfg.CheckInterval = huge
		cfg.SubmitInterval = huge
		cfg.CheckIntervalExplicit = true
		cfg.SubmitIntervalExplicit = true

		wCfg := &nodeWorker{nodeID: 1, cfg: cfg}
		pullDur := wCfg.effectivePullDuration()
		pushDur := wCfg.effectivePushDuration()
		want := time.Duration(maxSyncIntervalSeconds) * time.Second
		if pullDur != want || pullDur <= 0 {
			t.Fatalf("huge CheckInterval=%d: got pullDur=%v, want %v", huge, pullDur, want)
		}
		if pushDur != want || pushDur <= 0 {
			t.Fatalf("huge SubmitInterval=%d: got pushDur=%v, want %v", huge, pushDur, want)
		}
		tk := time.NewTicker(pullDur)
		tk.Reset(pushDur)
		tk.Stop()

		// 2. Huge panel pull_interval / push_interval
		cfgDyn := config.Default()
		wPanel := &nodeWorker{
			nodeID: 2,
			cfg:    cfgDyn,
			curSpec: &panel.NodeSpec{
				PullInterval: huge,
				PushInterval: huge,
			},
		}
		if got := wPanel.effectivePullDuration(); got != want || got <= 0 {
			t.Fatalf("huge panel PullInterval=%d: got %v, want %v", huge, got, want)
		}
		if got := wPanel.effectivePushDuration(); got != want || got <= 0 {
			t.Fatalf("huge panel PushInterval=%d: got %v, want %v", huge, got, want)
		}
	}

	// 3. Live runLoop runtime update to int64-overflowing panel intervals must clamp cleanly without Ticker.Reset panic.
	port := freeLocalPort(t)
	cfg := config.Default()
	cfg.NodeID = 703
	cfg.ForceCloseSSL = true

	wrapNegSec := int(math.MaxInt64/int64(time.Second)) + 1
	cli := &fakePanelClient{
		spec: &panel.NodeSpec{
			Protocol:       "vless",
			ListenIP:       "127.0.0.1",
			ServerPort:     port,
			Network:        "tcp",
			PullInterval:   10,
			PushInterval:   10,
			ConfigChecksum: "init",
		},
		users: []stats.SyncUserSpec{{ID: 1, UUIDOrPass: "b831381d-6324-4d53-ad4f-8cda48b30811"}},
	}

	w := &nodeWorker{
		nodeID:       703,
		cfg:          cfg,
		client:       cli,
		tracker:      stats.NewTracker(cfg),
		dnsRes:       dns.NewResolver("", "", nil, "ipv4_only"),
		baseACL:      acl.NewEngine(false, "", "", "", nil),
		aclPool:      newSharedACLPool(),
		intervalUnit: 2 * time.Millisecond,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sem := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.runLoop(ctx, sem)
	}()

	for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); {
		if cli.fetchConfigCalls.Load() >= 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	cli.mu.Lock()
	cli.spec = &panel.NodeSpec{
		Protocol:       "vless",
		ListenIP:       "127.0.0.1",
		ServerPort:     port,
		Network:        "tcp",
		PullInterval:   wrapNegSec,
		PushInterval:   math.MaxInt,
		ConfigChecksum: "huge-overflow",
	}
	cli.mu.Unlock()

	for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); {
		if cli.fetchConfigCalls.Load() >= 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("runLoop hung after clamping huge panel intervals")
	}

	wantClamped := time.Duration(maxSyncIntervalSeconds) * (2 * time.Millisecond)
	if got := w.effectivePullDuration(); got != wantClamped {
		t.Fatalf("expected clamped pull duration %v, got %v", wantClamped, got)
	}
	if got := w.effectivePushDuration(); got != wantClamped {
		t.Fatalf("expected clamped push duration %v, got %v", wantClamped, got)
	}
}
