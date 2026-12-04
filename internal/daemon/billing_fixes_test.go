package daemon

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/panel"
	"github.com/xmg665/xoga/internal/stats"
)

func newPushTestWorker(t *testing.T, cli panel.Client, nUsers int) (*nodeWorker, []*stats.UserEntry) {
	t.Helper()
	cfg := config.Default()
	cfg.NodeID = 900
	tr := stats.NewTracker(cfg)
	specs := make([]stats.SyncUserSpec, 0, nUsers)
	for i := 1; i <= nUsers; i++ {
		specs = append(specs, stats.SyncUserSpec{ID: i, UUIDOrPass: fmt.Sprintf("pw-%d", i)})
	}
	users, _, _, _ := tr.ReconcileUsers(specs)
	for _, u := range users {
		u.AddUpload(4096)
	}
	return &nodeWorker{
		nodeID:               900,
		cfg:                  cfg,
		client:               cli,
		tracker:              tr,
		pushTrafficTimeout:   time.Second,
		shutdownFlushTimeout: time.Second,
	}, users
}

func harvestedUpload(tr *stats.Tracker) int64 {
	var up int64
	for _, d := range tr.HarvestTraffic(0) {
		up += d.Upload
	}
	return up
}

// #23: a push whose request was sent but timed out must NOT be rolled back (panel may have billed it).
func TestPushTrafficAmbiguousTimeoutSkipsRollback(t *testing.T) {
	for name, pushErr := range map[string]error{
		"delivery-unknown": fmt.Errorf("%w: %w", panel.ErrDeliveryUnknown, context.DeadlineExceeded),
		"bare-deadline":    context.DeadlineExceeded,
	} {
		t.Run(name, func(t *testing.T) {
			cli := &fakePanelClient{pushTrafficFn: func(context.Context, []stats.TrafficDelta) error { return pushErr }}
			w, _ := newPushTestWorker(t, cli, 1)
			w.pushToPanel(context.Background())
			if left := harvestedUpload(w.tracker); left != 0 {
				t.Fatalf("ambiguous push rolled back %d bytes (would double bill)", left)
			}
		})
	}
}

// #23: provably undelivered or panel-rejected pushes are rolled back for retry.
func TestPushTrafficDefinitiveFailureRollsBack(t *testing.T) {
	for name, pushErr := range map[string]error{
		"not-delivered-timeout": fmt.Errorf("%w: %w", panel.ErrNotDelivered, context.DeadlineExceeded),
		"panel-rejected":        errors.New("POST 500: boom"),
	} {
		t.Run(name, func(t *testing.T) {
			cli := &fakePanelClient{pushTrafficFn: func(context.Context, []stats.TrafficDelta) error { return pushErr }}
			w, _ := newPushTestWorker(t, cli, 1)
			w.pushToPanel(context.Background())
			if left := harvestedUpload(w.tracker); left != 4096 {
				t.Fatalf("expected 4096 bytes restored for retry, got %d", left)
			}
		})
	}
}

// Low: large harvests are pushed in bounded chunks until drained; a failing chunk rolls back
// itself and all unsent chunks but not the ones already accepted.
func TestPushTrafficChunksUntilDrained(t *testing.T) {
	var calls atomic.Int32
	var maxLen atomic.Int32
	cli := &fakePanelClient{pushTrafficFn: func(_ context.Context, b []stats.TrafficDelta) error {
		if int32(len(b)) > maxLen.Load() {
			maxLen.Store(int32(len(b)))
		}
		if calls.Add(1) == 2 {
			return errors.New("POST 502")
		}
		return nil
	}}
	n := maxPushBatchUsers*2 + 10
	w, _ := newPushTestWorker(t, cli, n)
	w.pushToPanel(context.Background())
	if calls.Load() != 2 {
		t.Fatalf("expected push to stop after failing chunk, got %d calls", calls.Load())
	}
	if int(maxLen.Load()) > maxPushBatchUsers {
		t.Fatalf("chunk too large: %d", maxLen.Load())
	}
	cli.mu.Lock()
	pushed := cli.pushedUp
	cli.mu.Unlock()
	if pushed != int64(maxPushBatchUsers)*4096 {
		t.Fatalf("expected first chunk accepted, pushed=%d", pushed)
	}
	if left := harvestedUpload(w.tracker); left != int64(n-maxPushBatchUsers)*4096 {
		t.Fatalf("failed+unsent chunks not rolled back: %d", left)
	}

	// Success path drains everything across several requests.
	cli2 := &fakePanelClient{}
	w2, _ := newPushTestWorker(t, cli2, n)
	w2.pushToPanel(context.Background())
	if cli2.pushTrafficCalls.Load() != 3 {
		t.Fatalf("expected 3 chunked pushes, got %d", cli2.pushTrafficCalls.Load())
	}
	if cli2.pushedUp != int64(n)*4096 {
		t.Fatalf("not fully drained: %d", cli2.pushedUp)
	}
}

type etagTrackingClient struct {
	*fakePanelClient
	clears   atomic.Int32
	usersErr error
}

func (c *etagTrackingClient) ClearNodeConfigETag() { c.clears.Add(1) }

func (c *etagTrackingClient) FetchUsers(ctx context.Context) ([]stats.SyncUserSpec, error) {
	if c.usersErr != nil {
		return nil, c.usersErr
	}
	return c.fakePanelClient.FetchUsers(ctx)
}

// Low: a first sync that fetched a new config but failed later must drop the latched ETag so the
// next attempt re-fetches the full config instead of a 304 for a spec that was never applied.
func TestFirstSyncFailureClearsLatchedConfigETag(t *testing.T) {
	cli := &etagTrackingClient{
		fakePanelClient: &fakePanelClient{spec: &panel.NodeSpec{Protocol: "trojan", ServerPort: 1}},
		usersErr:        errors.New("users 500"),
	}
	cfg := config.Default()
	w := &nodeWorker{nodeID: 1, cfg: cfg, client: cli, tracker: stats.NewTracker(cfg)}
	if err := w.syncFromPanel(context.Background(), true); err == nil {
		t.Fatal("expected first sync failure")
	}
	if cli.clears.Load() != 1 {
		t.Fatalf("expected ETag cleared once after failed first sync, got %d", cli.clears.Load())
	}
}

// Low: a worker blocked on the bootstrap semaphore must exit promptly on shutdown.
func TestBootstrapSemaphoreHonorsContext(t *testing.T) {
	cfg := config.Default()
	w := &nodeWorker{nodeID: 1, cfg: cfg, client: &fakePanelClient{}, tracker: stats.NewTracker(cfg)}
	sem := make(chan struct{}, 1)
	sem <- struct{}{} // all bootstrap slots busy
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.runLoop(ctx, sem)
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("runLoop stuck on bootstrap semaphore after ctx cancel")
	}
}
