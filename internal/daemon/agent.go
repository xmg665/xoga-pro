package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/dns"
	"github.com/xmg665/xoga/internal/logger"
	"github.com/xmg665/xoga/internal/panel"
	"github.com/xmg665/xoga/internal/protocol"
	"github.com/xmg665/xoga/internal/stats"
	"github.com/xmg665/xoga/internal/version"
)

const (
	defaultPushTrafficTimeout   = 12 * time.Second
	defaultShutdownFlushTimeout = 20 * time.Second
	defaultShutdownBudget       = 24 * time.Second
	minShutdownFlushTimeout     = 4 * time.Second
	defaultStartRetryInterval   = 5 * time.Second
	// maxPushBatchUsers bounds a single PushTraffic request so very large nodes report in several
	// moderately sized requests instead of one huge (slow, timeout-prone) body.
	maxPushBatchUsers = 2000
	// maxSyncIntervalSeconds caps pull/push intervals (24h) before multiplying by time.Duration
	// so huge panel or config values can never overflow int64 to <= 0 and panic time.NewTicker / Reset.
	maxSyncIntervalSeconds = 86400
)

type serverStartError struct {
	err error
}

func (e *serverStartError) Error() string { return e.err.Error() }
func (e *serverStartError) Unwrap() error { return e.err }

// sharedACLPool shares compiled *acl.Engine instances across all multi-node workers whose
// panel-pushed dynamic routes have an identical signature, avoiding 20x regex compilation
// and 20x concurrent routes.toml hot-reload storms while pruning unreferenced snapshots.
type sharedACLPool struct {
	mu      sync.Mutex
	engines map[string]*acl.Engine
	byNode  map[int]string
}

func newSharedACLPool() *sharedACLPool {
	return &sharedACLPool{
		engines: make(map[string]*acl.Engine),
		byNode:  make(map[int]string),
	}
}

func dynamicRoutesSignature(routes []acl.DynamicRoute) string {
	h := sha256.New()
	var lenBuf [8]byte
	writeStr := func(s string) {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(s)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write([]byte(s))
	}
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(routes)))
	_, _ = h.Write(lenBuf[:])
	for _, r := range routes {
		writeStr(r.Action)
		writeStr(r.ActionValue)
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(r.Matches)))
		_, _ = h.Write(lenBuf[:])
		for _, m := range r.Matches {
			writeStr(m)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (p *sharedACLPool) pruneLocked(sig string) {
	if sig == "" {
		return
	}
	for _, used := range p.byNode {
		if used == sig {
			return
		}
	}
	delete(p.engines, sig)
}

func (p *sharedACLPool) getOrBuild(nodeID int, cfg *config.Config, base *acl.Engine, routes []acl.DynamicRoute) *acl.Engine {
	if len(routes) == 0 && base != nil {
		if p != nil {
			p.mu.Lock()
			if prev, ok := p.byNode[nodeID]; ok {
				delete(p.byNode, nodeID)
				p.pruneLocked(prev)
			}
			p.mu.Unlock()
		}
		return base
	}
	if p == nil {
		eng := acl.NewEngine(cfg.ForbiddenBitTorrent, cfg.WhiteListPath, cfg.BlockListPath, cfg.RoutesPath, routes)
		eng.SetPortAndPrivatePolicy(cfg.ForbiddenPorts, cfg.BanPrivateIP)
		return eng
	}
	sig := dynamicRoutesSignature(routes)
	p.mu.Lock()
	defer p.mu.Unlock()
	prev := p.byNode[nodeID]
	eng := p.engines[sig]
	if eng == nil {
		eng = acl.NewEngine(cfg.ForbiddenBitTorrent, cfg.WhiteListPath, cfg.BlockListPath, cfg.RoutesPath, routes)
		eng.SetPortAndPrivatePolicy(cfg.ForbiddenPorts, cfg.BanPrivateIP)
		p.engines[sig] = eng
	}
	p.byNode[nodeID] = sig
	if prev != "" && prev != sig {
		p.pruneLocked(prev)
	}
	return eng
}

// nodeWorker manages one `node_id` inside a single or multi-node Agent (`node_id=781,782,...`).
// All workers in the same process share one Go heap, one DNS resolver + cache, one HTTP/2 client pool,
// and shared compiled ACL engines across identical dynamic-route signatures.
type nodeWorker struct {
	nodeID  int
	cfg     *config.Config
	client  panel.Client
	tracker *stats.Tracker
	dnsRes  *dns.Resolver
	baseACL *acl.Engine
	aclPool *sharedACLPool

	curSpec       *panel.NodeSpec
	curServer     *protocol.Server
	pendingServer *protocol.Server
	curUsers      []*stats.UserEntry
	shutdownAt    atomic.Int64 // UnixNano recorded when ctx cancels, bounding total shutdown < 30s

	// Optional overrides for fast deterministic unit tests (0 = production defaults).
	pushTrafficTimeout   time.Duration
	shutdownFlushTimeout time.Duration
	startRetryInterval   time.Duration
	pullIntervalOverride time.Duration
	pushIntervalOverride time.Duration
	dyTickInterval       time.Duration
	intervalUnit         time.Duration
}

func (w *nodeWorker) trafficTimeout() time.Duration {
	if w.pushTrafficTimeout > 0 {
		return w.pushTrafficTimeout
	}
	return defaultPushTrafficTimeout
}

func (w *nodeWorker) flushTimeout() time.Duration {
	if w.shutdownFlushTimeout > 0 {
		return w.shutdownFlushTimeout
	}
	timeout := defaultShutdownFlushTimeout
	if ts := w.shutdownAt.Load(); ts > 0 {
		remaining := defaultShutdownBudget - time.Since(time.Unix(0, ts))
		if remaining < minShutdownFlushTimeout {
			remaining = minShutdownFlushTimeout
		}
		if remaining < timeout {
			timeout = remaining
		}
	}
	return timeout
}

func (w *nodeWorker) retryInterval() time.Duration {
	if w.startRetryInterval > 0 {
		return w.startRetryInterval
	}
	return defaultStartRetryInterval
}

func (w *nodeWorker) unitDuration() time.Duration {
	if w.intervalUnit > 0 {
		return w.intervalUnit
	}
	return time.Second
}

func (w *nodeWorker) effectivePullDuration() time.Duration {
	if w.pullIntervalOverride > 0 {
		return w.pullIntervalOverride
	}
	sec := w.cfg.CheckInterval
	if !w.cfg.CheckIntervalExplicit && w.curSpec != nil && w.curSpec.PullInterval >= 10 {
		sec = w.curSpec.PullInterval
	}
	if sec < 5 {
		sec = 60
	} else if sec > maxSyncIntervalSeconds {
		sec = maxSyncIntervalSeconds
	}
	return time.Duration(sec) * w.unitDuration()
}

func (w *nodeWorker) effectivePushDuration() time.Duration {
	if w.pushIntervalOverride > 0 {
		return w.pushIntervalOverride
	}
	sec := w.cfg.SubmitInterval
	if !w.cfg.SubmitIntervalExplicit && w.curSpec != nil && w.curSpec.PushInterval >= 10 {
		sec = w.curSpec.PushInterval
	}
	if sec < 5 {
		sec = 60
	} else if sec > maxSyncIntervalSeconds {
		sec = maxSyncIntervalSeconds
	}
	return time.Duration(sec) * w.unitDuration()
}

// Agent orchestrates panel synchronization, RCU hot-reload of users & ACLs,
// atomic traffic push, multi-node aggregation, and Go runtime memory/GC bounds.
type Agent struct {
	cfg          *config.Config
	dnsRes       *dns.Resolver
	baseACL      *acl.Engine
	aclPool      *sharedACLPool
	workers      []*nodeWorker
	httpWarnOnce sync.Once
	warnf        func(string, ...any)
}

func NewAgent(cfg *config.Config) (*Agent, error) {
	return newAgentWithWarn(cfg, logger.Warnf)
}

func newAgentWithWarn(cfg *config.Config, warnFn func(string, ...any)) (*Agent, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	nodeIDs := cfg.EffectiveNodeIDs()

	maxPerHost := 4
	if len(nodeIDs) > 2 {
		maxPerHost = min(len(nodeIDs), 16)
	}
	httpCli := panel.NewKeepAliveHTTPClient(maxPerHost)

	dnsRes := dns.NewResolver(cfg.DNSConfigPath, cfg.DNSConfigURL, cfg.DefaultDNS, cfg.DNSStrategy)
	dnsRes.SetCacheMinutes(cfg.DNSCacheTime)

	baseACL := acl.NewEngine(cfg.ForbiddenBitTorrent, cfg.WhiteListPath, cfg.BlockListPath, cfg.RoutesPath, nil)
	baseACL.SetPortAndPrivatePolicy(cfg.ForbiddenPorts, cfg.BanPrivateIP)
	aclPool := newSharedACLPool()

	workers := make([]*nodeWorker, 0, len(nodeIDs))
	for _, nid := range nodeIDs {
		nodeCfg := cfg.CloneForNode(nid)
		cli, err := panel.NewClientWithHTTP(nodeCfg, httpCli)
		if err != nil {
			return nil, err
		}
		workers = append(workers, &nodeWorker{
			nodeID:  nid,
			cfg:     nodeCfg,
			client:  cli,
			tracker: stats.NewTracker(nodeCfg),
			dnsRes:  dnsRes,
			baseACL: baseACL,
			aclPool: aclPool,
		})
	}

	ag := &Agent{
		cfg:     cfg,
		dnsRes:  dnsRes,
		baseACL: baseACL,
		aclPool: aclPool,
		workers: workers,
		warnf:   warnFn,
	}
	ag.warnPlaintextWebAPI()
	return ag, nil
}

func plainHTTPWebAPIHost(rawURL string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		return "", false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return "", false
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.Unmap().IsLoopback() {
		return "", false
	}
	return u.Host, true
}

func (a *Agent) warnPlaintextWebAPI() {
	if a == nil || a.cfg == nil {
		return
	}
	host, insecure := plainHTTPWebAPIHost(a.cfg.WebAPIURL)
	if !insecure {
		return
	}
	a.httpWarnOnce.Do(func() {
		logFn := a.warnf
		if logFn == nil {
			logFn = logger.Warnf
		}
		logFn("webapi_url uses plaintext http:// to non-loopback host %q; panel API keys travel unencrypted (use https://)", host)
	})
}

func effectiveGCPercent(cfg *config.Config) int {
	gcPct := cfg.GCPercent
	if cfg.V2rayReduceMemory && !cfg.GCPercentSet && gcPct == 100 {
		gcPct = 75
	}
	return gcPct
}

func (a *Agent) applyRuntimeTuning() {
	a.warnPlaintextWebAPI()
	gcPct := effectiveGCPercent(a.cfg)
	if gcPct > 0 {
		debug.SetGCPercent(gcPct)
	}
	if a.cfg.MemLimitMB > 0 {
		debug.SetMemoryLimit(int64(a.cfg.MemLimitMB) * 1024 * 1024)
	}
	panelName := a.cfg.Type
	if len(a.workers) > 0 {
		panelName = a.workers[0].client.Name()
	}
	logger.Infof("Starting %s | panel=%s nodes=%s(%d) server_type=%s device_limit=%v gc=%d%% mem_limit=%dMiB",
		version.Summary(), panelName, a.cfg.FormatNodeIDs(), len(a.workers), a.cfg.NormalizedServerType(), a.cfg.DeviceLimitEnable, gcPct, a.cfg.MemLimitMB)
}

func (a *Agent) Run(ctx context.Context) error {
	a.applyRuntimeTuning()

	// Parallel bounded bootstrap across all configured node_ids (up to 6 concurrent syncs)
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	for i, w := range a.workers {
		wg.Add(1)
		go func(idx int, nw *nodeWorker) {
			defer wg.Done()
			// Stagger multi-node loops slightly so 18+ nodes never burst panel DB at the same instant
			if idx > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Duration(idx*120) * time.Millisecond):
				}
			}
			nw.runLoop(ctx, sem)
		}(i, w)
	}

	<-ctx.Done()
	wg.Wait()
	return nil
}

func (w *nodeWorker) runLoop(ctx context.Context, bootstrapSem chan struct{}) {
	stopCancelTrack := context.AfterFunc(ctx, func() {
		w.shutdownAt.CompareAndSwap(0, time.Now().UnixNano())
	})
	defer stopCancelTrack()

	retryDur := w.retryInterval()
	panelRefreshEvery := max(w.cfg.CheckInterval/5, 12)
	localStartRetries := 0

	for {
		if ctx.Err() != nil {
			w.pendingServer = nil
			return
		}
		if w.pendingServer != nil && localStartRetries < panelRefreshEvery {
			// Local bind/start retry: avoid re-polling full panel user JSON every 5s while
			// waiting for a local port conflict to clear.
			err := w.pendingServer.Start()
			if err == nil {
				w.curServer = w.pendingServer
				w.pendingServer = nil
				logger.Infof("[node %d] Loaded %d active users (goroutines=%d)", w.nodeID, len(w.curUsers), runtime.NumGoroutine())
				break
			}
			localStartRetries++
			logger.Errorf("[node %d] Inbound start failed (retrying in %s): %v", w.nodeID, retryDur, err)
		} else {
			localStartRetries = 0
			select {
			case bootstrapSem <- struct{}{}:
			case <-ctx.Done():
				w.pendingServer = nil
				return
			}
			err := w.syncFromPanel(ctx, true)
			<-bootstrapSem
			if err == nil {
				break
			}
			var startErr *serverStartError
			if errors.As(err, &startErr) {
				localStartRetries = 1
				logger.Errorf("[node %d] Inbound start failed (retrying in %s): %v", w.nodeID, retryDur, startErr.err)
			} else {
				logger.Errorf("[node %d] Initial panel sync failed (retrying in %s): %v", w.nodeID, retryDur, err)
			}
		}
		select {
		case <-ctx.Done():
			w.pendingServer = nil
			return
		case <-time.After(retryDur):
		}
	}

	curPullDur := w.effectivePullDuration()
	curPushDur := w.effectivePushDuration()
	pullTicker := time.NewTicker(curPullDur)
	pushTicker := time.NewTicker(curPushDur)

	var dyStop chan struct{}
	var dyDone chan struct{}
	if w.cfg.DyLimitEnable {
		dyStop = make(chan struct{})
		dyDone = make(chan struct{})
		dyDur := time.Second
		if w.dyTickInterval > 0 {
			dyDur = w.dyTickInterval
		}
		go func() {
			defer close(dyDone)
			ticker := time.NewTicker(dyDur)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-dyStop:
					return
				case <-ticker.C:
					w.tracker.TickDynamicSpeedLimit()
				}
			}
		}()
	}

	var retryTimer *time.Timer
	var retryCh <-chan time.Time
	armRetry := func() {
		if retryTimer == nil {
			retryTimer = time.NewTimer(retryDur)
			retryCh = retryTimer.C
			return
		}
		if !retryTimer.Stop() {
			select {
			case <-retryTimer.C:
			default:
			}
		}
		retryTimer.Reset(retryDur)
		retryCh = retryTimer.C
	}
	stopRetry := func() {
		if retryTimer != nil {
			if !retryTimer.Stop() {
				select {
				case <-retryTimer.C:
				default:
				}
			}
			retryCh = nil
		}
	}

	defer func() {
		stopRetry()
		pullTicker.Stop()
		pushTicker.Stop()
		if dyStop != nil {
			close(dyStop)
			<-dyDone
		}
		w.shutdown()
	}()

	for {
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-retryCh:
			retryCh = nil
			if w.pendingServer != nil && w.curServer == nil {
				if err := w.pendingServer.Start(); err == nil {
					w.curServer = w.pendingServer
					w.pendingServer = nil
					logger.Infof("[node %d] Loaded %d active users (goroutines=%d)", w.nodeID, len(w.curUsers), runtime.NumGoroutine())
				} else {
					logger.Errorf("[node %d] Inbound start failed (retrying in %s): %v", w.nodeID, retryDur, err)
					armRetry()
				}
			}
		case <-pullTicker.C:
			if err := w.syncFromPanel(ctx, false); err != nil {
				var startErr *serverStartError
				if errors.As(err, &startErr) {
					logger.Errorf("[node %d] Inbound start failed (retrying in %s): %v", w.nodeID, retryDur, startErr.err)
				} else {
					logger.Warnf("[node %d] Panel pull failed: %v", w.nodeID, err)
				}
			}
			if nextPull := w.effectivePullDuration(); nextPull != curPullDur {
				curPullDur = nextPull
				pullTicker.Reset(curPullDur)
				logger.Infof("[node %d] Updated panel pull interval to %s", w.nodeID, curPullDur)
			}
			if nextPush := w.effectivePushDuration(); nextPush != curPushDur {
				curPushDur = nextPush
				pushTicker.Reset(curPushDur)
				logger.Infof("[node %d] Updated panel push interval to %s", w.nodeID, curPushDur)
			}
			if w.pendingServer != nil && w.curServer == nil {
				armRetry()
			} else {
				stopRetry()
			}
		case <-pushTicker.C:
			w.pushToPanel(ctx)
		}
	}
}

func (w *nodeWorker) buildACL(routes []acl.DynamicRoute) *acl.Engine {
	return w.aclPool.getOrBuild(w.nodeID, w.cfg, w.baseACL, routes)
}

func (w *nodeWorker) syncFromPanel(ctx context.Context, first bool) (retErr error) {
	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	var configChanged bool
	var aclOnlyChanged bool
	effectiveSpec := w.curSpec

	newSpec, err := w.client.FetchNodeConfig(reqCtx)
	if err == nil && newSpec != nil {
		// The client latched the new config ETag already. If the rest of this sync fails before the
		// new spec is adopted, drop the ETag so the next poll re-fetches the full config instead of
		// getting a 304 for a spec we never applied (first-sync 304 / clear / refetch flip-flop).
		defer func() {
			if retErr != nil && w.curSpec != newSpec {
				w.client.ClearNodeConfigETag()
			}
		}()
	}
	if err != nil {
		if !errors.Is(err, panel.ErrNotModified) {
			return err
		}
		// On first sync, ErrNotModified means the ETag was latched but w.curSpec is nil.
		// Clear the ETag so the next attempt re-fetches.
		if first && w.curSpec == nil {
			w.client.ClearNodeConfigETag()
			return fmt.Errorf("empty node config (ETag cleared for retry)")
		}
	} else if newSpec != nil {
		if w.curSpec == nil || listenerNeedsRestart(w.curSpec, newSpec) {
			configChanged = true
		} else if w.curSpec.ConfigChecksum != newSpec.ConfigChecksum {
			aclOnlyChanged = true
		}
		effectiveSpec = newSpec
	}

	if effectiveSpec == nil {
		return fmt.Errorf("empty node config")
	}

	userSpecs, err := w.client.FetchUsers(reqCtx)
	usersModified := false
	var added, updated, removed int
	if err != nil {
		if !errors.Is(err, panel.ErrNotModified) {
			if first {
				return err
			}
			logger.Warnf("[node %d] FetchUsers error (keeping %d cached users): %v", w.nodeID, len(w.curUsers), err)
		}
	} else {
		w.curUsers, added, updated, removed = w.tracker.ReconcileUsers(userSpecs)
		usersModified = (added+updated+removed > 0) || first
	}

	if aliveList, aerr := w.client.FetchAliveList(reqCtx); aerr == nil && aliveList != nil {
		if aliveList.Counts != nil {
			w.tracker.ApplyRemoteAliveCounts(aliveList.Counts)
		} else {
			w.tracker.ApplyRemoteAliveList(aliveList.IPs)
		}
	}

	if w.curServer == nil && w.pendingServer != nil && !configChanged {
		if aclOnlyChanged {
			w.curSpec = effectiveSpec
			w.pendingServer.UpdateACL(w.buildACL(effectiveSpec.Routes))
		} else if newSpec != nil {
			w.curSpec = effectiveSpec
		}
		if usersModified {
			idx := protocol.BuildUserIndexForCipher(w.curSpec.Protocol, w.curSpec.Cipher, w.curUsers)
			w.pendingServer.UpdateUsers(idx)
		}
		if err := w.pendingServer.Start(); err != nil {
			return &serverStartError{err: err}
		}
		w.curServer = w.pendingServer
		w.pendingServer = nil
		logger.Infof("[node %d] Loaded %d active users (goroutines=%d)", w.nodeID, len(w.curUsers), runtime.NumGoroutine())
		return nil
	}

	if configChanged || w.curServer == nil {
		idx := protocol.BuildUserIndexForCipher(effectiveSpec.Protocol, effectiveSpec.Cipher, w.curUsers)
		aclEng := w.buildACL(effectiveSpec.Routes)
		srv, err := protocol.NewServer(w.cfg, effectiveSpec, w.tracker, idx, aclEng, w.dnsRes)
		if err != nil {
			// Keep old w.curServer & w.curSpec untouched if constructing new server failed!
			// Clear ETags so next poll re-fetches config instead of getting 304.
			w.client.ClearNodeConfigETag()
			return err
		}
		w.curSpec = effectiveSpec
		if w.pendingServer != nil {
			w.pendingServer.Close()
			w.pendingServer = nil
		}
		if w.curServer != nil {
			logger.Infof("[node %d] Listener config changed; restarting inbound gracefully...", w.nodeID)
			w.curServer.Close()
			// Clear curServer immediately so if srv.Start() fails (e.g. transient port/cert issue),
			// subsequent polling ticks see w.curServer == nil and retry Start() even on HTTP 304!
			w.curServer = nil
		}
		if err := srv.Start(); err != nil {
			w.pendingServer = srv
			return &serverStartError{err: err}
		}
		w.pendingServer = nil
		w.curServer = srv
		logger.Infof("[node %d] Loaded %d active users (goroutines=%d)", w.nodeID, len(w.curUsers), runtime.NumGoroutine())
		return nil
	}

	if aclOnlyChanged && w.curServer != nil {
		w.curSpec = effectiveSpec
		w.curServer.UpdateACL(w.buildACL(effectiveSpec.Routes))
		logger.Infof("[node %d] Hot-reloaded ACL & panel routes (%d rules)", w.nodeID, len(effectiveSpec.Routes))
	} else if newSpec != nil && w.curServer != nil {
		w.curSpec = effectiveSpec
	}

	if usersModified && w.curServer != nil {
		idx := protocol.BuildUserIndexForCipher(w.curSpec.Protocol, w.curSpec.Cipher, w.curUsers)
		w.curServer.UpdateUsers(idx)
		logger.Infof("[node %d] Users synced (total=%d, +%d ~%d -%d)", w.nodeID, len(w.curUsers), added, updated, removed)
	}
	return nil
}

func (w *nodeWorker) pushToPanel(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}

	batch := w.tracker.HarvestTraffic(1024)
	w.pushTrafficBatched(ctx, batch)

	// Skip non-essential alive/status pushes when shutting down.
	if ctx.Err() != nil {
		return
	}

	pushCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	alive := w.tracker.SnapshotAliveMap()
	if len(alive) > 0 {
		if err := w.client.PushAlive(pushCtx, alive); err != nil {
			logger.Debugf("[node %d] PushAlive warning: %v", w.nodeID, err)
		}
	}

	if ctx.Err() != nil {
		return
	}

	sysSt := panel.CollectSystemStatus()
	if err := w.client.PushStatus(pushCtx, sysSt); err != nil {
		logger.Debugf("[node %d] PushStatus warning: %v", w.nodeID, err)
	}
}

// pushOutcomeAmbiguous reports whether a failed PushTraffic may nevertheless have been applied by the
// panel (request sent, then timeout / connection loss). Rolling such a batch back would bill it twice.
func pushOutcomeAmbiguous(err error) bool {
	if err == nil || errors.Is(err, panel.ErrNotDelivered) {
		return false
	}
	return errors.Is(err, panel.ErrDeliveryUnknown) || errors.Is(err, context.DeadlineExceeded)
}

// pushTrafficBatched reports harvested traffic in bounded chunks. Each chunk uses a detached bounded
// context so SIGTERM mid-push never cancels an in-flight report. Definitive failures (panel answered
// with an error, or the request never left) roll back the failed chunk and every unsent chunk;
// ambiguous failures (request sent, outcome unknown) are NOT rolled back, matching the shutdown path's
// at-most-once semantics so a panel that already applied the report never bills it twice.
func (w *nodeWorker) pushTrafficBatched(ctx context.Context, batch []stats.TrafficDelta) {
	for len(batch) > 0 {
		n := min(len(batch), maxPushBatchUsers)
		chunk := batch[:n]
		trafficCtx, trafficCancel := context.WithTimeout(context.Background(), w.trafficTimeout())
		err := w.client.PushTraffic(trafficCtx, chunk)
		trafficCancel()
		if err != nil {
			if pushOutcomeAmbiguous(err) {
				logger.Warnf("[node %d] PushTraffic (%d users) outcome unknown (request sent, no confirmed reply); skipping rollback to avoid double counting: %v", w.nodeID, len(chunk), err)
				batch = batch[n:]
				if ctx.Err() != nil {
					// Shutting down: leave the rest for the final flush in shutdown().
					w.tracker.RollbackTraffic(batch)
					return
				}
				continue
			}
			logger.Warnf("[node %d] PushTraffic (%d users) failed, rolling back counters: %v", w.nodeID, len(batch), err)
			w.tracker.RollbackTraffic(batch)
			return
		}
		logger.Debugf("[node %d] Pushed traffic for %d active users", w.nodeID, len(chunk))
		batch = batch[n:]
	}
}

func (w *nodeWorker) shutdown() {
	if w.pendingServer != nil {
		w.pendingServer.Close()
		w.pendingServer = nil
	}
	if w.curServer != nil {
		w.curServer.Close()
		w.curServer = nil
	}
	// systemd stops us after 30s; allow up to 20s for final flush on a normal shutdown,
	// adaptively trimmed by remaining time inside the 24s total shutdown budget if an in-flight
	// periodic PushTraffic already consumed part of the stop window. A single attempt avoids
	// double counting if the panel applied a request whose reply was lost.
	batch := w.tracker.HarvestTraffic(0)
	if len(batch) == 0 {
		return
	}
	flushCtx, cancel := context.WithTimeout(context.Background(), w.flushTimeout())
	defer cancel()
	for len(batch) > 0 {
		n := min(len(batch), maxPushBatchUsers)
		if err := w.client.PushTraffic(flushCtx, batch[:n]); err != nil {
			logger.Warnf("[node %d] Final traffic flush failed, %d users' traffic lost: %v", w.nodeID, len(batch), err)
			return
		}
		logger.Infof("[node %d] Final traffic flush pushed %d users", w.nodeID, n)
		batch = batch[n:]
	}
}

func listenerNeedsRestart(oldSpec, newSpec *panel.NodeSpec) bool {
	return oldSpec.Protocol != newSpec.Protocol ||
		oldSpec.ListenIP != newSpec.ListenIP ||
		oldSpec.ServerPort != newSpec.ServerPort ||
		oldSpec.Network != newSpec.Network ||
		oldSpec.WSPath != newSpec.WSPath ||
		oldSpec.Cipher != newSpec.Cipher ||
		oldSpec.ServerKey != newSpec.ServerKey ||
		oldSpec.TLSMode != newSpec.TLSMode ||
		oldSpec.ServerName != newSpec.ServerName ||
		oldSpec.Flow != newSpec.Flow ||
		oldSpec.RealityDest != newSpec.RealityDest ||
		oldSpec.RealityPrivateKey != newSpec.RealityPrivateKey ||
		!slices.Equal(oldSpec.RealityShortIDs, newSpec.RealityShortIDs) ||
		!slices.Equal(oldSpec.RealityServerNames, newSpec.RealityServerNames) ||
		oldSpec.Hy2Obfs != newSpec.Hy2Obfs ||
		oldSpec.Hy2ObfsPassword != newSpec.Hy2ObfsPassword ||
		oldSpec.Hy2DownMbps != newSpec.Hy2DownMbps ||
		oldSpec.Hy2IgnoreClientBW != newSpec.Hy2IgnoreClientBW ||
		oldSpec.AnyTLSPaddingScheme != newSpec.AnyTLSPaddingScheme
}
