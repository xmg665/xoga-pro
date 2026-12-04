package limiter

import (
	"context"
	"io"
	"sync/atomic"
	"time"
)

// Bucket implements a lock-free Generic Cell Rate Algorithm (GCRA) bandwidth limiter.
// Unlike mutex-based token buckets, hot-path checks use a single atomic CAS on a nanosecond
// virtual arrival timestamp with zero heap allocations and zero background goroutines.
type Bucket struct {
	rateBps      atomic.Int64  // bytes per second; <= 0 means unlimited
	nextFreeNano atomic.Int64  // virtual scheduling timestamp (UnixNano)
	epoch        atomic.Uint64 // incremented when rate increases or becomes unlimited
}

func NewBucketMbps(mbps float64) *Bucket {
	b := &Bucket{}
	b.SetMbps(mbps)
	return b
}

func NewBucketBps(bps int64) *Bucket {
	b := &Bucket{}
	b.SetBytesPerSec(bps)
	return b
}

// SetMbps updates the rate limit in Megabits per second (1 Mbps = 125,000 bytes/sec).
func (b *Bucket) SetMbps(mbps float64) {
	if mbps <= 0 {
		b.SetBytesPerSec(0)
		return
	}
	bps := int64(mbps * 125000.0)
	if bps < 1024 {
		bps = 1024
	}
	b.SetBytesPerSec(bps)
}

func (b *Bucket) SetBytesPerSec(bps int64) {
	if bps <= 0 {
		b.rateBps.Store(0)
		b.nextFreeNano.Store(0)
		b.epoch.Add(1)
		return
	}
	prev := b.rateBps.Swap(bps)
	if bps > prev {
		// Clamp accumulated future debt when rate limit increases (e.g., exiting dynamic penalty)
		now := time.Now().UnixNano()
		if b.nextFreeNano.Load() > now+int64(250*time.Millisecond) {
			b.nextFreeNano.Store(now)
		}
		b.epoch.Add(1)
	}
}

func (b *Bucket) BytesPerSec() int64 {
	if b == nil {
		return 0
	}
	return b.rateBps.Load()
}

func (b *Bucket) IsUnlimited() bool {
	return b == nil || b.rateBps.Load() <= 0
}

// Wait blocks until n bytes are permitted by the rate limit.
// It cannot be interrupted; prefer WaitContext where a cancellation signal is available.
func (b *Bucket) Wait(n int) {
	_ = b.WaitContext(context.Background(), n)
}

// WaitContext blocks until n bytes are permitted by the rate limit or ctx is done. On cancellation the
// not-yet-elapsed part of this caller's reservation is returned to the bucket (best effort) and
// ctx.Err() is returned. A nil ctx behaves like context.Background().
func (b *Bucket) WaitContext(ctx context.Context, n int) error {
	if b == nil || n <= 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	done := ctx.Done()
	const (
		burstWindowNano   = int64(250 * time.Millisecond)
		maxQueueDelayNano = int64(2 * time.Second)
		sleepStepNano     = int64(200 * time.Millisecond)
	)

	var targetNano, costNano int64
	var startEpoch uint64
	for {
		startEpoch = b.epoch.Load()
		bps := b.rateBps.Load()
		if bps <= 0 {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		// Cost of n bytes in nanoseconds: n * 1e9 / bps
		costNano = costDurationNano(n, bps)
		if costNano <= 0 {
			return nil
		}

		now := time.Now().UnixNano()
		minBase := now - burstWindowNano
		maxNext := now + maxQueueDelayNano

		prev := b.nextFreeNano.Load()
		base := prev
		if base < minBase {
			base = minBase
		}
		next := base + costNano
		// When concurrent streams fill the virtual queue past maxQueueDelayNano, wait
		// without reserving rather than clamping `next` (which would drop token debt
		// and allow bandwidth-limit bypass under high concurrency).
		if next > maxNext && base > now {
			wait := base - now
			if wait > sleepStepNano {
				wait = sleepStepNano
			}
			if wait < int64(2*time.Millisecond) {
				wait = int64(2 * time.Millisecond)
			}
			if !sleepOrDone(done, time.Duration(wait)) {
				return ctx.Err()
			}
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if b.nextFreeNano.CompareAndSwap(prev, next) {
			targetNano = next
			break
		}
	}

	for {
		if b.rateBps.Load() <= 0 || b.epoch.Load() != startEpoch {
			return nil
		}
		if err := ctx.Err(); err != nil {
			b.refund(targetNano, costNano, startEpoch)
			return err
		}
		rem := targetNano - time.Now().UnixNano()
		if rem <= int64(time.Millisecond) {
			return nil
		}
		step := rem
		if step > sleepStepNano {
			step = sleepStepNano
		}
		if !sleepOrDone(done, time.Duration(step)) {
			b.refund(targetNano, costNano, startEpoch)
			return ctx.Err()
		}
		if step == rem {
			return nil
		}
	}
}

func costDurationNano(n int, bps int64) int64 {
	if n <= 0 || bps <= 0 {
		return 0
	}
	const maxSafeN = (1<<63 - 1) / 1_000_000_000
	if int64(n) > maxSafeN {
		sec := int64(n) / bps
		rem := int64(n) % bps
		return sec*1_000_000_000 + (rem*1_000_000_000)/bps
	}
	return (int64(n) * 1_000_000_000) / bps
}

// refund returns the unused portion of a cancelled reservation [targetNano-costNano, targetNano]
// without underflowing below the GCRA burst floor (now - 250ms) or leaving phantom debt when
// multiple concurrent waiters cancel out of order.
func (b *Bucket) refund(targetNano, costNano int64, startEpoch uint64) {
	const burstWindowNano = int64(250 * time.Millisecond)
	for {
		if b.rateBps.Load() <= 0 || b.epoch.Load() != startEpoch {
			return
		}
		now := time.Now().UnixNano()
		minBase := now - burstWindowNano
		effBase := targetNano - costNano
		if effBase < minBase {
			effBase = minBase
		}
		refundable := targetNano - effBase
		if refundable <= 0 {
			return
		}
		cur := b.nextFreeNano.Load()
		if cur <= minBase {
			return
		}
		restored := cur - refundable
		if restored < minBase {
			restored = minBase
		}
		if restored >= cur {
			return
		}
		if b.nextFreeNano.CompareAndSwap(cur, restored) {
			return
		}
	}
}

// sleepOrDone sleeps for d, returning false early if done is closed.
func sleepOrDone(done <-chan struct{}, d time.Duration) bool {
	if done == nil {
		time.Sleep(d)
		return true
	}
	select {
	case <-done:
		return false
	default:
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-done:
		return false
	}
}

// Reader wraps an io.Reader with optional user and node lock-free rate limiting.
// When Ctx is set, rate-limit waits abort as soon as it is done (the bytes already read are still
// returned so callers observe the subsequent read/write error promptly).
type Reader struct {
	R     io.Reader
	Limit *Bucket
	Node  *Bucket
	Ctx   context.Context
}

func (r *Reader) Read(p []byte) (int, error) {
	n, err := r.R.Read(p)
	if n > 0 {
		ctx := r.Ctx
		if ctx == nil {
			ctx = context.Background()
		}
		if r.Limit != nil {
			_ = r.Limit.WaitContext(ctx, n)
		}
		if r.Node != nil {
			_ = r.Node.WaitContext(ctx, n)
		}
	}
	return n, err
}
