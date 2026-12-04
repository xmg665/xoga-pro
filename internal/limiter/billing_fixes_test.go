package limiter

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

// Low: a long rate-limit wait must be cancellable and must return the unused reservation.
func TestWaitContextCancelsAndRefunds(t *testing.T) {
	b := NewBucketBps(2048) // 64 KiB => ~32s wait
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := b.WaitContext(ctx, 64*1024)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline error, got %v", err)
	}
	if el := time.Since(start); el > time.Second {
		t.Fatalf("cancelled wait took %v", el)
	}
	// The unused ~32s of reservation was refunded: next free slot is about now.
	if debt := time.Duration(b.nextFreeNano.Load() - time.Now().UnixNano()); debt > 500*time.Millisecond {
		t.Fatalf("cancelled reservation not refunded, debt=%v", debt)
	}
}

func TestWaitContextAlreadyCancelledAndUnlimited(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := NewBucketBps(0).WaitContext(ctx, 1<<20); err != nil {
		t.Fatalf("unlimited bucket must not fail: %v", err)
	}
	var nilBucket *Bucket
	if err := nilBucket.WaitContext(ctx, 10); err != nil {
		t.Fatal(err)
	}
	b := NewBucketBps(1024)
	start := time.Now()
	if err := b.WaitContext(ctx, 64*1024); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected Canceled, got %v", err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("already-cancelled context still blocked")
	}
}

func TestWaitStillThrottles(t *testing.T) {
	b := NewBucketBps(100_000)
	// Drain burst allowance, then 30 KB must take roughly >= 300ms - 250ms burst.
	start := time.Now()
	b.Wait(25_000)
	b.Wait(30_000)
	if el := time.Since(start); el < 200*time.Millisecond {
		t.Fatalf("Wait no longer throttles: %v", el)
	}
}

func TestReaderCtxAbortsWait(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	r := &Reader{R: bytes.NewReader(make([]byte, 64*1024)), Limit: NewBucketBps(1024), Ctx: ctx}
	start := time.Now()
	buf := make([]byte, 64*1024)
	n, _ := r.Read(buf)
	if n != len(buf) {
		t.Fatalf("read %d", n)
	}
	if time.Since(start) > time.Second {
		t.Fatal("Reader with Ctx kept waiting after cancellation")
	}
}
