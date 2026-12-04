package protocol

import (
	"crypto/rand"
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// replayBlockWords is the number of 64-bit words in one Bloom block (512 bits = one 64-byte
	// cache line). Every token sets exactly one bit in each word of a single block, so a probe
	// touches one cache line per generation ("sectorized" blocked Bloom filter, k = 8).
	replayBlockWords = 8
	replayHashes     = replayBlockWords

	// replayGenerations: the active generation and the previous one are probed; the third is
	// the oldest and is cleared on rotation while no reader is using it, which keeps the hot
	// path free of locks.
	replayGenerations = 3

	// replayDefaultGenBits sizes the shared VMess AuthID / Shadowsocks TCP salt filter:
	// 16 Mbit (2 MiB) per generation, 6 MiB in total, allocated lazily on first use.
	// Approximate false-positive rate (both probed generations full, n = rate * window):
	//   500 conn/s  (n ≈ 125k):  ~1e-9
	//   2000 conn/s (n ≈ 500k):  ~1e-5
	//   5000 conn/s (n ≈ 1.25M): ~0.3%
	replayDefaultGenBits = 1 << 24
	replayWindowSecs     = 250 // >241s VMess [-120,+120] timestamp window with safety margin

	// Shadowsocks AEAD UDP stores one salt per *packet*, so it gets its own filter (see
	// newSSUDPReplayFilter) instead of polluting the handshake filter above.
	ssUDPReplayGenBits   = 1 << 23 // 8 Mbit (1 MiB) per generation, 3 MiB in total
	ssUDPReplayWindow    = 120
	ssUDPReplayGenTokens = 512 << 10 // rotate early after 512Ki packets: FP stays <~0.15%
)

// replayFilter is a lock-free, zero-allocation, rotating, cache-line-blocked atomic Bloom filter
// (modeled after xray-core's TimedUserValidator and shadowsocks-rust's salt replay filter) used to
// detect replayed VMess AuthIDs and Shadowsocks salts in O(1).
//
// A token inserted at time t is guaranteed to be detected until at least t+window (it lives in the
// active generation, then in the previous one). If genTokens > 0 the filter additionally rotates
// once a generation holds genTokens insertions; this bounds the false-positive rate under heavy
// load at the cost of a shorter effective window (used for best-effort per-packet UDP salts).
//
// The zero value is ready to use with the default handshake configuration. Configuration fields
// must not be changed after the first CheckAndMark call.
type replayFilter struct {
	genBits   uint64 // bits per generation; power of two >= 512 (0 = replayDefaultGenBits)
	window    int64  // rotation period in seconds (0 = replayWindowSecs)
	genTokens int64  // optional early-rotation threshold in insertions per generation (0 = off)

	once  sync.Once
	state *replayState // immutable after once

	active   atomic.Uint32 // index of the active generation in [0, replayGenerations)
	rotateAt atomic.Int64  // unix seconds of the next time-based rotation
	inserts  atomic.Int64  // insertions into the active generation (only tracked if genTokens > 0)
	rotateMu sync.Mutex    // single-rotator guard (blocking on time rotation, TryLock on count rotation)
	hits     atomic.Uint64 // replays detected (metric)
}

type replayState struct {
	gens      [replayGenerations][]atomic.Uint64
	blockMask uint64
	seed1     uint64
	seed2     uint64
	window    int64
}

func newSSUDPReplayFilter() *replayFilter {
	return &replayFilter{genBits: ssUDPReplayGenBits, window: ssUDPReplayWindow, genTokens: ssUDPReplayGenTokens}
}

func (f *replayFilter) init() {
	bits := f.genBits
	if bits == 0 {
		bits = replayDefaultGenBits
	}
	if bits < replayBlockWords*64 || bits&(bits-1) != 0 {
		panic("protocol: replayFilter genBits must be a power of two >= 512")
	}
	window := f.window
	if window <= 0 {
		window = replayWindowSecs
	}
	words := bits / 64
	st := &replayState{blockMask: words/replayBlockWords - 1, window: window}
	// One backing array: large allocations are page aligned, so every block starts on a cache line.
	backing := make([]atomic.Uint64, words*replayGenerations)
	for g := range st.gens {
		st.gens[g] = backing[uint64(g)*words : uint64(g+1)*words : uint64(g+1)*words]
	}
	var seed [16]byte
	if _, err := rand.Read(seed[:]); err != nil {
		binary.LittleEndian.PutUint64(seed[:8], uint64(time.Now().UnixNano()))
	}
	st.seed1 = binary.LittleEndian.Uint64(seed[0:8])
	st.seed2 = binary.LittleEndian.Uint64(seed[8:16])
	f.rotateAt.Store(time.Now().Unix() + window)
	f.state = st
}

// CheckAndMark records a >=16-byte handshake token (AuthID or salt) and returns true if it was
// already observed within the replay window. Must only be called AFTER cryptographic user
// authentication succeeds so unauthenticated probes cannot pollute the filter.
func (f *replayFilter) CheckAndMark(token []byte) bool {
	if len(token) < 16 {
		return false
	}
	f.once.Do(f.init)
	st := f.state

	if now := time.Now().Unix(); now >= f.rotateAt.Load() {
		f.rotate(st, now, false)
	}

	// Keyed hashing (per-process random seed) so authenticated clients cannot aim tokens at
	// specific blocks. h1 selects the block, 6-bit slices of h2 select one bit per word.
	h1 := splitMix64(binary.LittleEndian.Uint64(token[0:8]) ^ st.seed1)
	h2 := splitMix64(binary.LittleEndian.Uint64(token[8:16]) ^ st.seed2 ^ h1)
	base := (h1 & st.blockMask) * replayBlockWords

	a := f.active.Load()
	cur := st.gens[a][base : base+replayBlockWords : base+replayBlockWords]
	prev := st.gens[(a+replayGenerations-1)%replayGenerations][base : base+replayBlockWords : base+replayBlockWords]

	inCur, inPrev := true, true
	for i := 0; i < replayHashes; i++ {
		mask := uint64(1) << ((h2 >> (6 * uint(i))) & 63)
		if cur[i].Or(mask)&mask == 0 {
			inCur = false
		}
		if prev[i].Load()&mask == 0 {
			inPrev = false
		}
	}
	if inCur || inPrev {
		f.hits.Add(1)
		return true
	}
	if f.genTokens > 0 && f.inserts.Add(1) >= f.genTokens {
		f.rotate(st, time.Now().Unix(), true)
	}
	return false
}

// Hits returns the number of replays detected since start.
func (f *replayFilter) Hits() uint64 { return f.hits.Load() }

// rotate advances the active generation. Time-based callers block on rotateMu and re-check
// rotateAt so concurrent callers after a multi-window idle period (>= 2*window, steps == 2)
// never mark into a stale generation that is about to be rotated out; count-based callers use
// TryLock so packet hot paths remain non-blocking.
func (f *replayFilter) rotate(st *replayState, now int64, byCount bool) {
	if byCount {
		if !f.rotateMu.TryLock() {
			return
		}
	} else {
		f.rotateMu.Lock()
	}
	defer f.rotateMu.Unlock()

	due := f.rotateAt.Load()
	if byCount {
		if f.inserts.Load() < f.genTokens {
			return
		}
	} else if now < due {
		return
	}
	steps := 1
	if !byCount && now >= due+st.window {
		// Idle for more than a full window: both probed generations are stale.
		steps = 2
	}
	for ; steps > 0; steps-- {
		// The generation after the active one is the oldest: readers that loaded the current
		// active index probe only active and active-1, so clearing it is race-free.
		next := (f.active.Load() + 1) % replayGenerations
		g := st.gens[next]
		for i := range g {
			g[i].Store(0)
		}
		f.inserts.Store(0)
		f.active.Store(next)
	}
	f.rotateAt.Store(now + st.window)
}

func splitMix64(z uint64) uint64 {
	z += 0x9e3779b97f4a7c15
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}
