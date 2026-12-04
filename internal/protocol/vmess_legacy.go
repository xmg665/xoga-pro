package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// vmessScanGuard bounds CPU spent on O(N) VMess authentication fallback scans (both explicit
// legacy HMAC-MD5 alterID/timestamp scans and >256-user cold AEAD AuthID scans after ipHints +
// hotRing miss), modeled after ssScanGuard:
//   - a global token bucket of vmessScanTrialRate trials/s (burst vmessScanTrialBurst) with upfront
//     min(maxCost, burst) reservation so concurrent probes cannot drive tokens into unbounded debt;
//   - a per-source-IP limit of vmessScanFailLimit failed scans per vmessScanFailWindow seconds
//     (IPv4 /32, IPv6 /64), exempting loopback and non-IP/pipe transports so local proxies and
//     unit/E2E tests never share or trip a single source bucket.
const (
	vmessScanTrialRate  = 500_000
	vmessScanTrialBurst = 1_000_000
	vmessScanFailLimit  = 32
	vmessScanFailWindow = 10
	vmessScanSlots      = 4096
)

type vmessScanGuard struct {
	rate  float64
	burst float64

	mu     sync.Mutex
	tokens float64
	last   int64 // unix nanos of last refill

	failLimit  uint32
	failWindow int64
	seed       uint64
	slots      [vmessScanSlots]atomic.Uint64 // hi 32 bits: window epoch, lo 32 bits: failures
}

var vmessScan = newVMessScanGuard(vmessScanTrialRate, vmessScanTrialBurst, vmessScanFailLimit, vmessScanFailWindow)

func newVMessScanGuard(rate, burst float64, failLimit uint32, failWindow int64) *vmessScanGuard {
	g := &vmessScanGuard{
		rate:       rate,
		burst:      burst,
		tokens:     burst,
		last:       time.Now().UnixNano(),
		failLimit:  failLimit,
		failWindow: failWindow,
	}
	var seed [8]byte
	_, _ = rand.Read(seed[:])
	g.seed = binary.LittleEndian.Uint64(seed[:])
	return g
}

func (g *vmessScanGuard) slotFor(ip netip.Addr) (*atomic.Uint64, bool) {
	if !ip.IsValid() || ip.IsLoopback() {
		return nil, false
	}
	ip = ip.Unmap()
	b := ip.As16()
	k := binary.LittleEndian.Uint64(b[0:8])
	if ip.Is4() {
		k ^= splitMix64(binary.LittleEndian.Uint64(b[8:16]))
	}
	return &g.slots[splitMix64(k^g.seed)%vmessScanSlots], true
}

func (g *vmessScanGuard) epoch() uint64 {
	return uint64(time.Now().Unix()/g.failWindow) & 0xFFFFFFFF
}

func (g *vmessScanGuard) refillLocked(now int64) {
	if now > g.last {
		g.tokens += float64(now-g.last) / 1e9 * g.rate
		if g.tokens > g.burst {
			g.tokens = g.burst
		}
	}
	g.last = now
}

func (g *vmessScanGuard) reserveFor(maxCost ...int) float64 {
	if len(maxCost) == 0 || maxCost[0] <= 0 {
		return 0
	}
	r := float64(maxCost[0])
	if r > g.burst {
		r = g.burst
	}
	return r
}

func (g *vmessScanGuard) begin(ip netip.Addr, maxCost ...int) bool {
	if slot, ok := g.slotFor(ip); ok {
		v := slot.Load()
		if v>>32 == g.epoch() && uint32(v) >= g.failLimit {
			return false
		}
	}
	reserve := g.reserveFor(maxCost...)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.refillLocked(time.Now().UnixNano())
	if g.tokens <= 0 {
		return false
	}
	g.tokens -= reserve
	if g.tokens < -g.burst {
		g.tokens = -g.burst
	}
	return true
}

func (g *vmessScanGuard) charge(tried int, maxCost ...int) {
	reserve := g.reserveFor(maxCost...)
	g.mu.Lock()
	g.refillLocked(time.Now().UnixNano())
	g.tokens += reserve - float64(tried)
	if g.tokens > g.burst {
		g.tokens = g.burst
	} else if g.tokens < -g.burst {
		g.tokens = -g.burst
	}
	g.mu.Unlock()
}

func (g *vmessScanGuard) recordFailure(ip netip.Addr) {
	slot, limited := g.slotFor(ip)
	if !limited {
		return
	}
	ep := g.epoch()
	for {
		v := slot.Load()
		nv := ep<<32 | 1
		if v>>32 == ep {
			if uint32(v) == math.MaxUint32 {
				return
			}
			nv = v + 1
		}
		if slot.CompareAndSwap(v, nv) {
			return
		}
	}
}

func (g *vmessScanGuard) end(ip netip.Addr, tried int, ok bool, maxCost ...int) {
	g.charge(tried, maxCost...)
	if !ok && tried > 0 {
		g.recordFailure(ip)
	}
}

// Legacy authentication is limited to explicitly configured users. The ±120-second
// window matches AEAD and covers legacy clients that randomize timestamps plus clock drift.
// M4 fix: cap alterID iteration count at 16 to limit CPU cost from probe traffic.
// When vmess_auth_mode=auto already checked primary UUIDs (n=0) in the shared O(1) ring,
// skip already-indexed timestamps (and short-circuit entirely when no user has alterID > 0)
// so unmatched probes never waste hundreds of HMAC-MD5s per connection.
func (s *Server) readLegacyVMessHeader(idx *UserIndex, reader io.Reader, authID [16]byte, clientIP ...netip.Addr) (*VMessUserEntry, []byte, error) {
	var ip netip.Addr
	if len(clientIP) > 0 {
		ip = clientIP[0]
	}
	entry, hdr, _, err := s.scanLegacyVMessHeader(idx, reader, authID, ip, true)
	return entry, hdr, err
}

func (s *Server) scanLegacyVMessHeader(idx *UserIndex, reader io.Reader, authID [16]byte, clientIP netip.Addr, recordFail bool) (*VMessUserEntry, []byte, bool, error) {
	if idx == nil || len(idx.VMessUsers) == 0 || len(s.cfg.VMessLegacyUsers) == 0 {
		return nil, nil, false, nil
	}
	now := time.Now().Unix()
	autoActive := s.cfg.VMessAuthMode != "aead"
	ringSynced := false
	if autoActive {
		if ws, we, ok := s.legacy.syncedWindowBounds(idx); ok && ws <= now-legacyAuthWindow && we >= now+legacyAuthWindow {
			ringSynced = true
		}
	}
	maxTrials := 0
	for _, cnt := range s.cfg.VMessLegacyUsers {
		if cnt < 0 {
			cnt = 0
		} else if cnt > 16 {
			cnt = 16
		}
		alters := cnt + 1
		if ringSynced {
			alters = cnt
		}
		maxTrials += alters * legacyWindowSize
		if maxTrials > vmessScanTrialBurst {
			maxTrials = vmessScanTrialBurst
			break
		}
	}
	if maxTrials <= 0 {
		return nil, nil, false, nil
	}
	if !vmessScan.begin(clientIP, maxTrials) {
		return nil, nil, false, nil
	}

	tried := 0
	for i := range idx.VMessUsers {
		entry := &idx.VMessUsers[i]
		count, enabled := s.cfg.VMessLegacyUsers[entry.User.ID]
		if !enabled || entry.User.IsDisabled() {
			continue
		}
		if count < 0 {
			count = 0
		} else if count > 16 {
			count = 16
		}
		var uWS, uWE int64
		var uCovered bool
		if autoActive {
			uWS, uWE, uCovered = s.legacy.windowBoundsForUUID(idx, entry.User.UUIDBytes)
		}
		id := entry.User.UUIDBytes
		for n := 0; n <= count; n++ {
			if !(n == 0 && uCovered && uWS <= now-legacyAuthWindow && uWE >= now+legacyAuthWindow) {
				var stamp [8]byte
				for ts := now - legacyAuthWindow; ts <= now+legacyAuthWindow; ts++ {
					if n == 0 && uCovered && ts >= uWS && ts <= uWE {
						continue
					}
					tried++
					binary.BigEndian.PutUint64(stamp[:], uint64(ts))
					tag := hmacMD5Stamp(id, stamp)
					if hmac.Equal(authID[:], tag[:]) {
						vmessScan.charge(tried, maxTrials)
						header, err := decodeLegacyVMessHeader(reader, entry.CmdKey, stamp)
						return entry, header, false, err
					}
				}
			}
			if n < count {
				id = nextVMessAlterID(id)
			}
		}
	}
	vmessScan.charge(tried, maxTrials)
	if tried > 0 && recordFail {
		vmessScan.recordFailure(clientIP)
	}
	return nil, nil, tried > 0, nil
}

func nextVMessAlterID(id [16]byte) [16]byte {
	digest := md5.New()
	_, _ = digest.Write(id[:])
	_, _ = digest.Write([]byte("16167dc8-16b6-4e6d-b8bb-65dd68113a81"))
	for {
		var next [16]byte
		digest.Sum(next[:0])
		if next != id {
			return next
		}
		_, _ = digest.Write([]byte("533eff8a-4113-4b10-b5ce-0f5d76b98cd2"))
	}
}

func decodeLegacyVMessHeader(reader io.Reader, key [16]byte, stamp [8]byte) ([]byte, error) {
	var repeated [32]byte
	for i := 0; i < len(repeated); i += len(stamp) {
		copy(repeated[i:], stamp[:])
	}
	iv := md5.Sum(repeated[:])
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	stream := &cipher.StreamReader{S: cipher.NewCFBDecrypter(block, iv[:]), R: reader}
	var header [38 + 2 + 2 + 255 + 15 + 4]byte
	if _, err := io.ReadFull(stream, header[:38]); err != nil {
		return nil, err
	}

	end := 38
	if header[37] == 1 || header[37] == 2 {
		if _, err := io.ReadFull(stream, header[end:end+3]); err != nil {
			return nil, err
		}
		end += 3
		switch header[40] {
		case 1:
			end += 4
		case 2:
			if _, err := io.ReadFull(stream, header[end:end+1]); err != nil {
				return nil, err
			}
			end += 1 + int(header[end])
		case 3:
			end += 16
		default:
			return nil, fmt.Errorf("invalid legacy atyp=0x%02x ver=0x%02x cmd=0x%02x", header[40], header[0], header[37])
		}
	}
	total := end + int(header[35]>>4) + 4
	readFrom := 38
	if header[37] == 1 || header[37] == 2 {
		readFrom = 41
		if header[40] == 2 {
			readFrom++
		}
	}
	if _, err := io.ReadFull(stream, header[readFrom:total]); err != nil {
		return nil, err
	}
	return header[:total], nil
}
