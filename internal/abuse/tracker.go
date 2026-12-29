// Package abuse provides in-memory per-IP abuse detection: it counts recent
// harmful ("block") verdicts per client IP within a sliding window and
// temporarily bans an IP that exceeds a threshold. State is process-local and
// resets on restart, which is appropriate for a single-instance gateway.
package abuse

import (
	"sort"
	"sync"
	"time"
)

const (
	maxTrackerEntries = 100000
	maxStrikesPerIP   = 1000
)

// Tracker records harmful strikes per IP and issues temporary bans.
type Tracker struct {
	mu      sync.Mutex
	strikes map[string][]int64 // ip -> unix-ms timestamps of harmful hits
	banned  map[string]int64   // ip -> ban-until unix-ms
}

// New creates a Tracker and starts a background sweeper to bound memory.
func New() *Tracker {
	t := &Tracker{
		strikes: make(map[string][]int64),
		banned:  make(map[string]int64),
	}
	go t.sweepLoop()
	return t
}

// Banned reports whether ip is currently banned and, if so, until when.
func (t *Tracker) Banned(ip string, now time.Time) (bool, time.Time) {
	nowMS := now.UnixMilli()
	t.mu.Lock()
	defer t.mu.Unlock()
	until, ok := t.banned[ip]
	if !ok {
		return false, time.Time{}
	}
	if nowMS >= until {
		delete(t.banned, ip)
		return false, time.Time{}
	}
	return true, time.UnixMilli(until)
}

// Snapshot returns the IPs currently banned as of now, each mapped to the time
// its ban expires. It is read-only: callers get a fresh copy and entries that
// have already expired are omitted, but nothing is deleted here — removal stays
// with Banned/sweepLoop so the ban lifecycle has a single owner. This exists so
// the admin console can report live bans without reaching into the map.
func (t *Tracker) Snapshot(now time.Time) map[string]time.Time {
	nowMS := now.UnixMilli()
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string]time.Time, len(t.banned))
	for ip, until := range t.banned {
		if until > nowMS {
			out[ip] = time.UnixMilli(until)
		}
	}
	return out
}

// Strike records a harmful hit for ip using the default tracker capacity.
// If the number of hits within the last windowSec seconds reaches maxHarmful,
// ip is banned for banSec seconds and the method returns (true, banUntil).
// Non-positive parameters disable the check.
func (t *Tracker) Strike(ip string, now time.Time, windowSec, maxHarmful, banSec int) (bool, time.Time) {
	return t.StrikeWithLimits(ip, now, windowSec, maxHarmful, banSec, maxTrackerEntries, maxStrikesPerIP)
}

// StrikeWithLimits records a harmful hit for ip with caller-provided tracker
// capacity limits. Non-positive capacity values fall back to defaults.
func (t *Tracker) StrikeWithLimits(ip string, now time.Time, windowSec, maxHarmful, banSec, maxEntries, maxStrikes int) (bool, time.Time) {
	if windowSec <= 0 || maxHarmful <= 0 || banSec <= 0 {
		return false, time.Time{}
	}
	if maxEntries <= 0 {
		maxEntries = maxTrackerEntries
	}
	if maxStrikes <= 0 {
		maxStrikes = maxStrikesPerIP
	}
	nowMS := now.UnixMilli()
	windowStart := nowMS - int64(windowSec)*1000

	t.mu.Lock()
	defer t.mu.Unlock()

	if _, known := t.strikes[ip]; !known {
		if _, banned := t.banned[ip]; !banned && len(t.strikes)+len(t.banned) >= maxEntries {
			t.trimToCapacityLocked(maxEntries - 1)
		}
	}

	// Prune timestamps outside the window, then append this hit.
	hits := t.strikes[ip]
	kept := hits[:0]
	for _, ts := range hits {
		if ts >= windowStart {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, nowMS)
	if len(kept) > maxStrikes {
		kept = kept[len(kept)-maxStrikes:]
	}
	t.strikes[ip] = kept

	if len(kept) >= maxHarmful {
		until := nowMS + int64(banSec)*1000
		t.banned[ip] = until
		delete(t.strikes, ip) // reset counter once banned
		return true, time.UnixMilli(until)
	}
	return false, time.Time{}
}

// trimToCapacityLocked drops the oldest tracked IPs until at most maxEntries
// remain. Lowering the configured capacity therefore releases excess state on
// the next strike instead of only evicting one entry per new IP.
func (t *Tracker) trimToCapacityLocked(maxEntries int) {
	excess := len(t.strikes) + len(t.banned) - maxEntries
	if excess <= 0 {
		return
	}
	if excess == 1 {
		t.evictOldestLocked()
		return
	}
	type entry struct {
		ip string
		ts int64
	}
	entries := make([]entry, 0, len(t.strikes)+len(t.banned))
	for ip, hits := range t.strikes {
		var ts int64
		if len(hits) > 0 {
			ts = hits[len(hits)-1]
		}
		entries = append(entries, entry{ip: ip, ts: ts})
	}
	for ip, until := range t.banned {
		entries = append(entries, entry{ip: ip, ts: until})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].ts != entries[j].ts {
			return entries[i].ts < entries[j].ts
		}
		return entries[i].ip < entries[j].ip
	})
	if excess > len(entries) {
		excess = len(entries)
	}
	for i := 0; i < excess; i++ {
		delete(t.strikes, entries[i].ip)
		delete(t.banned, entries[i].ip)
	}
}

// evictOldestLocked drops the oldest tracked IP when the tracker is full.
func (t *Tracker) evictOldestLocked() {
	var oldestIP string
	var oldest int64
	first := true
	for ip, hits := range t.strikes {
		var ts int64
		if len(hits) > 0 {
			ts = hits[len(hits)-1]
		}
		if first || ts < oldest {
			oldestIP, oldest, first = ip, ts, false
		}
	}
	for ip, until := range t.banned {
		if first || until < oldest {
			oldestIP, oldest, first = ip, until, false
		}
	}
	if !first {
		delete(t.strikes, oldestIP)
		delete(t.banned, oldestIP)
	}
}

// sweepLoop periodically drops expired bans and stale strike windows.
func (t *Tracker) sweepLoop() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		nowMS := time.Now().UnixMilli()
		t.mu.Lock()
		for ip, until := range t.banned {
			if nowMS >= until {
				delete(t.banned, ip)
			}
		}
		// Drop strike lists whose newest entry is over an hour old.
		cutoff := nowMS - 3600*1000
		for ip, hits := range t.strikes {
			if len(hits) == 0 || hits[len(hits)-1] < cutoff {
				delete(t.strikes, ip)
			}
		}
		t.mu.Unlock()
	}
}
