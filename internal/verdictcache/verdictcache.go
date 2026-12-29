// Package verdictcache reuses a successful review verdict for an identical
// submission within a short window. State is process-local and resets on
// restart; the cache stores a digest of the input, never the input itself.
package verdictcache

import (
	"crypto/sha256"
	"fmt"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
)

const (
	maxEntryAge       = time.Hour
	sweepInterval     = time.Minute
	DefaultMaxEntries = 100000
)

// Cache maps a submission key to a cached verdict value. It is backed by a
// fixed-size LRU so capacity eviction is O(1) and hot entries stay resident.
type Cache struct {
	lru *lru.Cache[string, entry]
}

type entry struct {
	value any
	at    time.Time
}

// New creates a Cache with the default entry cap and starts a sweeper.
func New() *Cache { return NewWithLimit(DefaultMaxEntries) }

// NewWithLimit creates a Cache with an explicit entry cap (<=0 uses the default).
func NewWithLimit(maxEntries int) *Cache {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	c, err := lru.New[string, entry](maxEntries)
	if err != nil {
		c, _ = lru.New[string, entry](DefaultMaxEntries)
	}
	cache := &Cache{lru: c}
	go cache.sweepLoop()
	return cache
}

// Resize changes the entry cap, evicting least-recently-used entries when it
// shrinks. <=0 uses the default cap.
func (c *Cache) Resize(maxEntries int) {
	if c == nil || c.lru == nil {
		return
	}
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	c.lru.Resize(maxEntries)
}

// Key derives a cache key from length-prefixed parts.
func Key(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		fmt.Fprintf(h, "%d:", len(p))
		h.Write([]byte(p))
	}
	return string(h.Sum(nil))
}

// Get returns the value recorded for key when it is still within ttl of now.
func (c *Cache) Get(key string, ttl time.Duration, now time.Time) (any, bool) {
	if ttl <= 0 {
		return nil, false
	}
	e, ok := c.lru.Get(key)
	if !ok {
		return nil, false
	}
	if now.Sub(e.at) > ttl {
		c.lru.Remove(key)
		return nil, false
	}
	return e.value, true
}

// Put records value for key, replacing any previous entry. The LRU evicts the
// least-recently-used entry when the cache is full.
func (c *Cache) Put(key string, value any, now time.Time) {
	c.lru.Add(key, entry{value: value, at: now})
}

// Len returns the current number of entries (used by tests and metrics).
func (c *Cache) Len() int {
	if c == nil || c.lru == nil {
		return 0
	}
	return c.lru.Len()
}

func (c *Cache) sweepLoop() {
	for {
		time.Sleep(sweepInterval)
		c.sweep(time.Now())
	}
}

func (c *Cache) sweep(now time.Time) {
	for _, k := range c.lru.Keys() {
		e, ok := c.lru.Peek(k)
		if ok && now.Sub(e.at) > maxEntryAge {
			c.lru.Remove(k)
		}
	}
}
