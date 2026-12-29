package verdictcache

import (
	"testing"
	"time"
)

func TestCacheGetPutTTL(t *testing.T) {
	c := NewWithLimit(10)
	now := time.Now()
	c.Put("k", "v", now)
	if v, ok := c.Get("k", time.Minute, now.Add(30*time.Second)); !ok || v != "v" {
		t.Fatalf("get = %v/%v, want v/true", v, ok)
	}
	if _, ok := c.Get("k", time.Minute, now.Add(2*time.Minute)); ok {
		t.Error("expired entry returned")
	}
	if _, ok := c.Get("missing", time.Minute, now); ok {
		t.Error("missing key returned")
	}
	if _, ok := c.Get("k", 0, now); ok {
		t.Error("zero ttl returned an entry")
	}
}

func TestCacheCapacityEvictsOldest(t *testing.T) {
	c := NewWithLimit(2)
	now := time.Now()
	c.Put("a", 1, now)
	c.Put("b", 2, now.Add(time.Second))
	c.Put("c", 3, now.Add(2*time.Second))
	if c.Len() != 2 {
		t.Fatalf("len = %d, want 2", c.Len())
	}
	if _, ok := c.Get("a", time.Hour, now.Add(3*time.Second)); ok {
		t.Error("oldest entry was not evicted")
	}
	if v, ok := c.Get("c", time.Hour, now.Add(3*time.Second)); !ok || v != 3 {
		t.Errorf("newest entry = %v/%v", v, ok)
	}
}

func TestKeyIsDeterministicAndLengthPrefixed(t *testing.T) {
	if Key("a", "bc") == Key("ab", "c") {
		t.Error("length prefix collision")
	}
	if Key("a", "b") != Key("a", "b") {
		t.Error("key not deterministic")
	}
}

func TestCacheLRURefreshesAndResizes(t *testing.T) {
	c := NewWithLimit(2)
	now := time.Now()
	c.Put("a", 1, now)
	c.Put("b", 2, now)
	if _, ok := c.Get("a", time.Hour, now.Add(time.Second)); !ok {
		t.Fatal("expected a to be present")
	}
	c.Put("c", 3, now.Add(2*time.Second))
	if _, ok := c.Get("b", time.Hour, now.Add(3*time.Second)); ok {
		t.Error("least-recently-used b should have been evicted")
	}
	if e, ok := c.lru.Peek("a"); !ok || e.value != 1 {
		t.Errorf("recently-used a = %+v/%v, want 1/true", e, ok)
	}
	c.Resize(1)
	if c.Len() != 1 {
		t.Fatalf("len after resize = %d, want 1", c.Len())
	}
	if _, ok := c.Get("c", time.Hour, now.Add(3*time.Second)); !ok {
		t.Error("most-recently-used c should survive resize")
	}
	if _, ok := c.Get("a", time.Hour, now.Add(3*time.Second)); ok {
		t.Error("a should be evicted after resize")
	}
}
