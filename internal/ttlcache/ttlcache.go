// Package ttlcache is a small in-memory cache with a size limit and an expiry.
package ttlcache

import (
	"container/list"
	"sync"
	"time"
)

type entry[K comparable, V any] struct {
	key     K
	value   V
	expires time.Time
}

// Cache holds at most a fixed number of entries. At the limit, the entry that
// was set first is dropped, so untrusted keys cannot use unbounded memory.
type Cache[K comparable, V any] struct {
	limit int
	ttl   time.Duration
	now   func() time.Time

	mu      sync.Mutex
	entries map[K]*list.Element
	order   *list.List // of *entry[K, V], oldest first
}

// New returns an empty cache. now is time.Now unless a test needs its own.
func New[K comparable, V any](limit int, ttl time.Duration, now func() time.Time) *Cache[K, V] {
	return &Cache[K, V]{
		limit:   max(limit, 1),
		ttl:     ttl,
		now:     now,
		entries: make(map[K]*list.Element),
		order:   list.New(),
	}
}

// Get returns the value of key unless it has expired.
func (c *Cache[K, V]) Get(key K) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.get(key)
}

func (c *Cache[K, V]) get(key K) (V, bool) {
	var zero V
	element, ok := c.entries[key]
	if !ok {
		return zero, false
	}
	e := element.Value.(*entry[K, V])
	if !c.now().Before(e.expires) {
		c.remove(element)
		return zero, false
	}
	return e.value, true
}

// Set stores value and restarts its expiry.
func (c *Cache[K, V]) Set(key K, value V) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.set(key, value)
}

func (c *Cache[K, V]) set(key K, value V) {
	if element, ok := c.entries[key]; ok {
		c.remove(element)
	}
	for c.order.Len() >= c.limit {
		c.remove(c.order.Front())
	}
	c.entries[key] = c.order.PushBack(&entry[K, V]{key, value, c.now().Add(c.ttl)})
}

// Add stores value only when key is not there, and reports whether it did.
func (c *Cache[K, V]) Add(key K, value V) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.get(key); ok {
		return false
	}
	c.set(key, value)
	return true
}

// Delete removes key.
func (c *Cache[K, V]) Delete(key K) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if element, ok := c.entries[key]; ok {
		c.remove(element)
	}
}

func (c *Cache[K, V]) remove(element *list.Element) {
	delete(c.entries, element.Value.(*entry[K, V]).key)
	c.order.Remove(element)
}
