package ttlcache

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestCache(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New[string, int](2, time.Minute, func() time.Time { return now })

	assert.True(t, c.Add("a", 1))
	assert.False(t, c.Add("a", 2), "an entry is not replaced by Add")
	value, ok := c.Get("a")
	assert.True(t, ok)
	assert.Equal(t, 1, value)

	now = now.Add(time.Minute)
	_, ok = c.Get("a")
	assert.False(t, ok, "entries expire")
	assert.True(t, c.Add("a", 3))

	c.Set("b", 1)
	c.Set("c", 1)
	_, ok = c.Get("a")
	assert.False(t, ok, "the oldest entry makes room")
	assert.Len(t, c.entries, 2)
	assert.Equal(t, 2, c.order.Len())

	c.Delete("b")
	c.Delete("missing")
	_, ok = c.Get("b")
	assert.False(t, ok)
}
