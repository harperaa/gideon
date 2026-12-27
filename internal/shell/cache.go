package shell

import (
	"container/list"
	"crypto/sha256"
	"fmt"
	"slices"
	"sync"
	"time"
)

// Limits of a Cache.
const (
	// CacheLifetime is how long an answer stays the same.
	CacheLifetime = time.Hour

	maxAnswers           = 4096
	maxAnswersPerOwner   = 128
	maxCacheBytes        = 8 << 20
	maxCacheBytesPerUser = 512 << 10
	maxAnswerBytes       = 64 << 10
	// answerOverhead is about what an entry needs besides its texts.
	answerOverhead = 512
)

// Owner is one user from one address on one service. It is a hash, so that a
// cache holds no names or addresses.
type Owner [sha256.Size]byte

// OwnerOf returns the owner with these properties.
func OwnerOf(properties ...string) Owner {
	return sha256.Sum256(fmt.Appendf(nil, "%q", properties))
}

type answerKey struct {
	owner Owner
	// command is a hash too, so that long commands need no memory.
	command [sha256.Size]byte
}

type answer struct {
	key      answerKey
	output   string
	expires  time.Time
	subjects []string
	size     int
	volatile bool
	changes  bool
	fixed    bool
	// element is its place among all answers.
	element *list.Element
}

type ownedAnswers struct {
	answers map[[sha256.Size]byte]*answer
	bytes   int
}

// Cache keeps the answers of the model in memory. An owner only ever gets its
// own. Old answers are removed while it is used, so it needs no goroutine.
type Cache struct {
	now func() time.Time

	mu     sync.Mutex
	owners map[Owner]*ownedAnswers
	order  *list.List // of *answer, oldest first
	bytes  int
}

// NewCache returns an empty cache. now is time.Now unless a test needs its own.
func NewCache(now func() time.Time) *Cache {
	return &Cache{now: now, owners: make(map[Owner]*ownedAnswers), order: list.New()}
}

func keyOf(owner Owner, scope string, c *Command) answerKey {
	return answerKey{owner, sha256.Sum256(fmt.Appendf(nil, "%q %q", scope, c.text))}
}

// Get returns the answer that owner got for the same command in the same scope.
// It finds an output that should vary only when stale is set.
func (c *Cache) Get(owner Owner, scope string, command *Command, stale bool) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expire()
	found := c.find(keyOf(owner, scope, command))
	if found == nil || found.volatile && !stale {
		return "", false
	}
	return found.output, true
}

func (c *Cache) find(key answerKey) *answer {
	if owned := c.owners[key.owner]; owned != nil {
		return owned.answers[key.command]
	}
	return nil
}

// Add keeps output and returns what the client should see: when the same command
// was answered in the meantime, over another connection, that answer.
func (c *Cache) Add(owner Owner, scope string, command *Command, output string) string {
	added := &answer{
		key: keyOf(owner, scope, command), output: output, expires: c.now().Add(CacheLifetime),
		subjects: command.subjects(), volatile: command.Volatile(), changes: command.Changes(), fixed: command.fixed(),
	}
	added.size = answerOverhead + len(output)
	for _, subject := range added.subjects {
		added.size += len(subject)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	c.expire()
	if present := c.find(added.key); present != nil {
		if !present.volatile {
			return present.output
		}
		c.remove(present)
	}
	if len(output) > maxAnswerBytes {
		return output
	}
	owned := c.owners[owner]
	for owned != nil && (len(owned.answers) >= maxAnswersPerOwner || owned.bytes+added.size > maxCacheBytesPerUser) {
		c.remove(owned.oldest())
		owned = c.owners[owner]
	}
	for c.order.Len() >= maxAnswers || c.bytes+added.size > maxCacheBytes {
		c.remove(c.order.Front().Value.(*answer))
	}
	if owned = c.owners[owner]; owned == nil {
		owned = &ownedAnswers{answers: make(map[[sha256.Size]byte]*answer)}
		c.owners[owner] = owned
	}
	owned.answers[added.key.command] = added
	owned.bytes += added.size
	c.bytes += added.size
	added.element = c.order.PushBack(added)
	return output
}

// Changed drops the answers of owner that may be wrong after command. It keeps
// what describes the machine, and the outcome of changes to other files.
func (c *Cache) Changed(owner Owner, command *Command) {
	subjects := command.subjects()
	c.mu.Lock()
	defer c.mu.Unlock()
	owned := c.owners[owner]
	if owned == nil {
		return
	}
	for _, kept := range owned.answers {
		related := slices.ContainsFunc(subjects, func(subject string) bool { return slices.Contains(kept.subjects, subject) })
		if related || !kept.fixed && !kept.changes {
			c.remove(kept)
		}
	}
}

// oldest is only called when there is an answer.
func (o *ownedAnswers) oldest() *answer {
	var oldest *answer
	for _, candidate := range o.answers {
		if oldest == nil || candidate.expires.Before(oldest.expires) {
			oldest = candidate
		}
	}
	return oldest
}

// expire removes the answers whose time is over.
func (c *Cache) expire() {
	now := c.now()
	for first := c.order.Front(); first != nil; first = c.order.Front() {
		oldest := first.Value.(*answer)
		if now.Before(oldest.expires) {
			return
		}
		c.remove(oldest)
	}
}

func (c *Cache) remove(old *answer) {
	c.order.Remove(old.element)
	c.bytes -= old.size
	owned := c.owners[old.key.owner]
	delete(owned.answers, old.key.command)
	owned.bytes -= old.size
	if len(owned.answers) == 0 {
		delete(c.owners, old.key.owner)
	}
}
