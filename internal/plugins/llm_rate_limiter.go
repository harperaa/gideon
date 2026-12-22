package plugins

import (
	"container/list"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/harperaa/gideon/v3/internal/parser"
	"golang.org/x/time/rate"
)

const (
	// rateLimitMinIdle is the shortest time an unused bucket is kept. Buckets
	// with a longer window are kept for that window instead, by which time they
	// have refilled completely, so dropping them never grants extra requests.
	rateLimitMinIdle = 5 * time.Minute
	// rateLimitSweepInterval is how often a request also sweeps the services it
	// does not belong to, so a service that goes quiet releases its memory.
	rateLimitSweepInterval = time.Minute
	// rateLimitMaxIPsPerService caps the per-IP buckets of one service. At the
	// cap, the least recently seen client is dropped to make room.
	rateLimitMaxIPsPerService = 10_000
)

// llmRateLimits is the process-wide limiter state. It outlives the short-lived
// LLMHoneypot values, which are rebuilt for every command.
var llmRateLimits = newLLMRateLimiter()

// requestLimit allows a burst of up to requests, refilled evenly over
// windowSeconds. The zero value means no limit.
type requestLimit struct {
	requests      int
	windowSeconds int
}

func (l requestLimit) enabled() bool {
	return l.requests > 0 && l.windowSeconds > 0
}

func (l requestLimit) newBucket() *rate.Limiter {
	return rate.NewLimiter(rate.Limit(float64(l.requests)/float64(l.windowSeconds)), l.requests)
}

func (l requestLimit) idleTTL() time.Duration {
	return max(time.Duration(l.windowSeconds)*time.Second, rateLimitMinIdle)
}

// serviceKey identifies the buckets of one service. The limits are part of the
// key so that a reloaded service with new limits starts with fresh buckets; the
// old ones expire like any other idle state.
type serviceKey struct {
	service string
	perIP   requestLimit
	global  requestLimit
}

type ipBucket struct {
	ip       string
	limiter  *rate.Limiter
	lastSeen time.Time
}

type serviceBuckets struct {
	global   *rate.Limiter // nil when the service has no global limit
	ips      map[string]*list.Element
	recent   *list.List // of *ipBucket, most recently seen first
	lastSeen time.Time
}

// llmRateLimiter holds the per-IP and global request buckets of every LLM
// service. Idle buckets are removed while serving requests, so it needs no
// background goroutine and nothing has to stop it.
type llmRateLimiter struct {
	now      func() time.Time
	maxIPs   int
	mu       sync.Mutex
	services map[serviceKey]*serviceBuckets
	swept    time.Time
}

func newLLMRateLimiter() *llmRateLimiter {
	return &llmRateLimiter{
		now:      time.Now,
		maxIPs:   rateLimitMaxIPsPerService,
		services: make(map[serviceKey]*serviceBuckets),
	}
}

// allow takes one request from the client's bucket and from the service's
// global bucket, or from neither: a request refused by one limit does not use
// up the other.
func (l *llmRateLimiter) allow(service, clientIP string, perIP, global requestLimit) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	l.sweep(now)

	key := serviceKey{service: service, perIP: perIP, global: global}
	buckets, ok := l.services[key]
	if !ok {
		buckets = &serviceBuckets{ips: make(map[string]*list.Element), recent: list.New()}
		if global.enabled() {
			buckets.global = global.newBucket()
		}
		l.services[key] = buckets
	}
	buckets.lastSeen = now

	var reserved *rate.Reservation
	if perIP.enabled() {
		buckets.evictIdle(now, perIP.idleTTL())
		reserved = buckets.forIP(clientIP, perIP, now, l.maxIPs).ReserveN(now, 1)
		if reserved.DelayFrom(now) > 0 {
			reserved.CancelAt(now)
			return fmt.Errorf("rate limit exceeded for IP %s", clientIP)
		}
	}

	if buckets.global != nil && !buckets.global.AllowN(now, 1) {
		if reserved != nil {
			reserved.CancelAt(now)
		}
		return fmt.Errorf("global rate limit exceeded for service %q", service)
	}

	return nil
}

// sweep removes idle state from every service, at most once per interval.
func (l *llmRateLimiter) sweep(now time.Time) {
	if now.Sub(l.swept) < rateLimitSweepInterval {
		return
	}
	l.swept = now
	for key, buckets := range l.services {
		if now.Sub(buckets.lastSeen) >= max(key.perIP.idleTTL(), key.global.idleTTL()) {
			delete(l.services, key)
			continue
		}
		buckets.evictIdle(now, key.perIP.idleTTL())
	}
}

// evictIdle drops the clients not seen for ttl. The list is ordered by last
// use, so it only visits entries it removes.
func (b *serviceBuckets) evictIdle(now time.Time, ttl time.Duration) {
	for oldest := b.recent.Back(); oldest != nil; oldest = b.recent.Back() {
		if now.Sub(oldest.Value.(*ipBucket).lastSeen) < ttl {
			return
		}
		b.remove(oldest)
	}
}

// forIP returns the client's bucket, creating it if needed, and marks it as
// the most recently seen one.
func (b *serviceBuckets) forIP(ip string, limit requestLimit, now time.Time, maxIPs int) *rate.Limiter {
	if element, ok := b.ips[ip]; ok {
		bucket := element.Value.(*ipBucket)
		bucket.lastSeen = now
		b.recent.MoveToFront(element)
		return bucket.limiter
	}

	if b.recent.Len() >= maxIPs {
		b.remove(b.recent.Back())
	}
	bucket := &ipBucket{ip: ip, limiter: limit.newBucket(), lastSeen: now}
	b.ips[ip] = b.recent.PushFront(bucket)
	return bucket.limiter
}

func (b *serviceBuckets) remove(element *list.Element) {
	delete(b.ips, element.Value.(*ipBucket).ip)
	b.recent.Remove(element)
}

// serviceID identifies a service by what it listens on. The validator rejects
// two services with the same protocol and address.
func serviceID(servConf parser.GideonServiceConfiguration) string {
	return strings.ToLower(servConf.Protocol) + "://" + strings.TrimSpace(servConf.Address)
}
