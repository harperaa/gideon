package artifacts

import (
	"container/list"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

const (
	// limiterMinIdle is the shortest time an unused bucket is kept. A bucket
	// with a longer window is kept for that window, by which time it is full
	// again, so dropping it never grants extra captures.
	limiterMinIdle = 5 * time.Minute
	// limiterMaxIPs caps the buckets. At the cap, the least recently seen
	// source is dropped to make room.
	limiterMaxIPs = 10_000
)

type ipBucket struct {
	ip       string
	limiter  *rate.Limiter
	lastSeen time.Time
}

// ipLimiter is a token bucket per source IP. Idle buckets are removed while
// serving other sources, so it needs no background goroutine.
type ipLimiter struct {
	limit  rate.Limit
	burst  int
	idle   time.Duration
	maxIPs int
	now    func() time.Time

	mu     sync.Mutex
	ips    map[string]*list.Element
	recent *list.List // of *ipBucket, most recently seen first
}

// IPLimiter is the limiter of artifact capture, for other features that count
// per source IP.
type IPLimiter struct{ limiter *ipLimiter }

// NewIPLimiter allows each source IP the given number of requests per window.
// Both must be greater than zero.
func NewIPLimiter(requests, windowSeconds int) *IPLimiter {
	return &IPLimiter{limiter: newIPLimiter(requests, windowSeconds)}
}

// Allow reports whether ip has a request left, and uses it.
func (l *IPLimiter) Allow(ip string) bool { return l.limiter.allow(ip) }

func newIPLimiter(requests, windowSeconds int) *ipLimiter {
	return &ipLimiter{
		limit:  rate.Limit(float64(requests) / float64(windowSeconds)),
		burst:  requests,
		idle:   max(time.Duration(windowSeconds)*time.Second, limiterMinIdle),
		maxIPs: limiterMaxIPs,
		now:    time.Now,
		ips:    make(map[string]*list.Element),
		recent: list.New(),
	}
}

func (l *ipLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	for oldest := l.recent.Back(); oldest != nil; oldest = l.recent.Back() {
		if now.Sub(oldest.Value.(*ipBucket).lastSeen) < l.idle {
			break
		}
		l.remove(oldest)
	}

	element, ok := l.ips[ip]
	if ok {
		l.recent.MoveToFront(element)
	} else {
		if l.recent.Len() >= l.maxIPs {
			l.remove(l.recent.Back())
		}
		element = l.recent.PushFront(&ipBucket{ip: ip, limiter: rate.NewLimiter(l.limit, l.burst)})
		l.ips[ip] = element
	}
	bucket := element.Value.(*ipBucket)
	bucket.lastSeen = now
	return bucket.limiter.AllowN(now, 1)
}

func (l *ipLimiter) remove(element *list.Element) {
	delete(l.ips, element.Value.(*ipBucket).ip)
	l.recent.Remove(element)
}
