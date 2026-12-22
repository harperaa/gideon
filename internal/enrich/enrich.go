// Package enrich adds context to source addresses that Gideon has already seen:
// the network they belong to, their reverse DNS name and what reputation
// services say about them.
//
// It is passive. It never opens a connection to the address, and a failed
// lookup only means that a field is missing.
package enrich

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/harperaa/gideon/v3/internal/textscan"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/internal/ttlcache"
	"github.com/oschwald/maxminddb-golang/v2"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	log "github.com/sirupsen/logrus"
	"golang.org/x/time/rate"
)

// EventMsg is the Msg of the events this package traces.
const EventMsg = "IP enrichment"

const (
	maxCachedIPs    = 10_000
	maxReverseNames = 5
	maxOrgBytes     = 200
	// maxDatabaseBytes keeps the memory for the ASN database bounded. It is
	// read into memory so that replacing the file cannot crash the runtime.
	maxDatabaseBytes = 64 << 20

	reverseDNSTimeout = 3 * time.Second
)

// Values of the reason label of gideon_enrichment_dropped_total.
const (
	dropQueueFull = "queue_full"
	dropShutdown  = "shutdown"
)

var droppedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Namespace: "gideon",
	Name:      "enrichment_dropped_total",
	Help:      "The total number of source addresses that were not enriched",
}, []string{"reason"})

// Config configures an Enricher.
type Config struct {
	// ASNDatabase is the path of a MaxMind-format ASN database, or empty.
	ASNDatabase string
	ReverseDNS  bool
	// AbuseIPDBKey and GreyNoiseKey enable the reputation services.
	AbuseIPDBKey string
	GreyNoiseKey string

	CacheTTL         time.Duration
	LookupsPerMinute int
	QueueSize        int
}

type resolver interface {
	LookupAddr(ctx context.Context, address string) ([]string, error)
}

// Enricher looks up addresses in the background and traces one event for each.
type Enricher struct {
	config   Config
	trace    tracer.Tracer
	database *maxminddb.Reader
	resolver resolver
	sources  []*reputationSource
	limiter  *rate.Limiter
	isPublic func(netip.Addr) bool

	// seen holds the addresses that are queued or were looked up recently.
	seen   *ttlcache.Cache[netip.Addr, struct{}]
	queue  chan netip.Addr
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
}

// New opens the ASN database and starts the background worker.
func New(config Config, trace tracer.Tracer) (*Enricher, error) {
	e, err := newEnricher(config, trace)
	if err != nil {
		return nil, err
	}
	go e.run()
	return e, nil
}

func newEnricher(config Config, trace tracer.Tracer) (*Enricher, error) {
	if config.CacheTTL <= 0 || config.LookupsPerMinute <= 0 || config.QueueSize <= 0 {
		return nil, errors.New("enrichment cache, rate and queue settings must be greater than zero")
	}
	e := &Enricher{
		config:   config,
		trace:    trace,
		sources:  reputationSources(config),
		limiter:  rate.NewLimiter(rate.Limit(float64(config.LookupsPerMinute)/60), 1),
		isPublic: IsPublic,
		seen:     ttlcache.New[netip.Addr, struct{}](maxCachedIPs, config.CacheTTL, time.Now),
		queue:    make(chan netip.Addr, config.QueueSize),
		done:     make(chan struct{}),
	}
	if config.ReverseDNS {
		e.resolver = net.DefaultResolver
	}
	if config.ASNDatabase != "" {
		database, err := openDatabase(config.ASNDatabase)
		if err != nil {
			return nil, err
		}
		e.database = database
	}
	if e.database == nil && e.resolver == nil && len(e.sources) == 0 {
		return nil, errors.New("enrichment is enabled but has no source: set asnDatabase, reverseDNS or a reputation API key")
	}
	e.ctx, e.cancel = context.WithCancel(context.Background())
	return e, nil
}

func openDatabase(path string) (*maxminddb.Reader, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("opening ASN database: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > maxDatabaseBytes {
		return nil, fmt.Errorf("opening ASN database: %s must be a file of at most %d bytes", path, maxDatabaseBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("opening ASN database: %w", err)
	}
	database, err := maxminddb.OpenBytes(data)
	if err != nil {
		return nil, fmt.Errorf("opening ASN database: %w", err)
	}
	return database, nil
}

// Close stops the worker and waits for it for at most the given time.
func (e *Enricher) Close(wait time.Duration) {
	if e == nil {
		return
	}
	e.cancel()
	select {
	case <-e.done:
	case <-time.After(wait):
		log.Warn("enrichment: a lookup was still running at shutdown")
	}
}

// Wrap returns a tracer strategy that queues the source address of each event
// and then runs next.
func (e *Enricher) Wrap(next tracer.Strategy) tracer.Strategy {
	return func(event tracer.Event) {
		e.Observe(event)
		next(event)
	}
}

// Observe queues the source address of event unless it was seen recently. It
// never blocks.
func (e *Enricher) Observe(event tracer.Event) {
	if event.SourceIp == "" || event.Enrichment != nil || event.Analysis != nil || e.ctx.Err() != nil {
		return
	}
	addr, err := netip.ParseAddr(event.SourceIp)
	if err != nil {
		return
	}
	addr = addr.Unmap().WithZone("")
	if !e.isPublic(addr) || !e.seen.Add(addr, struct{}{}) {
		return
	}
	select {
	case e.queue <- addr:
	default:
		// Forget it, so that its next event tries again.
		e.seen.Delete(addr)
		droppedTotal.WithLabelValues(dropQueueFull).Inc()
	}
}

func (e *Enricher) run() {
	defer close(e.done)
	for {
		select {
		case <-e.ctx.Done():
			droppedTotal.WithLabelValues(dropShutdown).Add(float64(len(e.queue)))
			return
		case addr := <-e.queue:
			if e.limiter.Wait(e.ctx) != nil {
				continue // shutting down
			}
			if result := e.lookup(e.ctx, addr); result != nil && e.ctx.Err() == nil {
				e.trace.TraceEvent(tracer.Event{
					Msg:        EventMsg,
					Status:     tracer.Stateless.String(),
					SourceIp:   addr.String(),
					Enrichment: result,
				})
			}
		}
	}
}

// lookup returns nil when nothing is known about addr.
func (e *Enricher) lookup(ctx context.Context, addr netip.Addr) *tracer.Enrichment {
	result := &tracer.Enrichment{}
	result.ASN, result.ASOrg = e.lookupASN(addr)
	result.ReverseDNS = e.lookupReverseDNS(ctx, addr)
	for _, source := range e.sources {
		if reputation := source.lookup(ctx, addr); reputation != nil {
			result.Reputation = append(result.Reputation, *reputation)
		}
	}
	if result.ASN == 0 && result.ASOrg == "" && len(result.ReverseDNS) == 0 && len(result.Reputation) == 0 {
		return nil
	}
	return result
}

func (e *Enricher) lookupASN(addr netip.Addr) (uint32, string) {
	if e.database == nil {
		return 0, ""
	}
	var record struct {
		Number       uint32 `maxminddb:"autonomous_system_number"`
		Organization string `maxminddb:"autonomous_system_organization"`
	}
	if err := e.database.Lookup(addr).Decode(&record); err != nil {
		log.Debugf("enrichment: ASN lookup failed: %s", err.Error())
		return 0, ""
	}
	return record.Number, textscan.Clean(record.Organization, maxOrgBytes)
}

// The length is checked separately: RE2 limits nested repeats.
var hostNamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$`)

// lookupReverseDNS asks the configured resolver. Whoever controls the address
// also controls the answer, so names with unexpected characters are dropped.
func (e *Enricher) lookupReverseDNS(ctx context.Context, addr netip.Addr) []string {
	if e.resolver == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, reverseDNSTimeout)
	defer cancel()
	names, err := e.resolver.LookupAddr(ctx, addr.String())
	if err != nil {
		return nil // most addresses have no name
	}
	var valid []string
	for _, name := range names {
		name = strings.TrimSuffix(name, ".")
		if len(valid) < maxReverseNames && len(name) <= 253 && hostNamePattern.MatchString(name) {
			valid = append(valid, name)
		}
	}
	return valid
}

// reserved lists ranges that netip does not classify and that are never a
// source on the public internet.
var reserved = func() []netip.Prefix {
	var prefixes []netip.Prefix
	for _, prefix := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"100::/64", "2001:db8::/32", "3fff::/20", "64:ff9b:1::/48",
	} {
		prefixes = append(prefixes, netip.MustParsePrefix(prefix))
	}
	return prefixes
}()

// IsPublic reports whether addr can belong to a host on the internet. Private,
// loopback, link-local, shared and documentation ranges do not.
func IsPublic(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, prefix := range reserved {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}
