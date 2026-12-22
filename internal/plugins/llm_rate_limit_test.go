package plugins

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/pkg/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeClock is a manually advanced clock.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// testLimiter returns limiter state of its own, driven by a fake clock.
func testLimiter() (*llmRateLimiter, *fakeClock) {
	clock := &fakeClock{now: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)}
	limiter := newLLMRateLimiter()
	limiter.now = clock.Now
	return limiter, clock
}

func limitedHoneypot(limiter *llmRateLimiter, service string, perIP, global requestLimit) *LLMHoneypot {
	return InitLLMHoneypot(LLMHoneypot{
		ServiceID:                    service,
		RateLimitEnabled:             perIP.enabled(),
		RateLimitRequests:            perIP.requests,
		RateLimitWindowSeconds:       perIP.windowSeconds,
		GlobalRateLimitEnabled:       global.enabled(),
		GlobalRateLimitRequests:      global.requests,
		GlobalRateLimitWindowSeconds: global.windowSeconds,
		limiter:                      limiter,
	})
}

// testIP returns a distinct documentation address for every i.
func testIP(i int) string {
	return fmt.Sprintf("2001:db8::%x", i)
}

// trackedIPs counts the per-IP buckets held for all services.
func trackedIPs(t *testing.T, limiter *llmRateLimiter) int {
	t.Helper()
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	total := 0
	for _, buckets := range limiter.services {
		require.Equal(t, len(buckets.ips), buckets.recent.Len())
		total += len(buckets.ips)
	}
	return total
}

func TestRateLimiting(t *testing.T) {
	limiter, clock := testLimiter()
	honeypot := limitedHoneypot(limiter, "ssh://:2222", requestLimit{2, 1}, requestLimit{})
	clientIP := "203.0.113.1"

	require.NoError(t, honeypot.checkRateLimit(clientIP))
	require.NoError(t, honeypot.checkRateLimit(clientIP))
	require.Error(t, honeypot.checkRateLimit(clientIP), "third request in the window")

	clock.Advance(time.Second)
	require.NoError(t, honeypot.checkRateLimit(clientIP), "request after the window")
}

func TestRateLimitingDisabled(t *testing.T) {
	limiter, _ := testLimiter()
	honeypot := limitedHoneypot(limiter, "ssh://:2222", requestLimit{}, requestLimit{})

	for i := 0; i < 100; i++ {
		require.NoError(t, honeypot.checkRateLimit("203.0.113.1"))
	}
	assert.Empty(t, limiter.services, "no state is kept when both limits are off")
}

func TestRateLimitingPerIP(t *testing.T) {
	limiter, _ := testLimiter()
	honeypot := limitedHoneypot(limiter, "ssh://:2222", requestLimit{1, 1}, requestLimit{})

	for _, clientIP := range []string{"203.0.113.1", "203.0.113.2"} {
		require.NoError(t, honeypot.checkRateLimit(clientIP))
		require.Error(t, honeypot.checkRateLimit(clientIP))
	}
}

func TestRateLimitingInvalidConfigAndEmptyIP(t *testing.T) {
	limiter, _ := testLimiter()

	invalid := InitLLMHoneypot(LLMHoneypot{
		RateLimitEnabled:             true,
		RateLimitRequests:            0,
		RateLimitWindowSeconds:       1,
		GlobalRateLimitEnabled:       true,
		GlobalRateLimitRequests:      1,
		GlobalRateLimitWindowSeconds: 0,
		limiter:                      limiter,
	})
	for i := 0; i < 3; i++ {
		require.NoError(t, invalid.checkRateLimit("203.0.113.1"))
	}

	honeypot := limitedHoneypot(limiter, "ssh://:2222", requestLimit{1, 60}, requestLimit{})
	require.NoError(t, honeypot.checkRateLimit(""))
	require.Error(t, honeypot.checkRateLimit(""), "clients without an address share one bucket")
}

func TestGlobalRateLimitOffByDefault(t *testing.T) {
	cfg := ConfigFromServiceConf(parser.GideonServiceConfiguration{
		Plugin: parser.Plugin{RateLimitEnabled: true, RateLimitRequests: 1, RateLimitWindowSeconds: 60},
	})
	assert.False(t, cfg.GlobalRateLimitEnabled)

	// Only the per-IP limit applies: any number of clients get their share.
	limiter, _ := testLimiter()
	honeypot := limitedHoneypot(limiter, "ssh://:2222", requestLimit{1, 60}, requestLimit{})
	for i := 0; i < 1000; i++ {
		require.NoError(t, honeypot.checkRateLimit(testIP(i)))
		require.Error(t, honeypot.checkRateLimit(testIP(i)))
	}
}

func TestGlobalRateLimitAcrossIPs(t *testing.T) {
	for _, tt := range []struct {
		name  string
		perIP requestLimit
	}{
		{"global limit only", requestLimit{}},
		{"with a per-IP limit", requestLimit{2, 60}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			limiter, clock := testLimiter()
			honeypot := limitedHoneypot(limiter, "ssh://:2222", tt.perIP, requestLimit{50, 60})

			allowed := 0
			for i := 0; i < 500; i++ {
				if err := honeypot.checkRateLimit(testIP(i)); err == nil {
					allowed++
				} else {
					require.ErrorContains(t, err, "global rate limit exceeded")
				}
			}
			assert.Equal(t, 50, allowed)

			clock.Advance(61 * time.Second)
			require.NoError(t, honeypot.checkRateLimit(testIP(1000)), "request after the window")
		})
	}
}

func TestPerIPLimitStillAppliesUnderGlobalLimit(t *testing.T) {
	limiter, _ := testLimiter()
	honeypot := limitedHoneypot(limiter, "ssh://:2222", requestLimit{1, 3600}, requestLimit{2, 3600})

	require.NoError(t, honeypot.checkRateLimit("203.0.113.1"))
	for i := 0; i < 10; i++ {
		require.ErrorContains(t, honeypot.checkRateLimit("203.0.113.1"), "rate limit exceeded for IP")
	}
	// The refused requests above did not use up the global limit.
	require.NoError(t, honeypot.checkRateLimit("203.0.113.2"))
	require.ErrorContains(t, honeypot.checkRateLimit("203.0.113.3"), "global rate limit exceeded")
}

func TestGlobalRefusalKeepsPerIPBudget(t *testing.T) {
	limiter, clock := testLimiter()
	honeypot := limitedHoneypot(limiter, "ssh://:2222", requestLimit{1, 3600}, requestLimit{1, 60})

	require.NoError(t, honeypot.checkRateLimit("203.0.113.1"))
	require.ErrorContains(t, honeypot.checkRateLimit("203.0.113.2"), "global rate limit exceeded")

	clock.Advance(61 * time.Second)
	require.NoError(t, honeypot.checkRateLimit("203.0.113.2"), "the refused request must not count for the client")
}

func TestRateLimitsAreIsolatedPerService(t *testing.T) {
	limiter, _ := testLimiter()
	clientIP := "203.0.113.1"

	t.Run("own per-IP settings", func(t *testing.T) {
		strict := limitedHoneypot(limiter, "ssh://:2222", requestLimit{1, 3600}, requestLimit{})
		loose := limitedHoneypot(limiter, "tcp://:6379", requestLimit{5, 3600}, requestLimit{})

		require.NoError(t, strict.checkRateLimit(clientIP))
		require.Error(t, strict.checkRateLimit(clientIP))
		for i := 0; i < 5; i++ {
			require.NoError(t, loose.checkRateLimit(clientIP), "request %d", i)
		}
		require.Error(t, loose.checkRateLimit(clientIP))
	})

	t.Run("same settings", func(t *testing.T) {
		for _, service := range []string{"ssh://:2223", "ssh://:2224"} {
			honeypot := limitedHoneypot(limiter, service, requestLimit{1, 3600}, requestLimit{})
			require.NoError(t, honeypot.checkRateLimit(clientIP))
			require.Error(t, honeypot.checkRateLimit(clientIP))
		}
	})

	t.Run("own global limit", func(t *testing.T) {
		for _, service := range []string{"ssh://:2225", "ssh://:2226"} {
			honeypot := limitedHoneypot(limiter, service, requestLimit{}, requestLimit{1, 3600})
			require.NoError(t, honeypot.checkRateLimit(clientIP))
			require.Error(t, honeypot.checkRateLimit(clientIP))
		}
	})

	t.Run("changed settings apply at once", func(t *testing.T) {
		before := limitedHoneypot(limiter, "ssh://:2227", requestLimit{1, 3600}, requestLimit{})
		require.NoError(t, before.checkRateLimit(clientIP))
		require.Error(t, before.checkRateLimit(clientIP))

		after := limitedHoneypot(limiter, "ssh://:2227", requestLimit{2, 3600}, requestLimit{})
		require.NoError(t, after.checkRateLimit(clientIP))
		require.NoError(t, after.checkRateLimit(clientIP))
		require.Error(t, after.checkRateLimit(clientIP))
	})
}

func TestServiceIDFromConfiguration(t *testing.T) {
	ssh := parser.GideonServiceConfiguration{Protocol: "ssh", Address: ":2222"}
	assert.Equal(t, "ssh://:2222", ConfigFromServiceConf(ssh).ServiceID)
	assert.Equal(t, "ssh://:2222", BuildHoneypot(nil, tracer.SSH, OpenAI, ssh).ServiceID)

	other := parser.GideonServiceConfiguration{Protocol: "ssh", Address: ":2223"}
	assert.NotEqual(t, ConfigFromServiceConf(ssh).ServiceID, ConfigFromServiceConf(other).ServiceID)
}

func TestIdleBucketsAreEvicted(t *testing.T) {
	limiter, clock := testLimiter()
	honeypot := limitedHoneypot(limiter, "ssh://:2222", requestLimit{1, 60}, requestLimit{})

	for i := 0; i < 100; i++ {
		require.NoError(t, honeypot.checkRateLimit(testIP(i)))
	}
	require.Equal(t, 100, trackedIPs(t, limiter))

	clock.Advance(rateLimitMinIdle - time.Second)
	require.NoError(t, honeypot.checkRateLimit("203.0.113.1"))
	require.Equal(t, 101, trackedIPs(t, limiter), "not idle for long enough yet")

	clock.Advance(2 * time.Second)
	require.NoError(t, honeypot.checkRateLimit("203.0.113.2"))
	require.Equal(t, 2, trackedIPs(t, limiter), "only the recent clients remain")
}

func TestLongWindowOutlivesIdleFloor(t *testing.T) {
	limiter, clock := testLimiter()
	honeypot := limitedHoneypot(limiter, "ssh://:2222", requestLimit{1, 3600}, requestLimit{})

	require.NoError(t, honeypot.checkRateLimit("203.0.113.1"))
	clock.Advance(2 * rateLimitMinIdle)
	require.NoError(t, honeypot.checkRateLimit("203.0.113.2"))
	require.Error(t, honeypot.checkRateLimit("203.0.113.1"), "eviction must not reset a limit inside its window")
}

func TestQuietServiceIsSweptByOthers(t *testing.T) {
	limiter, clock := testLimiter()
	quiet := limitedHoneypot(limiter, "ssh://:2222", requestLimit{1, 60}, requestLimit{10, 60})
	busy := limitedHoneypot(limiter, "tcp://:6379", requestLimit{1, 60}, requestLimit{})

	require.NoError(t, quiet.checkRateLimit("203.0.113.1"))
	require.NoError(t, busy.checkRateLimit("203.0.113.1"))
	require.Len(t, limiter.services, 2)

	clock.Advance(rateLimitMinIdle)
	require.NoError(t, busy.checkRateLimit("203.0.113.2"))
	require.Len(t, limiter.services, 1)
	require.Equal(t, 1, trackedIPs(t, limiter))
}

func TestSweepKeepsActiveServiceWithIdleClients(t *testing.T) {
	limiter, clock := testLimiter()
	// The long global window keeps the service state, not its idle clients.
	quiet := limitedHoneypot(limiter, "ssh://:2222", requestLimit{1, 60}, requestLimit{1, 3600})
	busy := limitedHoneypot(limiter, "tcp://:6379", requestLimit{1, 60}, requestLimit{})

	require.NoError(t, quiet.checkRateLimit("203.0.113.1"))
	clock.Advance(rateLimitMinIdle)
	require.NoError(t, busy.checkRateLimit("203.0.113.2"))
	require.Len(t, limiter.services, 2)
	require.Equal(t, 1, trackedIPs(t, limiter))
	require.ErrorContains(t, quiet.checkRateLimit("203.0.113.3"), "global rate limit exceeded")
}

func TestTrackedIPsAreCapped(t *testing.T) {
	limiter, _ := testLimiter()
	honeypot := limitedHoneypot(limiter, "ssh://:2222", requestLimit{1, 3600}, requestLimit{})

	// A client that keeps coming back stays limited while others churn.
	require.NoError(t, honeypot.checkRateLimit("203.0.113.1"))
	for i := 0; i < 2*rateLimitMaxIPsPerService; i++ {
		require.NoError(t, honeypot.checkRateLimit(testIP(i)))
		if i%1000 == 0 {
			require.Error(t, honeypot.checkRateLimit("203.0.113.1"))
			require.LessOrEqual(t, trackedIPs(t, limiter), rateLimitMaxIPsPerService)
		}
	}
	require.Equal(t, rateLimitMaxIPsPerService, trackedIPs(t, limiter))
}

func TestRateLimitConcurrentAccess(t *testing.T) {
	const (
		workers  = 64
		requests = 100
		ips      = 50
	)
	limiter, _ := testLimiter()
	limiter.maxIPs = 2 * ips
	// 6400 requests per service: 128 per IP, of which 5 are allowed.
	perIP := limitedHoneypot(limiter, "ssh://:2222", requestLimit{5, 3600}, requestLimit{})
	global := limitedHoneypot(limiter, "tcp://:6379", requestLimit{1000, 3600}, requestLimit{300, 3600})

	var perIPAllowed, globalAllowed atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for r := 0; r < requests; r++ {
				ip := testIP((w*requests + r) % ips)
				if perIP.checkRateLimit(ip) == nil {
					perIPAllowed.Add(1)
				}
				if global.checkRateLimit(ip) == nil {
					globalAllowed.Add(1)
				}
			}
		}()
	}
	wg.Wait()

	assert.EqualValues(t, 5*ips, perIPAllowed.Load())
	assert.EqualValues(t, 300, globalAllowed.Load())
	assert.Equal(t, 2*ips, trackedIPs(t, limiter))
}

func TestConcurrentEviction(t *testing.T) {
	limiter, clock := testLimiter()
	limiter.maxIPs = 20
	honeypot := limitedHoneypot(limiter, "ssh://:2222", requestLimit{1, 60}, requestLimit{1000, 60})

	var wg sync.WaitGroup
	for w := 0; w < 32; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for r := 0; r < 200; r++ {
				_ = honeypot.checkRateLimit(testIP(w*200 + r))
				clock.Advance(time.Second)
			}
		}()
	}
	wg.Wait()
	assert.LessOrEqual(t, trackedIPs(t, limiter), 20)
}

// The registered plugin applies the global limit of the service it is called
// for, and never reaches the LLM host once the limit is hit.
func TestLLMGlobalRateLimitReturnsErrRateLimited(t *testing.T) {
	for _, protocol := range []string{"ssh", "tcp"} {
		t.Run(protocol, func(t *testing.T) {
			t.Setenv("OPEN_AI_SECRET_KEY", "")
			t.Setenv("STUB_API_KEY", stubKey)
			var hits atomic.Int32
			answer := okHandler(t, "total 0")
			srv := gatewayStub(t, func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				answer(w, r)
			})
			host := srv.URL + "/v1/chat/completions"
			cfg := ConfigFromServiceConf(parser.GideonServiceConfiguration{
				Protocol: protocol,
				Address:  srv.Listener.Addr().String(), // own limiter state per run
				Plugin: parser.Plugin{
					LLMProvider:                  "openai",
					LLMModel:                     stubModel,
					OpenAISecretKey:              "${STUB_API_KEY}",
					Host:                         host,
					Prompt:                       "You are a server.",
					GlobalRateLimitEnabled:       true,
					GlobalRateLimitRequests:      2,
					GlobalRateLimitWindowSeconds: 3600,
				},
			})
			cp, ok := plugin.GetCommand(LLMPluginName)
			require.True(t, ok)
			execute := func(ip string) (string, error) {
				return cp.Execute(context.Background(), plugin.CommandRequest{
					Command: "ls -la", ClientIP: ip, Protocol: protocol, Config: cfg,
				})
			}

			for _, ip := range []string{"203.0.113.1", "203.0.113.2"} {
				out, err := execute(ip)
				require.NoError(t, err)
				assert.Equal(t, "total 0", out)
			}
			_, err := execute("203.0.113.3")
			require.ErrorIs(t, err, ErrRateLimited)
			assertNoGatewayDetails(t, err.Error(), host)
			assert.EqualValues(t, 2, hits.Load())
		})
	}
}
