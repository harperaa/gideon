package enrich

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"github.com/harperaa/gideon/v3/internal/textscan"
	"github.com/harperaa/gideon/v3/internal/tracer"
	log "github.com/sirupsen/logrus"
)

const (
	reputationTimeout   = 5 * time.Second
	maxReputationBytes  = 64 << 10
	maxCategoryBytes    = 64
	abuseIPDBMaxAgeDays = "90"

	// Pauses after a service refuses a request, so that a used-up quota or a
	// wrong key does not cause a request for every address.
	quotaPause    = time.Hour
	maxQuotaPause = 24 * time.Hour
)

// Names in Reputation.Source.
const (
	SourceAbuseIPDB = "abuseipdb"
	SourceGreyNoise = "greynoise"
)

// reputationSource is one HTTP reputation service. Only the enrichment worker
// uses it, so it needs no lock.
type reputationSource struct {
	name      string
	keyHeader string
	key       string
	url       func(netip.Addr) string
	decode    func(body []byte) (*tracer.Reputation, error)
	client    *http.Client
	now       func() time.Time

	pausedUntil time.Time
}

func newReputationClient() *http.Client {
	return &http.Client{
		Timeout: reputationTimeout,
		// A redirect would send the key to another URL.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// reputationSources returns the services that have a key.
func reputationSources(config Config) []*reputationSource {
	var sources []*reputationSource
	if config.AbuseIPDBKey != "" {
		sources = append(sources, &reputationSource{
			name:      SourceAbuseIPDB,
			keyHeader: "Key",
			key:       config.AbuseIPDBKey,
			url: func(addr netip.Addr) string {
				query := url.Values{"ipAddress": {addr.String()}, "maxAgeInDays": {abuseIPDBMaxAgeDays}}
				return "https://api.abuseipdb.com/api/v2/check?" + query.Encode()
			},
			decode: decodeAbuseIPDB,
			client: newReputationClient(),
			now:    time.Now,
		})
	}
	if config.GreyNoiseKey != "" {
		sources = append(sources, &reputationSource{
			name:      SourceGreyNoise,
			keyHeader: "Key",
			key:       config.GreyNoiseKey,
			url: func(addr netip.Addr) string {
				return "https://api.greynoise.io/v3/community/" + url.PathEscape(addr.String())
			},
			decode: decodeGreyNoise,
			client: newReputationClient(),
			now:    time.Now,
		})
	}
	return sources
}

// lookup returns nil when the service knows nothing or cannot be used. Errors
// are logged without the URL and the key.
func (s *reputationSource) lookup(ctx context.Context, addr netip.Addr) *tracer.Reputation {
	if s.now().Before(s.pausedUntil) {
		return nil
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url(addr), nil)
	if err != nil {
		return nil
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set(s.keyHeader, s.key)

	response, err := s.client.Do(request)
	if err != nil {
		log.Debugf("enrichment: %s is unreachable", s.name)
		return nil
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil // not observed
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests:
		pause := quotaPause
		if seconds, err := strconv.Atoi(response.Header.Get("Retry-After")); err == nil && seconds > 0 {
			pause = time.Duration(min(seconds, int(maxQuotaPause/time.Second))) * time.Second
		}
		s.pausedUntil = s.now().Add(pause)
		log.Warnf("enrichment: %s refused the request (HTTP %d), pausing it for %s", s.name, response.StatusCode, pause)
		return nil
	default:
		log.Debugf("enrichment: %s answered HTTP %d", s.name, response.StatusCode)
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxReputationBytes))
	if err != nil {
		return nil
	}
	reputation, err := s.decode(body)
	if err != nil {
		log.Debugf("enrichment: %s sent an unexpected answer", s.name)
		return nil
	}
	reputation.Source = s.name
	for i, category := range reputation.Categories {
		reputation.Categories[i] = textscan.Clean(category, maxCategoryBytes)
	}
	return reputation
}

func decodeAbuseIPDB(body []byte) (*tracer.Reputation, error) {
	var answer struct {
		Data *struct {
			Score *int `json:"abuseConfidenceScore"`
			IsTor bool `json:"isTor"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		return nil, err
	}
	if answer.Data == nil || answer.Data.Score == nil || *answer.Data.Score < 0 || *answer.Data.Score > 100 {
		return nil, errors.New("no valid score")
	}
	reputation := &tracer.Reputation{Score: answer.Data.Score}
	if answer.Data.IsTor {
		reputation.Categories = append(reputation.Categories, "tor")
	}
	return reputation, nil
}

// decodeGreyNoise reports the classification as a category. The service has no
// numeric score, so Score stays empty.
func decodeGreyNoise(body []byte) (*tracer.Reputation, error) {
	var answer struct {
		Noise          bool   `json:"noise"`
		Riot           bool   `json:"riot"`
		Classification string `json:"classification"`
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		return nil, err
	}
	reputation := &tracer.Reputation{}
	if answer.Classification != "" {
		reputation.Categories = append(reputation.Categories, answer.Classification)
	}
	if answer.Noise {
		reputation.Categories = append(reputation.Categories, "internet-scanner")
	}
	if answer.Riot {
		reputation.Categories = append(reputation.Categories, "common-business-service")
	}
	if len(reputation.Categories) == 0 {
		return nil, errors.New("no classification")
	}
	return reputation, nil
}
