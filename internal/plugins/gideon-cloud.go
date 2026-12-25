package plugins

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/harperaa/gideon/v3/internal/tracer"
	log "github.com/sirupsen/logrus"
	"gopkg.in/yaml.v3"
)

type OnConfigChanged func(newConfigs []parser.GideonServiceConfiguration, hash string) error

type EventDTO struct {
	DateTime        string
	RemoteAddr      string
	Protocol        string
	Command         string
	CommandRaw      string `json:",omitempty"`
	CommandOutput   string
	Status          string
	Msg             string
	ID              string
	Environ         string
	User            string
	Password        string
	Client          string
	Headers         string
	HeadersMap      map[string][]string
	Cookies         string
	UserAgent       string
	HostHTTPRequest string
	Body            string
	HTTPMethod      string
	RequestURI      string
	Description     string
	SourceIp        string
	SourcePort      string
	TLSServerName   string
	SessionID       string            `json:",omitempty"`
	Severity        string            `json:",omitempty"`
	Stage           string            `json:",omitempty"`
	Metadata        map[string]string `json:",omitempty"`
}

type GideonCloud struct {
	URI             string
	AuthToken       string
	client          *resty.Client
	PollingInterval time.Duration
	ctx             context.Context
	cancel          context.CancelFunc
	onChange        OnConfigChanged
	// persona is applied to every service configuration that is loaded.
	persona *persona.Persona
	// bait renders the bait templates that these configurations name.
	bait *bait.Engine

	// warnedMu guards warned, the configs whose validation issues were
	// already logged, so each poll does not repeat the same warning.
	warnedMu sync.Mutex
	warned   map[string]struct{}
}

type HoneypotConfigResponseDTO struct {
	ID            string `json:"id"`
	Config        string `json:"config"`
	TokenID       string `json:"tokenId"`
	LastUpdatedOn string `json:"lastUpdatedOn"`
}

func InitGideonCloud(uri, authToken string, onChange OnConfigChanged, pollingInterval time.Duration, client *resty.Client) *GideonCloud {
	ctx, cancel := context.WithCancel(context.Background())
	if pollingInterval <= 0 {
		pollingInterval = 15 * time.Second
	}
	if client == nil {
		client = resty.New()
	}
	gideonCloud := &GideonCloud{
		URI:             uri,
		AuthToken:       authToken,
		client:          client,
		PollingInterval: pollingInterval,
		ctx:             ctx,
		cancel:          cancel,
		onChange:        onChange,
	}
	return gideonCloud
}

// UsePersona applies p to the service configurations loaded from now on. Call it
// before the first load.
func (gideonCloud *GideonCloud) UsePersona(p *persona.Persona) {
	gideonCloud.persona = p
}

// UseBait renders the bait templates of the service configurations loaded from
// now on with engine. Call it before the first load.
func (gideonCloud *GideonCloud) UseBait(engine *bait.Engine) {
	gideonCloud.bait = engine
}

// StartPolling starts the change-detection loop seeded with baselineHash, the
// hash of the configuration the services were started with, so a change made
// while they were starting is detected on the first poll. onPoll (optional)
// runs after every successful fetch, after onChange when there was a change.
// It does nothing when there is no onChange callback.
func (gideonCloud *GideonCloud) StartPolling(baselineHash string, onPoll func()) {
	if gideonCloud.onChange == nil {
		return
	}
	go func() {
		if err := gideonCloud.verifyConfigurationsChanged(baselineHash, onPoll); err != nil {
			log.Errorf("Error verify configurations changed: %s", err.Error())
		}
	}()
}

func (gideonCloud *GideonCloud) SendEvent(event tracer.Event) (bool, error) {
	eventDTO, err := gideonCloud.mapToEventDTO(event)
	if err != nil {
		return false, err
	}

	requestJson, err := json.Marshal(eventDTO)
	if err != nil {
		return false, err
	}

	if gideonCloud.AuthToken == "" {
		return false, errors.New("authToken is empty")
	}

	response, err := gideonCloud.client.R().
		SetHeader("Content-Type", "application/json").
		SetBody(requestJson).
		SetHeader("Authorization", gideonCloud.AuthToken).
		SetResult(&tracer.Event{}).
		Post(fmt.Sprintf("%s/events", gideonCloud.URI))

	log.Debug(response)

	if err != nil {
		return false, err
	}

	return response.StatusCode() == 200, nil
}

func (gideonCloud *GideonCloud) GetHoneypotsConfigurations() ([]parser.GideonServiceConfiguration, string, error) {
	if gideonCloud.AuthToken == "" {
		return nil, "", errors.New("authToken is empty")
	}

	response, err := gideonCloud.client.R().
		SetHeader("Content-Type", "application/json").
		SetHeader("Authorization", gideonCloud.AuthToken).
		SetResult([]HoneypotConfigResponseDTO{}).
		Get(fmt.Sprintf("%s/honeypots", gideonCloud.URI))

	if err != nil {
		return nil, "", err
	}

	if response.StatusCode() != 200 {
		return nil, "", errors.New(fmt.Sprintf("Response code: %v, error: %s", response.StatusCode(), string(response.Body())))
	}

	var honeypotsConfig []HoneypotConfigResponseDTO

	if err = json.Unmarshal(response.Body(), &honeypotsConfig); err != nil {
		return nil, "", fmt.Errorf("failed to parse honeypots response: %w, body: %s", err, string(response.Body()))
	}

	var servicesConfiguration = make([]parser.GideonServiceConfiguration, 0)
	var localHashBuilder strings.Builder
	warnedNow := make(map[string]struct{})

	for _, honeypotConfig := range honeypotsConfig {
		var honeypotsConfig parser.GideonServiceConfiguration

		if err = yaml.Unmarshal([]byte(honeypotConfig.Config), &honeypotsConfig); err != nil {
			return nil, "", err
		}
		if err := honeypotsConfig.ApplyPersona(gideonCloud.persona); err != nil {
			return nil, "", fmt.Errorf("unable to load service config from cloud: %w", err)
		}
		if err := honeypotsConfig.ApplyBait(gideonCloud.bait); err != nil {
			return nil, "", fmt.Errorf("unable to load service config from cloud: %w", err)
		}
		if err := honeypotsConfig.CompileCommandRegex(); err != nil {
			return nil, "", fmt.Errorf("unable to load service config from cloud: invalid regex: %v", err)
		}
		if err := honeypotsConfig.CompileTrustedProxies(); err != nil {
			return nil, "", fmt.Errorf("unable to load service config from cloud: TrustedProxies %v", err)
		}
		// Validation findings are reported but do not block loading: Cloud
		// configs were never validated before, and rejecting one would drop
		// the whole set (startup failure or no further reloads).
		if validation := parser.Validate([]parser.GideonServiceConfiguration{honeypotsConfig}, nil); validation.TotalErrors > 0 {
			var messages []string
			for _, result := range validation.Results {
				for _, issue := range result.Issues {
					if issue.Level == parser.LevelError {
						messages = append(messages, issue.Message)
					}
				}
			}
			key := honeypotConfig.ID + "\x00" + honeypotConfig.Config
			warnedNow[key] = struct{}{}
			if !gideonCloud.alreadyWarned(key) {
				log.Warnf("cloud service config %s %s (id %s) has validation issues, loading it anyway: %s",
					honeypotsConfig.Protocol, honeypotsConfig.Address, honeypotConfig.ID, strings.Join(messages, "; "))
			}
		}
		servicesConfiguration = append(servicesConfiguration, honeypotsConfig)

		if hashCode, err := honeypotsConfig.HashCode(); err != nil {
			return nil, "", err
		} else {
			localHashBuilder.WriteString(hashCode)
		}

	}

	gideonCloud.warnedMu.Lock()
	gideonCloud.warned = warnedNow
	gideonCloud.warnedMu.Unlock()

	return servicesConfiguration, localHashBuilder.String(), nil
}

// alreadyWarned reports whether the last successful fetch already logged the
// validation issues of the config identified by key.
func (gideonCloud *GideonCloud) alreadyWarned(key string) bool {
	gideonCloud.warnedMu.Lock()
	defer gideonCloud.warnedMu.Unlock()
	_, ok := gideonCloud.warned[key]
	return ok
}

func (gideonCloud *GideonCloud) Stop() {
	gideonCloud.cancel()
}

// checkConfigurationsChanged fetches the configurations and reports whether
// their hash differs from lastHash. An empty lastHash never counts as a change.
func (gideonCloud *GideonCloud) checkConfigurationsChanged(lastHash string) (configs []parser.GideonServiceConfiguration, newHash string, changed bool, err error) {
	configs, configurationsHash, err := gideonCloud.GetHoneypotsConfigurations()
	if err != nil {
		return nil, "", false, err
	}
	return configs, configurationsHash, lastHash != "" && lastHash != configurationsHash, nil
}

func (gideonCloud *GideonCloud) verifyConfigurationsChanged(baselineHash string, onPoll func()) error {
	lastHash := baselineHash
	for {
		select {
		case <-gideonCloud.ctx.Done():
			return nil
		default:
		}

		// The poller is seeded with the startup hash, so any difference,
		// even from an empty baseline, is a change.
		configs, newHash, err := gideonCloud.GetHoneypotsConfigurations()
		changed := err == nil && lastHash != newHash
		if err != nil {
			log.Errorf("Error verifying configurations changed: %s", err.Error())
			if !gideonCloud.waitForPollingInterval() {
				return nil
			}
			continue
		}
		if changed {
			log.Debug("Configurations changed.")
			if gideonCloud.onChange != nil {
				if err := gideonCloud.onChange(configs, newHash); err != nil {
					log.Errorf("Error applying cloud configuration: %s", err.Error())
					if !gideonCloud.waitForPollingInterval() {
						return nil
					}
					continue
				}
			}
		}
		lastHash = newHash
		if onPoll != nil {
			onPoll()
		}
		if !gideonCloud.waitForPollingInterval() {
			return nil
		}
	}
}

func (gideonCloud *GideonCloud) waitForPollingInterval() bool {
	timer := time.NewTimer(gideonCloud.PollingInterval)
	defer timer.Stop()

	select {
	case <-timer.C:
		return true
	case <-gideonCloud.ctx.Done():
		return false
	}
}

func (gideonCloud *GideonCloud) mapToEventDTO(event tracer.Event) (EventDTO, error) {
	eventDTO := EventDTO{
		DateTime:        event.DateTime,
		RemoteAddr:      event.RemoteAddr,
		Protocol:        event.Protocol,
		Command:         event.Command,
		CommandRaw:      event.CommandRaw,
		CommandOutput:   event.CommandOutput,
		Status:          event.Status,
		Msg:             event.Msg,
		ID:              event.ID,
		Environ:         event.Environ,
		User:            event.User,
		Password:        event.Password,
		Client:          event.Client,
		Cookies:         event.Cookies,
		UserAgent:       event.UserAgent,
		HostHTTPRequest: event.HostHTTPRequest,
		Body:            event.Body,
		HTTPMethod:      event.HTTPMethod,
		RequestURI:      event.RequestURI,
		Description:     event.Description,
		SourceIp:        event.SourceIp,
		SourcePort:      event.SourcePort,
		TLSServerName:   event.TLSServerName,
		SessionID:       event.SessionID,
		Severity:        event.Severity,
		Stage:           event.Stage,
		Metadata:        event.Metadata,
	}

	if len(event.Headers) > 0 {
		headersJSON, err := json.Marshal(event.Headers)
		if err != nil {
			return EventDTO{}, fmt.Errorf("failed to marshal headers: %w", err)
		}
		eventDTO.Headers = string(headersJSON)
	}

	return eventDTO, nil
}
