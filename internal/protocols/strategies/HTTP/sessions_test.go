package HTTP

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/canary/canarytest"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/plugins"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var sessionIDPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

func sessionConfig(headers ...string) parser.GideonServiceConfiguration {
	return parser.GideonServiceConfiguration{
		Address: "127.0.0.1:0",
		Commands: []parser.Command{{
			Regex: regexp.MustCompile("^/$"), Handler: "home", StatusCode: http.StatusOK, Headers: headers,
		}},
		FallbackCommand: parser.Command{Handler: "missing", StatusCode: http.StatusNotFound},
	}
}

// startSessions serves servConf and returns its URL.
func startSessions(t *testing.T, servConf parser.GideonServiceConfiguration) (string, *lockedTracer) {
	t.Helper()
	tr := &lockedTracer{}
	strategy := &HTTPStrategy{}
	require.NoError(t, strategy.Init(servConf, tr))
	t.Cleanup(func() { _ = strategy.StopAll(context.Background()) })
	return "http://" + httpAddr(t, strategy, servConf.Address), tr
}

func newClient(t *testing.T, jar http.CookieJar, keepAlive bool) *http.Client {
	t.Helper()
	transport := &http.Transport{DisableKeepAlives: !keepAlive}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Jar: jar, Timeout: 10 * time.Second}
}

// get returns the cookies that the response sets.
func get(t *testing.T, client *http.Client, url string) []*http.Cookie {
	t.Helper()
	response, err := client.Get(url)
	require.NoError(t, err)
	defer response.Body.Close()
	_, err = io.Copy(io.Discard, response.Body)
	require.NoError(t, err)
	return response.Cookies()
}

func TestSessionCookie_IssuedOnceAndReused(t *testing.T) {
	url, tr := startSessions(t, sessionConfig("X-Powered-By: PHP/8.2.12"))
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	client := newClient(t, jar, false)

	issued := get(t, client, url+"/")
	require.Len(t, issued, 1)
	assert.Equal(t, "PHPSESSID", issued[0].Name)
	assert.Regexp(t, "^[0-9a-f]{32}$", issued[0].Value)
	assert.Equal(t, "PHPSESSID="+issued[0].Value+"; Path=/; HttpOnly", issued[0].Raw)

	// Every request has a connection of its own, so only the cookie links them.
	assert.Empty(t, get(t, client, url+"/"))
	assert.Empty(t, get(t, client, url+"/other"))
	assert.Len(t, get(t, newClient(t, nil, false), url+"/"), 1)

	events, _ := tr.split()
	require.Len(t, events, 4)
	assert.Regexp(t, sessionIDPattern, events[0].SessionID)
	assert.Equal(t, events[0].SessionID, events[1].SessionID)
	assert.Equal(t, events[0].SessionID, events[2].SessionID)
	assert.NotEqual(t, events[0].SessionID, events[3].SessionID, "another client")
	assert.NotEqual(t, events[0].ID, events[1].ID, "the ID stays that of the request")
	assert.NotEqual(t, events[0].ID, events[0].SessionID)
}

func TestSessionCookie_SecureOnlyOverTLS(t *testing.T) {
	servConf := sessionConfig()
	handler := newSessionTracker(servConf).track(newHTTPHandler(servConf, &mockTracer{}))
	for target, secure := range map[string]bool{"http://example.com/": false, "https://example.com/": true} {
		recorder := httptest.NewRecorder()
		handler(recorder, httptest.NewRequest(http.MethodGet, target, nil))
		cookies := recorder.Result().Cookies()
		require.Len(t, cookies, 1, target)
		assert.Equal(t, secure, cookies[0].Secure, target)
		assert.True(t, cookies[0].HttpOnly, target)
	}
}

func TestSessionCookie_ForeignValuesGetANewSession(t *testing.T) {
	servConf := sessionConfig()
	tracker := newSessionTracker(servConf)
	other := servConf
	other.Address = "127.0.0.1:1"
	own := tracker.seal(newSessionID())
	tampered := "0" + own[1:]
	if tampered == own {
		tampered = "1" + own[1:]
	}

	for name, value := range map[string]string{
		"empty":           "",
		"text":            "injected-session-id",
		"too long":        strings.Repeat("a", 5000),
		"right format":    strings.Repeat("ab", 16),
		"not hexadecimal": strings.Repeat("z", 32),
		"wrong case":      strings.Repeat("AB", 16),
		"tampered":        tampered,
		"session ID":      strings.Repeat("0", 16),
		"other service":   newSessionTracker(other).seal(newSessionID()),
	} {
		t.Run(name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.Header.Set("Cookie", "sid="+value)
			session := tracker.session(request)
			assert.Regexp(t, sessionIDPattern, session.id)
			require.NotNil(t, session.cookie, "a new cookie is issued")
			assert.NotEqual(t, value, session.cookie.value)
			id, ok := tracker.open(session.cookie.value)
			assert.True(t, ok)
			assert.Equal(t, session.id, id)
		})
	}

	// A valid cookie counts also after an invalid one of the same name.
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Cookie", "sid=injected; sid="+own)
	want, _ := tracker.open(own)
	assert.Equal(t, clientSession{id: want}, tracker.session(request))
}

func TestSessionID_FallsBackToTheConnection(t *testing.T) {
	for _, cookie := range []string{"", parser.SessionCookieNone} {
		t.Run("cookie "+cookie, func(t *testing.T) {
			servConf := sessionConfig()
			servConf.SessionCookie = cookie
			url, tr := startSessions(t, servConf)
			client := newClient(t, nil, true)
			first, second := get(t, client, url+"/"), get(t, client, url+"/other")
			get(t, newClient(t, nil, true), url+"/")

			if cookie == parser.SessionCookieNone {
				assert.Empty(t, first)
			} else {
				require.Len(t, first, 1)
				require.Len(t, second, 1)
				assert.NotEqual(t, first[0].Value, second[0].Value, "a server never repeats a session cookie")
			}
			events, _ := tr.split()
			require.Len(t, events, 3)
			assert.Regexp(t, sessionIDPattern, events[0].SessionID)
			assert.Equal(t, events[0].SessionID, events[1].SessionID)
			assert.NotEqual(t, events[0].SessionID, events[2].SessionID)
		})
	}
}

// Clients behind a trusted proxy share its connection, but not a session.
func TestSessionID_TrustedProxyConnection(t *testing.T) {
	servConf := sessionConfig()
	servConf.TrustedProxiesNets = mustCIDRs(t, "192.0.2.0/24")
	tracker := newSessionTracker(servConf)
	ctx := withConnectionID(context.Background(), nil)
	request := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)

	request.RemoteAddr = "192.0.2.1:1234"
	first := tracker.session(request)
	assert.NotEqual(t, first.id, tracker.session(request).id)

	request.RemoteAddr = "198.51.100.1:1234"
	assert.Equal(t, tracker.session(request).id, tracker.session(request).id)

	request.RemoteAddr = "@"
	assert.Equal(t, tracker.session(request).id, tracker.session(request).id)
}

func TestSessionCookieName(t *testing.T) {
	maze := sessionConfig("Server: Apache/2.4.41 (Ubuntu)")
	maze.Commands[0].Plugin = plugins.MazePluginName
	configured := sessionConfig("X-Powered-By: PHP/8.2.12")
	configured.SessionCookie = "app_session"
	off := sessionConfig()
	off.SessionCookie = parser.SessionCookieNone
	version := sessionConfig()
	version.ServerVersion = "Apache Tomcat/9.0.71"
	fallback := sessionConfig()
	fallback.FallbackCommand.Headers = []string{"x-powered-by: PHP/8.3"}

	for name, tc := range map[string]struct {
		servConf parser.GideonServiceConfiguration
		want     string
	}{
		"unknown":        {sessionConfig(), "sid"},
		"web server":     {sessionConfig("Server: nginx/1.24.0"), "sid"},
		"Jetty":          {sessionConfig("Server: Jetty(10.0.18)"), "JSESSIONID"},
		"PHP":            {sessionConfig("Server: Apache", "X-Powered-By: PHP/8.2.12"), "PHPSESSID"},
		"server version": {version, "JSESSIONID"},
		"fallback":       {fallback, "PHPSESSID"},
		"configured":     {configured, "app_session"},
		"off":            {off, ""},
		"maze":           {maze, ""},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, sessionCookieName(tc.servConf))
		})
	}
	assert.Regexp(t, "^[0-9A-F]{32}$", newSessionTracker(version).seal(newSessionID()), "Tomcat writes capitals")
}

func TestSessionCookieName_ShippedDecoys(t *testing.T) {
	names := make(map[string]string)
	for file, svc := range loadDecoys(t) {
		if svc.Protocol == "http" {
			names[file] = sessionCookieName(svc)
		}
	}
	assert.Equal(t, map[string]string{
		"http-2375-docker-api":     "",
		"http-3000-grafana":        "grafana_session",
		"http-8001-kubernetes-api": "",
		"http-8080-jenkins":        "JSESSIONID",
		"http-8080-jenkins-dev":    "JSESSIONID",
		"http-8082-phpmyadmin":     "phpMyAdmin",
		"http-8083-admin-login":    "session_id",
		"http-8084-router-login":   "sid",
		"http-8089-actuator":       "JSESSIONID",
		"http-8090-exposed-files":  "PHPSESSID",
		"http-8180-tomcat-manager": "JSESSIONID",
	}, names)
}

// A command that sets the cookie itself keeps control over it.
func TestSessionCookie_ConfiguredHeaderWins(t *testing.T) {
	url, _ := startSessions(t, sessionConfig("Set-Cookie: sid=fixed; Path=/"))
	cookies := get(t, newClient(t, nil, false), url+"/")
	require.Len(t, cookies, 1)
	assert.Equal(t, "fixed", cookies[0].Value)

	url, _ = startSessions(t, sessionConfig("Set-Cookie: theme=dark; Path=/"))
	assert.Len(t, get(t, newClient(t, nil, false), url+"/"), 2)
}

func TestSessionID_OnArtifactAndCanaryEvents(t *testing.T) {
	lab := canarytest.New(t)
	key := lab.Mint(canary.TypeAPIKey, "internal-api")
	capture, _ := newCapture(t, lab.Tracer, 1<<20)
	conf := uploadConfig()
	handler := newSessionTracker(conf).track(
		watchCanaries(captureUploads(newHTTPHandler(conf, lab.Tracer), conf, capture), conf, lab.Detector))
	handler(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(key.Value+" and more")))
	capture.Close(10 * time.Second)

	hits := lab.Hits()
	_, others := lab.Tracer.Events()
	require.Len(t, hits, 1)
	require.Len(t, others, 2)
	assert.Regexp(t, sessionIDPattern, hits[0].SessionID)
	for _, event := range others {
		assert.Equal(t, hits[0].SessionID, event.SessionID)
	}
}

func TestStage_IsRecordedAndNeverSent(t *testing.T) {
	servConf := sessionConfig("Content-Type: text/plain")
	servConf.Commands[0].Stage = parser.StageEnumeration
	servConf.Commands = append(servConf.Commands, parser.Command{
		Regex: regexp.MustCompile("^/login$"), Methods: []string{http.MethodPost}, Handler: "login", Stage: parser.StageCredential,
	})
	servConf.FallbackCommand.Stage = parser.StageScan
	tr := &mockTracer{}
	handler := newSessionTracker(servConf).track(newHTTPHandler(servConf, tr))

	for _, tc := range []struct{ method, path, stage string }{
		{http.MethodGet, "/", parser.StageEnumeration},
		{http.MethodPost, "/login", parser.StageCredential},
		{http.MethodGet, "/login", ""},
		{http.MethodGet, "/other", parser.StageScan},
	} {
		recorder := httptest.NewRecorder()
		handler(recorder, httptest.NewRequest(tc.method, tc.path, nil))
		assert.Equal(t, tc.stage, tr.events[len(tr.events)-1].Stage, tc.path)

		sent, err := httputil.DumpResponse(recorder.Result(), true)
		require.NoError(t, err)
		response := strings.ToLower(string(sent))
		assert.NotContains(t, response, "stage")
		if tc.stage != "" {
			assert.NotContains(t, response, tc.stage)
		}
	}
}
