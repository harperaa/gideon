package canary

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testToken = "synthetic-token"

func newTestAPI(t *testing.T, requestsPerMinute int) (*API, *Registry, string) {
	t.Helper()
	r, path := newRegistry(t)
	a, err := newAPI(APIConfig{BearerToken: testToken, RequestsPerMinute: requestsPerMinute}, r)
	require.NoError(t, err)
	return a, r, path
}

func call(a *API, method, path, body string, change ...func(*http.Request)) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+testToken)
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	for _, f := range change {
		f(request)
	}
	response := httptest.NewRecorder()
	a.ServeHTTP(response, request)
	return response
}

func TestAPI_Lifecycle(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	a, r, path := newTestAPI(t, 100)

	response := call(a, http.MethodPost, "/canaries",
		`{"type":"credential","label":"app-database","username":"dbadmin","placements":[{"service":"ftp","location":"/.env"}]}`)
	require.Equal(t, http.StatusCreated, response.Code, response.Body.String())
	assert.Equal(t, "no-store", response.Header().Get("Cache-Control"))
	var credential map[string]any
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &credential))
	password, _ := credential["password"].(string)
	require.NotEmpty(t, password)
	assert.Equal(t, "dbadmin", credential["username"])
	assert.NotContains(t, credential, "value")
	assert.Equal(t, "app-database", credential["id"])
	assert.Equal(t, []any{map[string]any{"service": "ftp", "location": "/.env"}}, credential["placements"])

	response = call(a, http.MethodPost, "/canaries", `{"type":"url","label":"report"}`)
	require.Equal(t, http.StatusCreated, response.Code)
	var url map[string]any
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &url))
	value, _ := url["value"].(string)
	require.NotEmpty(t, value)
	assert.NotContains(t, url, "password")
	assert.Equal(t, []any{}, url["placements"])

	d := newDetector(t, r, roomy, &recorder{})
	d.HTTP(testOrigin, HTTPRequest{Path: value})
	d.HTTP(testOrigin, HTTPRequest{Path: value})
	d.Close(10 * time.Second)

	list := call(a, http.MethodGet, "/canaries", "")
	require.Equal(t, http.StatusOK, list.Code)
	var listed struct{ Canaries []Metadata }
	require.NoError(t, json.Unmarshal(list.Body.Bytes(), &listed))
	require.Len(t, listed.Canaries, 2)
	assert.Equal(t, 2, listed.Canaries[1].HitCount)
	get := call(a, http.MethodGet, "/canaries/app-database", "")
	require.Equal(t, http.StatusOK, get.Code)
	assert.JSONEq(t, `[{"service":"ftp","location":"/.env"}]`, string(rawField(t, get, "placements")))
	hits := call(a, http.MethodGet, "/canaries/report/hits?limit=1", "")
	require.Equal(t, http.StatusOK, hits.Code)
	var recent struct{ Hits []Hit }
	require.NoError(t, json.Unmarshal(hits.Body.Bytes(), &recent))
	require.Len(t, recent.Hits, 1)
	assert.Equal(t, EventMsg, recent.Hits[0].Msg)
	assert.Equal(t, "http_path", recent.Hits[0].Canary.Where)
	assert.JSONEq(t, `{"hits":[]}`, call(a, http.MethodGet, "/canaries/app-database/hits?limit=1000", "").Body.String())

	for range 2 {
		revoked := call(a, http.MethodDelete, "/canaries/report", "")
		assert.Equal(t, http.StatusNoContent, revoked.Code)
		assert.Empty(t, revoked.Body.String())
	}
	after := call(a, http.MethodGet, "/canaries/report", "")
	assert.Contains(t, after.Body.String(), "revokedAt")

	// The values were in the two answers to POST, and nowhere else.
	log.SetOutput(os.Stderr)
	shown := []string{list.Body.String(), get.Body.String(), hits.Body.String(), after.Body.String(), logs.String(), readFile(t, path)}
	for _, output := range shown {
		assert.NotEmpty(t, output)
		for _, secret := range []string{password, value, testToken, testKey} {
			assert.NotContains(t, output, secret)
		}
	}
}

func rawField(t *testing.T, response *httptest.ResponseRecorder, name string) json.RawMessage {
	t.Helper()
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &fields))
	return fields[name]
}

func TestAPI_Errors(t *testing.T) {
	a, _, _ := newTestAPI(t, 1000)
	require.Equal(t, http.StatusCreated, call(a, http.MethodPost, "/canaries", `{"type":"url","label":"taken"}`).Code)
	header := func(name, value string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set(name, value) }
	}
	for name, tc := range map[string]struct {
		method, path, body string
		change             func(*http.Request)
		want               int
	}{
		"no such path":       {http.MethodGet, "/", "", nil, 404},
		"similar path":       {http.MethodGet, "/canariesx", "", nil, 404},
		"empty id":           {http.MethodGet, "/canaries/", "", nil, 404},
		"empty id with hits": {http.MethodGet, "/canaries//hits", "", nil, 404},
		"other child":        {http.MethodGet, "/canaries/taken/value", "", nil, 404},
		"too deep":           {http.MethodGet, "/canaries/taken/hits/1", "", nil, 404},
		"unknown get":        {http.MethodGet, "/canaries/nope", "", nil, 404},
		"unknown hits":       {http.MethodGet, "/canaries/nope/hits", "", nil, 404},
		"unknown delete":     {http.MethodDelete, "/canaries/nope", "", nil, 404},
		"put":                {http.MethodPut, "/canaries", "", nil, 405},
		"post to one":        {http.MethodPost, "/canaries/taken", "{}", nil, 405},
		"delete hits":        {http.MethodDelete, "/canaries/taken/hits", "", nil, 405},
		"duplicate":          {http.MethodPost, "/canaries", `{"type":"url","label":"Taken"}`, nil, 409},
		"invalid":            {http.MethodPost, "/canaries", `{"type":"x","label":"a"}`, nil, 400},
		"not JSON":           {http.MethodPost, "/canaries", `x`, nil, 400},
		"unknown field":      {http.MethodPost, "/canaries", `{"type":"url","label":"a","value":"mine"}`, nil, 400},
		"two documents":      {http.MethodPost, "/canaries", `{"type":"url","label":"a"}{}`, nil, 400},
		"too large":          {http.MethodPost, "/canaries", `{"label":"` + strings.Repeat("a", maxBodyBytes) + `"}`, nil, 413},
		"content type":       {http.MethodPost, "/canaries", `{}`, header("Content-Type", "text/plain"), 415},
		"content encoding":   {http.MethodPost, "/canaries", `{}`, header("Content-Encoding", "gzip"), 415},
		"limit":              {http.MethodGet, "/canaries/taken/hits?limit=0", "", nil, 400},
		"limit text":         {http.MethodGet, "/canaries/taken/hits?limit=x", "", nil, 400},
	} {
		t.Run(name, func(t *testing.T) {
			var changes []func(*http.Request)
			if tc.change != nil {
				changes = append(changes, tc.change)
			}
			response := call(a, tc.method, tc.path, tc.body, changes...)
			assert.Equal(t, tc.want, response.Code)
			assert.NotEmpty(t, rawField(t, response, "error"))
			assert.Equal(t, "no-store", response.Header().Get("Cache-Control"))
			assert.Equal(t, tc.want == 405, response.Header().Get("Allow") != "")
		})
	}
}

func TestAPI_Auth(t *testing.T) {
	a, r, _ := newTestAPI(t, 1)
	for _, value := range []string{"", "Bearer", "Bearer other", "Basic " + testToken} {
		response := call(a, http.MethodPost, "/canaries", `{"type":"url","label":"a"}`, func(r *http.Request) { r.Header.Set("Authorization", value) })
		assert.Equal(t, http.StatusUnauthorized, response.Code)
		assert.NotEmpty(t, response.Header().Get("WWW-Authenticate"))
	}
	assert.Empty(t, r.List())

	first := call(a, http.MethodGet, "/canaries", "", func(r *http.Request) { r.Header.Set("Origin", "http://dashboard.example") })
	assert.JSONEq(t, `{"canaries":[]}`, first.Body.String())
	assert.Empty(t, first.Header().Get("Access-Control-Allow-Origin"))
	limited := call(a, http.MethodGet, "/canaries", "")
	assert.Equal(t, http.StatusTooManyRequests, limited.Code)
	assert.Equal(t, "60", limited.Header().Get("Retry-After"))
}

func TestAPI_Unavailable(t *testing.T) {
	a, r, path := newTestAPI(t, 100)
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.MkdirAll(filepath.Join(path, "child"), 0o700))
	response := call(a, http.MethodPost, "/canaries", `{"type":"url","label":"a"}`)
	assert.Equal(t, http.StatusServiceUnavailable, response.Code)
	assert.NotEmpty(t, response.Header().Get("Retry-After"))
	assert.NotContains(t, response.Body.String(), path)
	require.NoError(t, os.RemoveAll(path))

	for range maxCanaries {
		r.order = append(r.order, &entry{})
	}
	assert.Equal(t, http.StatusServiceUnavailable, call(a, http.MethodPost, "/canaries", `{"type":"url","label":"a"}`).Code)
	r.order = nil
}

func TestStartAPI(t *testing.T) {
	r, _ := newRegistry(t)
	_, err := StartAPI(APIConfig{ListenAddress: "127.0.0.1:0", BearerToken: " ", RequestsPerMinute: 1}, r)
	require.ErrorContains(t, err, "bearer token")
	_, err = StartAPI(APIConfig{ListenAddress: "127.0.0.1:0", BearerToken: testToken}, r)
	require.ErrorContains(t, err, "greater than zero")

	config := APIConfig{ListenAddress: "127.0.0.1:0", BearerToken: testToken, RequestsPerMinute: 10}
	a, err := StartAPI(config, r)
	require.NoError(t, err)
	config.ListenAddress = a.Addr()
	_, err = StartAPI(config, r)
	require.ErrorContains(t, err, "error init canary API")

	response, err := http.Get("http://" + a.Addr() + "/canaries")
	require.NoError(t, err)
	response.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, response.StatusCode)
	require.NoError(t, a.Close())
	_, err = net.DialTimeout("tcp", a.Addr(), time.Second)
	assert.Error(t, err)
}
