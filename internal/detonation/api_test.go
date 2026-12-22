package detonation

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testToken = "synthetic-operator-token"

func startAPI(t *testing.T, controller *Controller, perMinute int) *API {
	t.Helper()
	api, err := StartAPI(APIConfig{ListenAddress: "127.0.0.1:0", BearerToken: testToken, RequestsPerMinute: perMinute}, controller)
	require.NoError(t, err)
	t.Cleanup(func() { api.Close() })
	return api
}

func call(t *testing.T, api *API, method, path, token, body string) (*http.Response, string) {
	t.Helper()
	request, err := http.NewRequestWithContext(testContext(t), method, "http://"+api.Addr()+path, strings.NewReader(body))
	require.NoError(t, err)
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://site.example")
	response, err := http.DefaultClient.Do(request)
	require.NoError(t, err)
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	assert.Empty(t, response.Header.Get("Access-Control-Allow-Origin"))
	return response, string(data)
}

func TestAPI_RequestLifecycle(t *testing.T) {
	release := make(chan struct{})
	controller, _ := startController(t, testConfig(t), FakeRunner{Script: func(ctx context.Context, job Job) error {
		select {
		case <-release:
		case <-ctx.Done():
		}
		return writeSyntheticReport(ctx, job)
	}})
	api := startAPI(t, controller, 1000)
	path := APIPath + "/" + hashOf(script)

	response, _ := call(t, api, "GET", path, testToken, "")
	assert.Equal(t, http.StatusNotFound, response.StatusCode)
	response, body := call(t, api, "POST", APIPath, testToken, `{"sha256":"`+hashOf(script)+`"}`)
	require.Equal(t, http.StatusAccepted, response.StatusCode, body)
	assert.Equal(t, path, response.Header.Get("Location"))
	var state JobState
	require.NoError(t, json.Unmarshal([]byte(body), &state))
	assert.Equal(t, TriggerAPI, state.Trigger)
	assert.Equal(t, hashOf(script), state.SHA256)
	response, _ = call(t, api, "GET", path, testToken, "")
	assert.Equal(t, http.StatusAccepted, response.StatusCode)
	close(release)

	var report Report
	for report.JobID == "" {
		response, body = call(t, api, "GET", path, testToken, "")
		if response.StatusCode == http.StatusOK {
			require.NoError(t, json.Unmarshal([]byte(body), &report))
		} else {
			require.Equal(t, http.StatusAccepted, response.StatusCode, body)
			time.Sleep(10 * time.Millisecond)
		}
	}
	assert.Equal(t, state.ID, report.JobID)
	response, _ = call(t, api, "POST", APIPath, testToken, `{"sha256":"`+hashOf(script)+`"}`)
	assert.Equal(t, http.StatusConflict, response.StatusCode)
	response, _ = call(t, api, "POST", APIPath, testToken, `{"sha256":"`+hashOf(script)+`","force":true}`)
	assert.Equal(t, http.StatusAccepted, response.StatusCode)
}

func TestAPI_RefusesBadRequests(t *testing.T) {
	config := testConfig(t)
	config.MaxPerHour = 1
	controller, _ := startController(t, config, FakeRunner{})
	api := startAPI(t, controller, 1000)
	valid := `{"sha256":"` + hashOf(script) + `"}`

	for name, test := range map[string]struct {
		method, path, token, body string
		status                    int
	}{
		"no token":        {"POST", APIPath, "", valid, 401},
		"wrong token":     {"POST", APIPath, testToken + "x", valid, 401},
		"token in URL":    {"POST", APIPath + "?token=" + testToken, "", valid, 401},
		"unknown path":    {"GET", "/", testToken, "", 404},
		"no path, no key": {"GET", "/", "", "", 401},
		"list":            {"GET", APIPath, testToken, "", 405},
		"delete":          {"DELETE", APIPath + "/" + hashOf(script), testToken, "", 405},
		"bad hash":        {"GET", APIPath + "/..%2f..%2fetc", testToken, "", 404},
		"bad JSON":        {"POST", APIPath, testToken, "{", 400},
		"unknown field":   {"POST", APIPath, testToken, `{"path":"/etc/passwd"}`, 400},
		"invalid sha256":  {"POST", APIPath, testToken, `{"sha256":"../x"}`, 400},
		"unknown sha256":  {"POST", APIPath, testToken, `{"sha256":"` + hashOf("unknown") + `"}`, 404},
		"large body":      {"POST", APIPath, testToken, `{"sha256":"` + strings.Repeat("a", maxRequestBytes) + `"}`, 413},
	} {
		t.Run(name, func(t *testing.T) {
			response, body := call(t, api, test.method, test.path, test.token, test.body)
			assert.Equal(t, test.status, response.StatusCode, body)
		})
	}

	request, err := http.NewRequestWithContext(testContext(t), "POST", "http://"+api.Addr()+APIPath, strings.NewReader(valid))
	require.NoError(t, err)
	request.Header.Set("Authorization", "Bearer "+testToken)
	request.Header.Set("Content-Type", "text/plain")
	response, err := http.DefaultClient.Do(request)
	require.NoError(t, err)
	response.Body.Close()
	assert.Equal(t, http.StatusUnsupportedMediaType, response.StatusCode)

	_, err = controller.RunOne(testContext(t), hashOf(script), false)
	require.NoError(t, err)
	response, _ = call(t, api, "POST", APIPath, testToken, `{"sha256":"`+hashOf(script)+`","force":true}`)
	assert.Equal(t, http.StatusTooManyRequests, response.StatusCode)
	assert.NotEmpty(t, response.Header.Get("Retry-After"))
}

func TestAPI_RateLimit(t *testing.T) {
	controller, _ := startController(t, testConfig(t), FakeRunner{})
	api := startAPI(t, controller, 1)
	response, _ := call(t, api, "GET", "/", testToken, "")
	assert.Equal(t, http.StatusNotFound, response.StatusCode)
	response, _ = call(t, api, "GET", "/", testToken, "")
	assert.Equal(t, http.StatusTooManyRequests, response.StatusCode)
	response, _ = call(t, api, "GET", "/", "wrong", "")
	assert.Equal(t, http.StatusUnauthorized, response.StatusCode)
}

func TestStartAPI_RefusesBadConfig(t *testing.T) {
	controller, _ := startController(t, testConfig(t), FakeRunner{})
	for name, config := range map[string]APIConfig{
		"no token":    {ListenAddress: "127.0.0.1:0", BearerToken: " ", RequestsPerMinute: 1},
		"no limit":    {ListenAddress: "127.0.0.1:0", BearerToken: testToken},
		"bad address": {ListenAddress: "127.0.0.1:-1", BearerToken: testToken, RequestsPerMinute: 1},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := StartAPI(config, controller)
			require.Error(t, err)
		})
	}
}
