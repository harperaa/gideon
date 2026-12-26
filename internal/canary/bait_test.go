package canary

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// baitFile renders a template of the operator with the secrets of the registry.
func baitFile(t *testing.T, r *Registry, seed, source string) string {
	t.Helper()
	engine, err := bait.New(bait.Options{Seed: seed, Templates: map[string]string{"notes": source}})
	require.NoError(t, err)
	require.NoError(t, engine.UseCanaries(r))
	file, err := engine.Render("notes")
	require.NoError(t, err)
	assert.Empty(t, file.CanaryIDs, "only minted canaries are listed")
	return file.Content
}

// Every function that makes a secret, and how its output is recognized.
func TestBait_EveryHelperTrips(t *testing.T) {
	for call, id := range map[string]string{
		`fakeAWSKey "backup"`:              "bait-awskey-backup-",
		`fakeAWSSecret "backup"`:           "bait-awssecret-backup-",
		`fakePassword "db" "root"`:         "bait-password-db-root-",
		`fakePasswordHash "admin"`:         "bait-passwordhash-admin-",
		`fakeToken`:                        "bait-token-",
		`fakeGitHubToken "ci"`:             "bait-githubtoken-ci-",
		`fakeJWT "deployer"`:               "bait-jwt-deployer-",
		`fakePrivateKey "OPENSSH" "admin"`: "bait-privatekey-openssh-admin-",
		`fakeCertificate "ca"`:             "bait-certificate-ca-",
	} {
		t.Run(call, func(t *testing.T) {
			r, _ := newRegistry(t)
			value := strings.TrimSpace(baitFile(t, r, "test", "{{"+call+"}}"))
			listed := r.ListBait()
			require.Len(t, listed, 1)
			assert.Regexp(t, "^"+id+"[0-9a-f]{10}$", listed[0].ID)
			assert.Equal(t, TypeBait, listed[0].Type)
			assert.Equal(t, []Placement{{Service: "bait", Location: "notes"}}, listed[0].Placements)
			assert.Empty(t, r.List())

			message, err := json.Marshal(map[string]any{"method": "tools/call", "params": map[string]any{"a": value}})
			require.NoError(t, err)
			tr := &recorder{}
			d := newDetector(t, r, roomy, tr)
			d.Login(testOrigin, tracer.CanarySSHLogin, "root", value)
			d.Command(testOrigin, "echo '"+value+"' > x")
			d.HTTP(testOrigin, HTTPRequest{Body: []byte("v=" + value)})
			d.HTTP(testOrigin, HTTPRequest{RawQuery: "v=" + base64.StdEncoding.EncodeToString([]byte(value))})
			d.TCP(testOrigin, value, nil)
			d.MCP(testOrigin, MCPRequest{Body: message})
			d.Close(10 * time.Second)

			var places []string
			for _, event := range tr.all() {
				assert.Equal(t, listed[0].ID, event.Canary.CanaryID)
				assert.Equal(t, "high", event.Severity)
				places = append(places, event.Canary.Where)
			}
			assert.Equal(t, []string{"ssh_login", "command", "http_body", "http_query", "tcp_payload", "mcp_params"}, places)

			clean := r.Redact("before " + value + " after")
			assert.Contains(t, clean, "[canary:"+listed[0].ID+"]")
			assert.True(t, strings.HasPrefix(clean, "before ") && strings.HasSuffix(clean, " after"))
			assert.NotContains(t, clean, value)
		})
	}
}

func TestBait_BasicLogin(t *testing.T) {
	r, _ := newRegistry(t)
	password := baitFile(t, r, "test", `{{fakePassword "db"}}`)
	tr := &recorder{}
	d := newDetector(t, r, roomy, tr)
	credentials := base64.StdEncoding.EncodeToString([]byte("root:" + password))
	d.HTTP(testOrigin, HTTPRequest{Header: http.Header{"Authorization": {"Basic " + credentials}}})
	d.Close(10 * time.Second)
	require.Len(t, tr.all(), 1)
	assert.Equal(t, "http_header", tr.all()[0].Canary.Where)
}

func TestBait_BuiltinTemplates(t *testing.T) {
	r, _ := newRegistry(t)
	engine, err := bait.New(bait.Options{Seed: "test"})
	require.NoError(t, err)
	require.NoError(t, engine.UseCanaries(r))
	for _, template := range engine.Templates() {
		_, err := engine.Render(template.Name)
		require.NoError(t, err)
	}
	listed := r.ListBait()
	assert.Greater(t, len(listed), 10)
	for _, template := range engine.Templates() {
		file, err := engine.Render(template.Name)
		require.NoError(t, err)
		clean := r.Redact(file.Content)
		for id, value := range r.baitValues {
			if !strings.Contains(value, "\n") {
				assert.NotContains(t, clean, value, "%s in %s", id, template.Name)
			}
		}
	}
}

// The secrets depend on the key only, everything else on the bait seed.
func TestBait_StableAcrossRestarts(t *testing.T) {
	const source = `{{fakePassword "db"}} {{hex "build" 32}}`
	r, path := newRegistry(t)
	first := strings.Fields(baitFile(t, r, "one", source))
	id := r.ListBait()[0].ID
	d := newDetector(t, r, roomy, &recorder{})
	d.Command(testOrigin, "echo "+first[0])
	d.Close(10 * time.Second)
	require.NoError(t, r.Close())
	stored := readFile(t, path)
	assert.Contains(t, stored, `"bait": {`)
	assert.NotContains(t, stored, first[0])

	again := openRegistry(t, path)
	second := strings.Fields(baitFile(t, again, "two", source))
	assert.Equal(t, first[0], second[0])
	assert.NotEqual(t, first[1], second[1])
	metadata, err := again.Get(id)
	require.NoError(t, err)
	assert.Equal(t, 1, metadata.HitCount)
	tr := &recorder{}
	d = newDetector(t, again, roomy, tr)
	d.Command(testOrigin, "echo "+first[0])
	d.Close(10 * time.Second)
	require.Len(t, tr.all(), 1)
	assert.Equal(t, 2, tr.all()[0].Canary.HitCount)
	assert.False(t, tr.all()[0].Canary.FirstHit)

	engine, err := bait.New(bait.Options{Seed: "one", Templates: map[string]string{"notes": source}})
	require.NoError(t, err)
	file, err := engine.Render("notes")
	require.NoError(t, err)
	plain := strings.Fields(file.Content)
	assert.NotEqual(t, first[0], plain[0], "without canaries, the seed decides")
	assert.Equal(t, first[1], plain[1])
}

func TestBait_CannotBeRevoked(t *testing.T) {
	r, _ := newRegistry(t)
	baitFile(t, r, "test", `{{fakeToken "ci"}}`)
	id := r.ListBait()[0].ID
	require.ErrorIs(t, r.Revoke(id), ErrBait)
	_, found, err := r.ResolveCanary(id, bait.CanaryToken)
	require.NoError(t, err)
	assert.False(t, found)
	assert.Empty(t, r.CanaryShape(id))

	a, err := newAPI(APIConfig{BearerToken: testToken, RequestsPerMinute: 100}, r)
	require.NoError(t, err)
	assert.Equal(t, http.StatusConflict, call(a, http.MethodDelete, "/canaries/"+id, "").Code)
	assert.JSONEq(t, `{"canaries":[]}`, call(a, http.MethodGet, "/canaries", "").Body.String())
	assert.Contains(t, call(a, http.MethodGet, "/canaries?type=bait", "").Body.String(), id)
	assert.Equal(t, http.StatusOK, call(a, http.MethodGet, "/canaries/"+id, "").Code)
	assert.Equal(t, http.StatusBadRequest, call(a, http.MethodGet, "/canaries?type=url", "").Code)
}

func TestAddSecret(t *testing.T) {
	r, _ := newRegistry(t)
	r.AddSecret("fakeToken", "a", "synthetic-value-0001", "one")
	r.AddSecret("fakeToken", "a", "synthetic-value-0002", "two")
	require.Len(t, r.ListBait(), 1)
	assert.Len(t, r.ListBait()[0].Placements, 2)
	assert.Empty(t, r.search("synthetic-value-0001"), "the value changed")
	assert.Len(t, r.search("synthetic-value-0002"), 1)
	_, known := r.lookup("synthetic-value-0001")
	assert.False(t, known)

	for i := range maxBait - 1 {
		require.True(t, r.addSecret("fakeToken", fmt.Sprint("n", i), fmt.Sprint("synthetic-value-n", i), "one"))
	}
	assert.False(t, r.addSecret("fakeToken", "more", "synthetic-value-more", "one"))
	r.AddSecret("fakeToken", "more", "synthetic-value-more", "one")
	assert.Len(t, r.ListBait(), maxBait)
}

func TestCheckBaitHits(t *testing.T) {
	require.NoError(t, checkBaitHits("bait-token-a", &baitHits{HitCount: 1}))
	require.Error(t, checkBaitHits("bait-token-a", nil))
	require.Error(t, checkBaitHits("bait-token-a", &baitHits{}))
	require.Error(t, checkBaitHits("bait-Token", &baitHits{HitCount: 1}))
	require.Error(t, checkBaitHits("token", &baitHits{HitCount: 1}))
}
