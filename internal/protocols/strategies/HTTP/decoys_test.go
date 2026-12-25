package HTTP

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func loadDecoys(t *testing.T) map[string]parser.GideonServiceConfiguration {
	t.Helper()
	return loadServices(t, "../../../../configurations/services/decoys")
}

// loadServices reads the services of a directory by file name without ".yaml".
func loadServices(t *testing.T, dir string) map[string]parser.GideonServiceConfiguration {
	t.Helper()
	t.Setenv("GIDEON_SERVICES_CONFIG", "")
	t.Setenv(parser.LLMHostEnvVar, "http://127.0.0.1:1/v1/chat/completions")
	t.Setenv(parser.LLMModelEnvVar, "stub")
	engine, err := bait.New(bait.Options{Seed: "test"})
	require.NoError(t, err)
	filler, err := persona.ImplicitFor(nil)
	require.NoError(t, err)
	reader := parser.Init("", dir)
	reader.UsePersona(filler)
	reader.UseBait(engine)
	services, err := reader.ReadConfigurationsServices()
	require.NoError(t, err)
	byFile := make(map[string]parser.GideonServiceConfiguration, len(services))
	for _, svc := range services {
		byFile[strings.TrimSuffix(svc.Filename, ".yaml")] = svc
	}
	return byFile
}

// TestDecoys_AnswerCommonProbes checks that well-known probe paths reach the
// intended rule of the shipped content pack.
func TestDecoys_AnswerCommonProbes(t *testing.T) {
	const (
		phpMyAdmin = "http-8082-phpmyadmin"
		admin      = "http-8083-admin-login"
		router     = "http-8084-router-login"
		actuator   = "http-8089-actuator"
		files      = "http-8090-exposed-files"
		tomcat     = "http-8180-tomcat-manager"
		jenkins    = "http-8080-jenkins"
		grafana    = "http-3000-grafana"
		docker     = "http-2375-docker-api"
		kubernetes = "http-8001-kubernetes-api"
	)
	decoys := loadDecoys(t)

	for _, tc := range []struct {
		file, method, uri string
		status            int
		handler           string
		body              string
	}{
		{phpMyAdmin, "GET", "/", 200, "phpmyadmin-login-page", "pma_password"},
		{phpMyAdmin, "GET", "/phpMyAdmin/index.php?lang=en", 200, "phpmyadmin-login-page", "pma_username"},
		{phpMyAdmin, "POST", "/index.php?route=/", 200, "phpmyadmin-login-attempt", "Access denied"},
		{phpMyAdmin, "GET", "/phpmyadmin/setup/index.php", 403, "phpmyadmin-setup-probe", "Forbidden"},
		{phpMyAdmin, "GET", "/other", 404, "not-found", "Not Found"},

		{admin, "GET", "/", 200, "admin-login-page", `name="password"`},
		{admin, "GET", "/admin/login", 200, "admin-login-page", "Administration Console"},
		{admin, "GET", "/login.php?next=/", 200, "admin-login-page", "Administration Console"},
		{admin, "POST", "/admin/login", 401, "admin-login-attempt", "Invalid username or password"},
		{admin, "POST", "/api/login", 401, "admin-login-attempt", "Invalid username or password"},
		{admin, "GET", "/robots.txt", 404, "not-found", "Not Found"},

		{router, "GET", "/index.html", 200, "router-login-page", "Wireless Router"},
		{router, "POST", "/login.cgi", 200, "router-login-attempt", "Incorrect"},
		{router, "POST", "/HNAP1/", 200, "router-hnap-probe", "DeviceName"},
		{router, "GET", "/cgi-bin/luci/;stok=/locale", 401, "router-command-probe", "Unauthorized"},
		{router, "POST", "/GponForm/diag_Form?images/", 401, "router-command-probe", "Unauthorized"},

		{actuator, "GET", "/actuator", 200, "actuator-index", "/actuator/env"},
		{actuator, "GET", "/actuator/health", 200, "actuator-health", `"status":"UP"`},
		{actuator, "GET", "/health", 200, "actuator-health", `"status":"UP"`},
		{actuator, "GET", "/actuator/env", 200, "actuator-env", `EXAMPLE"`},
		{actuator, "POST", "/actuator/gateway/routes/x", 403, "actuator-sensitive-probe", "Forbidden"},
		{actuator, "GET", "/actuator/heapdump", 403, "actuator-sensitive-probe", "Forbidden"},

		{files, "GET", "/.env", 200, "env-file", "DB_PASSWORD="},
		{files, "GET", "/api/.env.production", 200, "env-file", "DB_PASSWORD="},
		{files, "GET", "/.git/config", 200, "git-config", "EXAMPLE@git."},
		{files, "GET", "/.git/HEAD", 200, "git-head", "refs/heads/main"},
		{files, "GET", "/.aws/credentials", 200, "aws-credentials", "0EXAMPLE\n"},
		{files, "GET", "/backup.sql", 200, "sql-backup", "MySQL dump"},
		{files, "GET", "/server-status?auto", 200, "server-status", "Apache Server Status"},
		{files, "GET", "/phpinfo.php", 200, "phpinfo", "PHP Version"},
		{files, "GET", "/cgi-bin/", 403, "cgi-bin-index", "Forbidden"},
		{files, "POST", "/cgi-bin/test.cgi", 500, "cgi-bin-script-probe", "Internal Server Error"},

		{tomcat, "GET", "/", 200, "tomcat-index", "Apache Tomcat"},
		{tomcat, "GET", "/manager/html", 401, "tomcat-manager-auth", "Unauthorized"},
		{tomcat, "PUT", "/manager/text/deploy?path=/x", 401, "tomcat-manager-auth", "Unauthorized"},
		{tomcat, "GET", "/host-manager/html", 401, "tomcat-manager-auth", "Unauthorized"},

		{jenkins, "GET", "/login?from=%2F", 200, "jenkins-login-page", "j_password"},
		{jenkins, "POST", "/j_spring_security_check", 302, "jenkins-login-attempt", ""},
		{jenkins, "GET", "/loginError", 401, "jenkins-login-error", "Invalid username"},
		{jenkins, "POST", "/scriptText", 403, "jenkins-admin-probe", "Authentication required"},
		{jenkins, "GET", "/", 403, "jenkins-auth-required", "Authentication required"},

		{grafana, "GET", "/login", 200, "grafana-login-page", "Welcome to Grafana"},
		{grafana, "POST", "/login", 401, "grafana-login-attempt", "Invalid username or password"},
		{grafana, "GET", "/api/health", 200, "grafana-health", `"database":"ok"`},
		{grafana, "GET", "/api/users", 401, "grafana-api-probe", "Unauthorized"},
		{grafana, "GET", "/", 302, "grafana-root", ""},

		{docker, "GET", "/_ping", 200, "docker-ping", "OK"},
		{docker, "GET", "/v1.24/containers/json?all=1", 200, "docker-list-containers", "registry"},
		{docker, "POST", "/v1.24/containers/create?name=x", 201, "docker-create-container", `"Id"`},
		{docker, "POST", "/containers/abc123/start", 204, "docker-run", ""},
		{docker, "POST", "/containers/abc123/exec", 201, "docker-create-exec", `"Id"`},
		{docker, "GET", "/nope", 404, "not-found", "page not found"},

		{kubernetes, "GET", "/version", 200, "k8s-version", `"gitVersion":"v1.`},
		{kubernetes, "GET", "/api/v1/pods?limit=500", 200, "k8s-list-pods", "PodList"},
		{kubernetes, "POST", "/api/v1/namespaces/default/pods", 403, "k8s-api-request", "forbidden"},
		{kubernetes, "GET", "/api/v1/namespaces/kube-system/secrets", 403, "k8s-sensitive-probe", "forbidden"},
	} {
		t.Run(tc.file+" "+tc.method+" "+tc.uri, func(t *testing.T) {
			svc, ok := decoys[tc.file]
			require.True(t, ok)
			tr := &mockTracer{}
			const sent = "username=admin&password=letmein"
			req := httptest.NewRequest(tc.method, tc.uri, strings.NewReader(sent))
			req.SetBasicAuth("admin", "letmein")
			recorder := httptest.NewRecorder()

			newHTTPHandler(svc, tr)(recorder, req)

			resp := recorder.Result()
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			assert.Equal(t, tc.status, resp.StatusCode)
			assert.Contains(t, string(body), tc.body)
			if tc.status == http.StatusFound {
				assert.True(t, strings.HasPrefix(strings.TrimSpace(resp.Header.Get("Location")), "/login"))
			}

			// Submitted credentials must be in the event, whatever the answer.
			require.Len(t, tr.events, 1)
			event := tr.events[0]
			assert.Equal(t, tc.handler, event.Handler)
			assert.Equal(t, sent, event.Body)
			assert.NotEmpty(t, event.HeadersMap["Authorization"])
		})
	}
}

// The secrets of the exposed files come from the bait engine, so they differ
// between seeds, and the event names the template.
func TestDecoys_ExposedFilesAreBait(t *testing.T) {
	engine, err := bait.New(bait.Options{Seed: "test"})
	require.NoError(t, err)
	decoys := loadDecoys(t)
	for _, tc := range []struct{ file, uri, template, contentType string }{
		{"http-8090-exposed-files", "/.env", "env", "text/plain"},
		{"http-8090-exposed-files", "/.git/config", "git-config", "text/plain"},
		{"http-8090-exposed-files", "/.aws/credentials", "aws-credentials", "text/plain"},
		{"http-8090-exposed-files", "/backup.sql", "database-dump", "application/sql"},
		{"http-8089-actuator", "/actuator/env", "actuator-env", "application/vnd.spring-boot.actuator.v3+json"},
	} {
		tr := &mockTracer{}
		recorder := httptest.NewRecorder()
		newHTTPHandler(decoys[tc.file], tr)(recorder, httptest.NewRequest(http.MethodGet, tc.uri, nil))
		want, err := engine.Render(tc.template)
		require.NoError(t, err)
		assert.Equal(t, want.Content, recorder.Body.String(), tc.uri)
		assert.Equal(t, []string{" " + tc.contentType}, recorder.Header()["Content-Type"], tc.uri)
		require.Len(t, tr.events, 1)
		assert.Equal(t, tc.template, tr.events[0].Metadata[bait.MetadataTemplate], tc.uri)
	}
}

// Nothing that a shipped service sends says what it is.
func TestShippedServices_DoNotGiveThemselvesAway(t *testing.T) {
	const services = "../../../../configurations/services"
	for _, dir := range []string{services, services + "/decoys"} {
		for file, svc := range loadServices(t, dir) {
			sent := []string{svc.Banner, svc.ServerName, svc.ServerVersion}
			for _, command := range append(svc.Commands, svc.FallbackCommand) {
				sent = append(append(sent, command.Handler), command.Headers...)
				if command.BaitFile != nil {
					sent = append(sent, command.BaitFile.Content)
				}
			}
			for _, tool := range svc.Tools {
				sent = append(sent, tool.Name, tool.Description, tool.Handler)
				for _, param := range tool.Params {
					sent = append(sent, param.Name, param.Description)
				}
			}
			if svc.FTP != nil {
				for _, item := range svc.FTP.Files {
					sent = append(sent, item.Path, item.Content)
				}
			}
			for _, text := range sent {
				for _, word := range []string{"honeypot", "canary", "gideon", "@gmail.com", "404 not found!"} {
					assert.NotContains(t, strings.ToLower(text), word, file)
				}
			}
		}
	}
}

// The HTTP strategy keeps only the text up to a second colon in a configured
// header, so a decoy header must not contain one.
func TestDecoys_HeadersAreSentUnchanged(t *testing.T) {
	for file, svc := range loadDecoys(t) {
		if svc.Protocol != "http" {
			continue
		}
		for _, command := range append(svc.Commands, svc.FallbackCommand) {
			for _, header := range command.Headers {
				assert.Equal(t, 1, strings.Count(header, ":"), "%s %s: %q", file, command.Name, header)
			}
		}
	}
}
