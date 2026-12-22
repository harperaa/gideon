package HTTP

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func loadDecoys(t *testing.T) map[string]parser.GideonServiceConfiguration {
	t.Helper()
	t.Setenv("GIDEON_SERVICES_CONFIG", "")
	services, err := parser.Init("", "../../../../configurations/services/decoys").ReadConfigurationsServices()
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
		{actuator, "GET", "/actuator/env", 200, "actuator-env", "EXAMPLE-canary"},
		{actuator, "POST", "/actuator/gateway/routes/x", 403, "actuator-sensitive-probe", "Forbidden"},
		{actuator, "GET", "/actuator/heapdump", 403, "actuator-sensitive-probe", "Forbidden"},

		{files, "GET", "/.env", 200, "env-file", "EXAMPLE-canary"},
		{files, "GET", "/api/.env.production", 200, "env-file", "EXAMPLE-canary"},
		{files, "GET", "/.git/config", 200, "git-config", "EXAMPLE-canary"},
		{files, "GET", "/.git/HEAD", 200, "git-head", "refs/heads/main"},
		{files, "GET", "/.aws/credentials", 200, "aws-credentials", "AKIAIOSFODNN7EXAMPLE"},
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

		{kubernetes, "GET", "/version", 200, "k8s-version", "v1.28.4"},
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
