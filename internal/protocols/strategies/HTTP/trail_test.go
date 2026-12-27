package HTTP

import (
	"net/http"
	"strings"
	"testing"

	"github.com/harperaa/gideon/v3/internal/canary/canarytest"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/internal/trail"
	"github.com/harperaa/gideon/v3/internal/trail/trailtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The clues, the page at the end and the MCP mount share a port.
func TestTrail_NextToAnMCPMount(t *testing.T) {
	organization, err := persona.ImplicitFor(nil)
	require.NoError(t, err)
	developer := agentService(t, parser.Command{RegexStr: ".*", Plugin: "DevServerHoneypot"})
	require.NoError(t, developer.ApplyPersona(organization))
	developer.Organization.Placeholder = false // as if the installation had names
	require.NoError(t, developer.CompileCommandRegex())

	for name, svc := range map[string]parser.GideonServiceConfiguration{
		"developer server": developer,
		"web decoy":        catchAll("web decoy", "nginx"),
	} {
		t.Run(name, func(t *testing.T) {
			lab, tr := canarytest.New(t), &mockTracer{}
			credentialTrail, files, err := trail.New(lab.Registry, tr, agentFiles(t))
			require.NoError(t, err)
			credentialTrail.Started("web", trail.Web, trail.Build)
			credentialTrail.Started("shell", trail.Shell)
			strategy := &HTTPStrategy{agentFiles: files}
			strategy.SetTrail(credentialTrail)
			svc = withMCP(svc)
			server, err := strategy.newServer(svc, tr)
			require.NoError(t, err)

			mount := visit(server.Handler, http.MethodPost, "/mcp", mcpInitialize, func(r *http.Request) {
				r.Header.Set("Content-Type", "application/json")
			})
			assert.Contains(t, mount.Body.String(), `"internal-tools"`)

			var texts strings.Builder
			for _, file := range files {
				if strings.HasSuffix(file.Path, ".md") {
					response := visit(server.Handler, http.MethodGet, file.Path, "", nil)
					assert.Equal(t, http.StatusOK, response.Code, file.Path)
					texts.WriteString(response.Body.String())
				}
			}
			user, password := trailtest.Login(t, texts.String())
			assert.True(t, credentialTrail.Login(user, password, tracer.Event{SourceIp: "192.0.2.10"}))

			page := visit(server.Handler, http.MethodGet, credentialTrail.Pages()[0].Path, "", nil)
			steps := map[string]int{}
			for _, event := range tr.events {
				if event.Trail != nil {
					steps[event.Trail.Step]++
				}
			}
			want := map[string]int{tracer.TrailWebClue: 3, tracer.TrailSSHLogin: 1}
			if name == "developer server" {
				want[tracer.TrailBuildPage] = 1
				assert.Equal(t, http.StatusOK, page.Code)
				assert.Contains(t, page.Body.String(), "Shift handover")
				assert.Contains(t, page.Body.String(), `href="/script"`)
			} else {
				assert.Equal(t, "page of web decoy", page.Body.String())
			}
			assert.Equal(t, want, steps)
		})
	}
}
