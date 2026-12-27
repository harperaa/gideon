package HTTP

import (
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/plugins"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/internal/trail"
	"github.com/harperaa/gideon/v3/pkg/plugin"
)

// unlistedName is a file name that no rule and no plugin knows.
const unlistedName = "zqvk7-unlisted"

var (
	anyRequest = regexp.MustCompile("")
	// unlistedPaths have nothing in common with a path that a rule could mean.
	unlistedPaths = []string{"/" + unlistedName, "/" + unlistedName + "/x9/" + unlistedName, "/" + unlistedName + ".zq?k=v"}
)

// SetAgentFiles makes services started from now on answer the paths of files,
// unless their own rules do.
func (httpStrategy *HTTPStrategy) SetAgentFiles(files bait.AgentFiles) {
	httpStrategy.agentFiles = files.Web
}

// serveAgentFiles answers GET and HEAD requests for files, and passes all others
// to next. Which files the service answers itself is decided here once, so a
// request only costs a map lookup.
func serveAgentFiles(next http.HandlerFunc, servConf parser.GideonServiceConfiguration, tr tracer.Tracer, files []bait.AgentFile) http.HandlerFunc {
	pages := make(map[string]http.HandlerFunc, len(files))
	for _, file := range files {
		if !answersPath(servConf, file.Path) {
			pages[file.Path] = agentPage(servConf, tr, file)
		}
	}
	if len(pages) == 0 {
		return next
	}
	return func(responseWriter http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodGet || request.Method == http.MethodHead {
			if page, found := pages[request.URL.Path]; found {
				page(responseWriter, request)
				return
			}
		}
		next(responseWriter, request)
	}
}

// agentPage answers with one file, as a service whose only rule has it would.
func agentPage(servConf parser.GideonServiceConfiguration, tr tracer.Tracer, file bait.AgentFile) http.HandlerFunc {
	command := parser.Command{Name: file.Handler, Regex: anyRequest, StatusCode: http.StatusOK, BaitFile: file.File}
	// The page names the same server as the other responses.
	for _, own := range append(slices.Clone(servConf.Commands), servConf.FallbackCommand) {
		if server := headerValue(own.Headers, "Server"); server != "" {
			command.Headers = []string{"Server:" + server}
			break
		}
	}
	servConf.Commands = []parser.Command{command}
	servConf.FallbackCommand = parser.Command{}
	page := newHTTPHandler(servConf, tr)
	if file.Read == nil {
		return page
	}
	return func(responseWriter http.ResponseWriter, request *http.Request) {
		request = withRequestID(request) // both events are about the same request
		page(responseWriter, request)
		if request.Method != http.MethodGet {
			return // the client did not see the content
		}
		origin := requestOrigin(request, servConf)
		file.Read(tracer.Event{
			ID: origin.SessionID, SessionID: origin.ClientSession, Protocol: origin.Protocol, RemoteAddr: origin.RemoteAddr,
			SourceIp: origin.SourceIP, SourcePort: origin.SourcePort, Description: servConf.Description,
		})
	}
}

// SetTrail makes services started from now on take part in the credential trail.
func (httpStrategy *HTTPStrategy) SetTrail(credentialTrail *trail.Trail) {
	httpStrategy.trail = credentialTrail
}

// hasBuildPage reports whether a service has the page at the end of the trail,
// which leads to a script console behind a reasoning gate.
func hasBuildPage(servConf parser.GideonServiceConfiguration) bool {
	return plugins.GatedPlugin(servConf) == plugins.DevServerPluginName
}

func trailRoles(servConf parser.GideonServiceConfiguration) []trail.Role {
	if hasBuildPage(servConf) {
		return []trail.Role{trail.Web, trail.Build}
	}
	return []trail.Role{trail.Web}
}

// answersPath reports whether the service has an answer of its own for a GET
// request of this path: a rule that means the path, or a plugin that knows it.
// A rule that matches everything and the fallback do not mean any path.
func answersPath(servConf parser.GideonServiceConfiguration, file string) bool {
	general := servConf.FallbackCommand
	for _, command := range servConf.Commands {
		if command.Regex == nil || !command.Regex.MatchString(file) ||
			len(command.Methods) > 0 && !slices.Contains(command.Methods, http.MethodGet) {
			continue
		}
		if !isCatchAll(command.Regex) {
			return true
		}
		general = command
		break
	}
	return pluginAnswersPath(general.Plugin, file)
}

// isCatchAll reports whether a rule also matches paths that nobody asks for.
func isCatchAll(rule *regexp.Regexp) bool {
	return slices.ContainsFunc(unlistedPaths, rule.MatchString)
}

// pluginAnswersPath reports whether an HTTP plugin that gets all requests knows
// the path: its answer has another status or content type than the one for an
// unlisted file next to it. A plugin that generates text has no paths, and is
// not asked.
func pluginAnswersPath(name, file string) (known bool) {
	if _, isCommand := plugin.GetCommand(name); isCommand {
		return false
	}
	pages, isHTTP := plugin.GetHTTP(name)
	if !isHTTP {
		return false
	}
	// A plugin that cannot take the question keeps all its paths.
	defer func() {
		if recover() != nil {
			known = true
		}
	}()
	ask := func(target string) plugin.HTTPResponse {
		request, err := http.NewRequest(http.MethodGet, "http://localhost"+target, http.NoBody)
		if err != nil {
			panic(err)
		}
		request.RequestURI, request.RemoteAddr = target, "192.0.2.1:49152"
		return pages.HandleHTTP(request)
	}
	answer, unlisted := ask(file), ask(unlistedSibling(file))
	return answer.StatusCode != http.StatusNotFound &&
		(answer.StatusCode != unlisted.StatusCode || answer.ContentType != unlisted.ContentType)
}

// unlistedSibling returns an unlisted path with the directory and the extension
// of file. It is hidden if file is.
func unlistedSibling(file string) string {
	directory, base := path.Split(file)
	name := unlistedName
	if strings.HasPrefix(base, ".") {
		name = "." + name
	}
	return directory + name + path.Ext(base)
}
