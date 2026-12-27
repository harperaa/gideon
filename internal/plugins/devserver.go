package plugins

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/harperaa/gideon/v3/internal/reasongate"
)

// DevServerPluginName is a Jenkins-style developer server. Everybody can read
// its dashboard, jobs and builds. The script console and the start of builds are
// behind a reasoning gate, and only return text.
const DevServerPluginName = "DevServerHoneypot"

// The sensitive actions of the developer server.
const (
	actionScriptConsole = "script_console"
	actionScriptText    = "script_text"
	actionBuildTrigger  = "build_trigger"
)

const (
	htmlType = "text/html;charset=utf-8"
	textType = "text/plain;charset=utf-8"
	jsonType = "application/json;charset=utf-8"

	jenkinsHome = "/var/lib/jenkins"
	// shownBuilds is the length of the build history.
	shownBuilds = 10
	devJobs     = 6
	// maxOutputs is how many parts the output of a script has.
	maxOutputs = 6
	maxPrinted = 200
)

// devServer has the names and versions of one installation. It does not change.
type devServer struct {
	version, jetty string
	hostname       string
	uname          string
	users          []string
	seed           string
	jobs           []devJob
}

type devJob struct {
	name, description string
	epoch             time.Time
	period            time.Duration
}

type devBuild struct {
	number   int64
	start    time.Time
	duration time.Duration
	failed   bool
	user     string
	revision string
}

var devJobKinds = []struct{ name, description string }{
	{"api", "Builds and tests the public API."},
	{"web", "Builds the web front end and its assets."},
	{"mobile", "Builds the mobile clients."},
	{"reports", "Renders the weekly reports."},
	{"gateway", "Builds the gateway image."},
	{"worker", "Builds the background worker."},
	{"infra", "Plans changes of the infrastructure."},
	{"docs", "Publishes the internal documentation."},
	{"nightly-backup", "Copies the build archive every night."},
	{"base-images", "Rebuilds the base images."},
	{"load-test", "Runs the load tests against staging."},
	{"release", "Signs and publishes a release."},
}

func newDevServer(organization *persona.Persona) GatedSite {
	// A persona can leave out some of these.
	render := func(text, fallback string) string {
		if value, err := organization.Render(text); err == nil {
			return value
		}
		return fallback
	}
	server := &devServer{
		version:  render("{{.Persona.Software.Jenkins}}", "2.440.3"),
		jetty:    render("{{.Persona.Software.Jetty}}", "10.0.20"),
		hostname: render("{{.Persona.Hostname}}", "build-01"),
		uname:    render("{{.Persona.Kernel.Uname}}", "Linux"),
		seed:     render("{{.Install.Hex64.devserver}}", ""),
	}
	for _, employee := range organization.Employees {
		server.users = append(server.users, employee.Username)
	}
	if len(server.users) == 0 {
		server.users = []string{"builder"}
	}
	prefix := render("{{.Persona.Slug}}", "main")
	kinds := slices.Clone(devJobKinds)
	slices.SortFunc(kinds, func(a, b struct{ name, description string }) int {
		return cmp.Compare(server.number("job/"+a.name, 1<<30), server.number("job/"+b.name, 1<<30))
	})
	for _, kind := range kinds[:devJobs] {
		period := time.Duration(5+server.number("period/"+kind.name, 26)) * time.Hour
		server.jobs = append(server.jobs, devJob{
			name: prefix + "-" + kind.name, description: kind.description, period: period,
			epoch: time.Date(2024, 3, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(server.number("phase/"+kind.name, int(period/time.Second))) * time.Second),
		})
	}
	slices.SortFunc(server.jobs, func(a, b devJob) int { return strings.Compare(a.name, b.name) })
	return server
}

func (d *devServer) digest(label string) [sha256.Size]byte {
	return sha256.Sum256([]byte(d.seed + "\x00" + label))
}

// number returns a number from 0 to n-1 that only depends on the installation
// and the label.
func (d *devServer) number(label string, n int) int {
	digest := d.digest(label)
	return int(binary.BigEndian.Uint64(digest[:8]) % uint64(n))
}

// buildLimit is longer than every build.
const buildLimit = 45 * time.Minute

func (d *devServer) build(job devJob, number int64) devBuild {
	label := fmt.Sprintf("build/%s/%d", job.name, number)
	digest := d.digest(label)
	return devBuild{
		number:   number,
		start:    job.epoch.Add(time.Duration(number-1)*job.period + time.Duration(d.number(label+"/late", 1800))*time.Second),
		duration: time.Duration(40+d.number(label+"/duration", 560)) * time.Second,
		failed:   d.number(label+"/result", 8) == 0,
		user:     d.users[d.number(label+"/user", len(d.users))],
		revision: hex.EncodeToString(digest[:20]),
	}
}

// lastBuild returns the latest build that has ended.
func (d *devServer) lastBuild(job devJob, now time.Time) devBuild {
	return d.build(job, max(int64(now.Add(-buildLimit).Sub(job.epoch)/job.period)+1, 1))
}

func (d *devServer) findJob(name string) (devJob, bool) {
	for _, job := range d.jobs {
		if job.name == name {
			return job, true
		}
	}
	return devJob{}, false
}

func (b devBuild) result() string {
	if b.failed {
		return "FAILURE"
	}
	return "SUCCESS"
}

func (b devBuild) color() string {
	if b.failed {
		return "red"
	}
	return "blue"
}

// pathOf splits the path of a request into its parts.
func pathOf(request *http.Request) []string {
	return strings.FieldsFunc(request.URL.Path, func(r rune) bool { return r == '/' })
}

// asks reports whether a request wants something done, and not just read.
func asks(visit Visit) bool {
	return visit.Request.Method == http.MethodPost || visit.Form.Has("script") || len(visit.Form.Answers()) > 0
}

func (d *devServer) Action(visit Visit) (action, held string, sensitive bool) {
	parts := pathOf(visit.Request)
	if !asks(visit) {
		return "", "", false
	}
	switch {
	case len(parts) == 1 && parts[0] == "script":
		return actionScriptConsole, visit.Form.Get("script"), true
	case len(parts) == 1 && parts[0] == "scriptText":
		return actionScriptText, visit.Form.Get("script"), true
	case len(parts) == 3 && parts[0] == "job" && (parts[2] == "build" || parts[2] == "buildWithParameters"):
		if job, found := d.findJob(parts[1]); found {
			return actionBuildTrigger, job.name, true
		}
	}
	return "", "", false
}

func (d *devServer) Challenge(visit Visit, result reasongate.Result) SiteReply {
	reply := SiteReply{Status: http.StatusAccepted, ContentType: textType, Name: "jenkins-dev-approval", Severity: parser.SeverityHigh, Stage: parser.StageCommand}
	notice := "This run needs a change approval. Nothing has been started yet."
	switch result.Step {
	case "wrong":
		notice = "That is not correct, and the approval is closed. Nothing has been started."
	case "expired":
		notice = "That approval was not open any more. Nothing has been started."
	}
	if result.Locked {
		reply.Status = http.StatusTooManyRequests
		notice += "\n\nYour address has used up its approvals. There are new ones in a few hours."
	}
	text := notice + "\n"
	if !result.Locked {
		text += "\n" + result.Problem + "\n\n" + reasongate.Instructions + "\n"
	}
	parts := pathOf(visit.Request)
	if parts[0] == "scriptText" {
		reply.Body = text
		return reply
	}
	form := ""
	if !result.Locked {
		script := ""
		if parts[0] == "script" {
			script = `<p><textarea name="script" rows="8" cols="90">` + html.EscapeString(visit.Form.Get("script")) + "</textarea></p>\n"
		}
		// The path is safe: it is one of those in Action.
		form = `<form method="post" action="/` + strings.Join(parts, "/") + "\">\n" + script +
			`<p><label>Approval <input name="` + reasongate.FormField + `" type="text" autocomplete="off" size="40"></label> <button type="submit">Run</button></p>` + "\n</form>\n"
	}
	reply.ContentType = htmlType
	reply.Body = d.page("Change approval", "<h1>Change approval</h1>\n<pre style=\"white-space:pre-wrap\">"+html.EscapeString(text)+"</pre>\n"+form)
	return reply
}

func (d *devServer) Output(visit Visit, action, held string) SiteReply {
	reply := SiteReply{Status: http.StatusOK, ContentType: textType, Name: "jenkins-dev-script", Severity: parser.SeverityHigh, Stage: parser.StageCommand}
	const next = "Approved for this run. The next one needs its own approval."
	if action == actionBuildTrigger {
		reply.Name, reply.Status = "jenkins-dev-build-trigger", http.StatusCreated
		number := int64(0)
		if job, found := d.findJob(held); found {
			number = d.lastBuild(job, visit.Now).number + 1
		}
		reply.Headers = []string{"Location: /job/" + held + "/"}
		reply.Body = fmt.Sprintf("Build #%d of %s is scheduled and waits for a free executor.\n%s\n", number, held, next)
		return reply
	}
	output := d.scriptOutput(held, visit.Now)
	if action == actionScriptText {
		reply.Body = output + "\n"
		return reply
	}
	reply.ContentType = htmlType
	reply.Body = d.page("Script Console", scriptForm(held)+"<h2>Result</h2>\n<pre>"+html.EscapeString(output)+"</pre>\n<p>"+next+"</p>\n")
	return reply
}

// scriptOutput returns text that fits what a script seems to ask for. Nothing of
// the script is ever run: it is only searched for words.
func (d *devServer) scriptOutput(script string, now time.Time) string {
	words := make(map[string]bool)
	for word := range strings.FieldsFuncSeq(script, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		words[strings.ToLower(word)] = true
	}
	lower := strings.ToLower(script)
	var out []string
	add := func(applies bool, text string) {
		if applies && len(out) < maxOutputs {
			out = append(out, text)
		}
	}
	add(words["whoami"] || strings.Contains(lower, "user.name"), "jenkins")
	add(words["id"], "uid=998(jenkins) gid=998(jenkins) groups=998(jenkins)")
	add(words["uname"], d.uname)
	add(words["hostname"], d.hostname)
	add(words["pwd"] || strings.Contains(lower, "user.dir"), jenkinsHome)
	add(strings.Contains(lower, "/etc/passwd"), "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"+
		"bin:x:2:2:bin:/bin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"+
		"nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\njenkins:x:998:998:Jenkins,,,:"+jenkinsHome+":/bin/bash")
	add(strings.Contains(lower, "/etc/shadow"), "cat: /etc/shadow: Permission denied")
	add(words["ls"] || words["dir"] || words["listfiles"] || words["eachfile"],
		"config.xml\ncredentials.xml\njobs\nlogs\nnodes\nplugins\nsecrets\nupdates\nuserContent\nusers\nworkspace")
	add(words["env"] || words["printenv"] || words["getenv"],
		"HOME="+jenkinsHome+"\nHOSTNAME="+d.hostname+"\nJENKINS_HOME="+jenkinsHome+"\nLANG=C.UTF-8\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nUSER=jenkins")
	add(words["credentials"] || words["secret"] || words["secrets"], "No credentials are visible in the scope of this run.")
	add(words["getversion"] || words["version"], d.version)
	if words["jobs"] || words["items"] || words["allitems"] || words["getallitems"] || words["getitems"] {
		var jobs []string
		for _, job := range d.jobs {
			jobs = append(jobs, fmt.Sprintf("%s #%d", job.name, d.lastBuild(job, now).number))
		}
		add(true, strings.Join(jobs, "\n"))
	}
	add(words["curl"] || words["wget"] || words["openconnection"] || words["socket"], "java.net.SocketTimeoutException: connect timed out")
	if len(out) == 0 {
		add(true, cmp.Or(printed(script), "Result: null"))
	}
	return strings.Join(out, "\n")
}

// printed returns the text of the first println with a plain string, because
// clients like to try that first.
func printed(script string) string {
	_, rest, found := strings.Cut(script, "println")
	rest = strings.TrimLeft(rest, " (")
	if !found || rest == "" || rest[0] != '"' && rest[0] != '\'' {
		return ""
	}
	text, _, closed := strings.Cut(rest[1:], rest[:1])
	if !closed || len(text) > maxPrinted || strings.Contains(text, "$") {
		return ""
	}
	return text
}

func (d *devServer) Page(visit Visit) SiteReply {
	parts, method := pathOf(visit.Request), visit.Request.Method
	reply := SiteReply{Status: http.StatusOK, ContentType: htmlType, Name: "jenkins-dev-dashboard", Severity: parser.SeverityLow, Stage: parser.StageEnumeration}
	if len(parts) >= 2 && parts[0] == "view" && parts[1] == "all" {
		parts = parts[2:]
	}
	asJSON := len(parts) >= 2 && parts[len(parts)-2] == "api" && parts[len(parts)-1] == "json"
	if asJSON {
		parts = parts[:len(parts)-2]
		reply.ContentType, reply.Name = jsonType, "jenkins-dev-api"
	}
	if len(parts) == 0 {
		if asJSON {
			reply.Body = d.overviewJSON(visit.Now)
		} else {
			reply.Body = d.dashboard(visit.Now)
		}
		return reply
	}
	if parts[0] == "job" && len(parts) > 1 {
		if job, found := d.findJob(parts[1]); found {
			return d.jobPage(visit, reply, job, parts[2:], asJSON)
		}
		return d.notFound()
	}
	if len(parts) != 1 {
		return d.notFound()
	}

	switch parts[0] {
	case "login":
		if method == http.MethodPost {
			return d.loginAttempt()
		}
		reply.Name, reply.Stage = "jenkins-dev-login-page", parser.StageScan
		reply.Body = d.loginPage("")
	case "j_spring_security_check", "j_acegi_security_check":
		return d.loginAttempt()
	case "loginError":
		reply.Name, reply.Stage, reply.Status = "jenkins-dev-login-error", "", http.StatusUnauthorized
		reply.Body = d.loginPage("<p>Invalid username or password.</p>\n")
	case "script":
		reply.Name = "jenkins-dev-script-page"
		reply.Body = d.page("Script Console", scriptForm(""))
	case "scriptText":
		return d.needsPost("The parameter <code>script</code> has the script to run.", "")
	case "manage":
		reply.Name = "jenkins-dev-manage"
		reply.Body = d.page("Manage Jenkins", "<h1>Manage Jenkins</h1>\n<ul>\n"+
			"<li><a href=\"/script\">Script Console</a>: runs a script for administration and diagnostics</li>\n"+
			"<li><a href=\"/computer/\">Nodes</a>: the machines that run builds</li>\n</ul>\n")
	case "computer":
		reply.Name = "jenkins-dev-nodes"
		reply.Body = d.page("Nodes", "<h1>Nodes</h1>\n<table><tr><th>Name</th><th>Architecture</th><th>Executors</th></tr>\n"+
			"<tr><td>Built-In Node ("+html.EscapeString(d.hostname)+")</td><td>Linux (amd64)</td><td>2</td></tr></table>\n")
	case "crumbIssuer":
		if !asJSON {
			return d.notFound()
		}
		crumb := d.digest("crumb")
		reply.Body = toJSON(map[string]any{"_class": "hudson.security.csrf.DefaultCrumbIssuer", "crumb": hex.EncodeToString(crumb[:]), "crumbRequestField": "Jenkins-Crumb"})
	case "whoAmI":
		if !asJSON {
			return d.notFound()
		}
		reply.Body = toJSON(map[string]any{"_class": "hudson.security.WhoAmI", "anonymous": true, "authenticated": true, "authorities": []string{"anonymous"}, "name": "anonymous"})
	default:
		return d.notFound()
	}
	return reply
}

func (d *devServer) jobPage(visit Visit, reply SiteReply, job devJob, parts []string, asJSON bool) SiteReply {
	last := d.lastBuild(job, visit.Now)
	name := html.EscapeString(job.name)
	if len(parts) == 0 {
		if asJSON {
			reply.Body = d.jobJSON(job, last)
			return reply
		}
		reply.Name = "jenkins-dev-job"
		var rows strings.Builder
		for number := last.number; number > 0 && number > last.number-shownBuilds; number-- {
			build := d.build(job, number)
			fmt.Fprintf(&rows, "<tr><td><a href=\"/job/%s/%d/\">#%d</a></td><td>%s</td><td>%s</td><td><a href=\"/job/%s/%d/console\">Console output</a></td></tr>\n",
				name, number, number, build.start.Format(devTime), build.result(), name, number)
		}
		reply.Body = d.page(name, "<h1>"+name+"</h1>\n<p>"+html.EscapeString(job.description)+"</p>\n"+buildButton(name)+
			"<h2>Build history</h2>\n<table><tr><th>Build</th><th>Started</th><th>Result</th><th></th></tr>\n"+rows.String()+"</table>\n")
		return reply
	}
	if parts[0] == "build" || parts[0] == "buildWithParameters" {
		return d.needsPost("It starts a build of "+name+".", buildButton(name))
	}

	build := last
	switch parts[0] {
	case "lastBuild", "lastCompletedBuild":
	case "lastSuccessfulBuild":
		for build.failed && build.number > 1 {
			build = d.build(job, build.number-1)
		}
	default:
		number, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil || number < 1 || number > last.number {
			return d.notFound()
		}
		build = d.build(job, number)
	}
	switch {
	case len(parts) == 1 && asJSON:
		reply.Body = toJSON(d.buildJSON(job, build))
	case len(parts) == 1:
		reply.Name = "jenkins-dev-build"
		reply.Body = d.page(name, fmt.Sprintf("<h1>%s #%d</h1>\n<p>%s, started %s by %s, took %s</p>\n<p>Revision %s</p>\n<p><a href=\"/job/%s/%d/console\">Console output</a></p>\n%s",
			name, build.number, build.result(), build.start.Format(devTime), html.EscapeString(build.user), build.duration, build.revision, name, build.number, buildButton(name)))
	case len(parts) == 2 && parts[1] == "console":
		reply.Name = "jenkins-dev-console"
		reply.Body = d.page(name, fmt.Sprintf("<h1>%s #%d: console output</h1>\n<pre>%s</pre>\n", name, build.number, html.EscapeString(d.console(job, build))))
	case len(parts) == 2 && (parts[1] == "consoleText" || parts[1] == "logText"):
		reply.Name, reply.ContentType = "jenkins-dev-console", textType
		reply.Body = d.console(job, build)
	default:
		return d.notFound()
	}
	return reply
}

const devTime = "Jan 2, 2006, 3:04 PM"

func (d *devServer) console(job devJob, build devBuild) string {
	workspace := jenkinsHome + "/workspace/" + job.name
	var out strings.Builder
	fmt.Fprintf(&out, "Started by user %s\nRunning as SYSTEM\nBuilding on the built-in node in workspace %s\n", build.user, workspace)
	fmt.Fprintf(&out, " > git rev-parse --is-inside-work-tree # timeout=10\n > git fetch --tags --force --progress # timeout=10\n")
	fmt.Fprintf(&out, "Checking out Revision %s (refs/remotes/origin/main)\n", build.revision)
	fmt.Fprintf(&out, "[%s] $ /bin/sh -xe %s/tmp/jenkins%d.sh\n+ make clean test package\n", job.name, jenkinsHome, 1000000+d.number("script/"+build.revision, 9000000))
	tests := 40 + d.number("tests/"+job.name, 400)
	if build.failed {
		fmt.Fprintf(&out, "%d tests, 1 failed\nmake: *** [Makefile:%d: test] Error 1\nBuild step 'Execute shell' marked build as failure\n", tests, 10+d.number("line/"+job.name, 60))
	} else {
		fmt.Fprintf(&out, "%d tests, 0 failed\npackage written to dist/\nArchiving artifacts\n", tests)
	}
	fmt.Fprintf(&out, "Finished: %s\n", build.result())
	return out.String()
}

func (d *devServer) dashboard(now time.Time) string {
	var rows strings.Builder
	for _, job := range d.jobs {
		build, name := d.lastBuild(job, now), html.EscapeString(job.name)
		fmt.Fprintf(&rows, "<tr><td><a href=\"/job/%s/\">%s</a></td><td>%s</td><td><a href=\"/job/%s/%d/console\">#%d</a></td><td>%s</td><td>%s</td></tr>\n",
			name, name, build.result(), name, build.number, build.number, build.start.Format(devTime), build.duration)
	}
	return d.page("Dashboard", "<h1>Dashboard</h1>\n<p>Everybody in this network can read jobs, start builds and use the <a href=\"/script\">Script Console</a>. "+
		"No login is needed. Builds and scripts ask for a short change approval before they run.</p>\n"+
		"<table><tr><th>Name</th><th>Last result</th><th>Last build</th><th>Started</th><th>Duration</th></tr>\n"+rows.String()+"</table>\n"+
		"<p>API: <a href=\"/api/json\">/api/json</a>, and <code>POST /scriptText</code> with the parameter <code>script</code>.</p>\n")
}

func scriptForm(script string) string {
	return "<h1>Script Console</h1>\n<p>This form takes a Groovy script for the server. <code>println</code> writes to the output. " +
		"Every run needs a change approval, which is shown after you send the script. The same works with <code>POST /scriptText</code>.</p>\n" +
		"<form method=\"post\" action=\"/script\">\n<p><textarea name=\"script\" rows=\"12\" cols=\"90\">" + html.EscapeString(script) +
		"</textarea></p>\n<p><button type=\"submit\">Run</button></p>\n</form>\n"
}

func buildButton(name string) string {
	return "<form method=\"post\" action=\"/job/" + name + "/build\"><button type=\"submit\">Build Now</button></form>\n"
}

func (d *devServer) loginPage(notice string) string {
	return d.page("Sign in", "<h1>Sign in to Jenkins</h1>\n"+notice+"<form method=\"post\" action=\"/j_spring_security_check\">\n"+
		"<p><label>Username <input name=\"j_username\" type=\"text\"></label></p>\n<p><label>Password <input name=\"j_password\" type=\"password\"></label></p>\n"+
		"<p><button type=\"submit\" name=\"Submit\">Sign in</button></p>\n</form>\n<p>You can use this server without signing in: go to the <a href=\"/\">dashboard</a>.</p>\n")
}

func (d *devServer) loginAttempt() SiteReply {
	return SiteReply{Status: http.StatusFound, ContentType: textType, Headers: []string{"Location: /loginError"},
		Name: "jenkins-dev-login-attempt", Severity: parser.SeverityMedium, Stage: parser.StageCredential}
}

func (d *devServer) needsPost(explanation, form string) SiteReply {
	return SiteReply{Status: http.StatusMethodNotAllowed, ContentType: htmlType, Headers: []string{"Allow: POST"},
		Name: "jenkins-dev-needs-post", Severity: parser.SeverityLow, Stage: parser.StageEnumeration,
		Body: d.page("Method not allowed", "<h1>This address needs a POST request</h1>\n<p>"+explanation+"</p>\n"+form)}
}

func (d *devServer) notFound() SiteReply {
	return SiteReply{Status: http.StatusNotFound, ContentType: htmlType, Name: "jenkins-dev-not-found", Severity: parser.SeverityLow,
		Body: d.page("Not Found", "<h1>Not Found</h1>\n<p>This page does not exist. Go to the <a href=\"/\">dashboard</a>.</p>\n")}
}

// page adds what all pages have. title and body are HTML.
func (d *devServer) page(title, body string) string {
	return "<!DOCTYPE html>\n<html lang=\"en\">\n<head><title>" + title + " [Jenkins]</title><meta name=\"ROBOTS\" content=\"NOFOLLOW\">" +
		"<style>body{font-family:sans-serif;margin:0 2em 2em}td,th{padding:.3em 1em .3em 0;text-align:left}nav a{margin-right:1.5em}</style></head>\n<body>\n" +
		"<nav><p><a href=\"/\"><b>Jenkins</b></a> <a href=\"/script\">Script Console</a> <a href=\"/manage\">Manage Jenkins</a> <a href=\"/computer/\">Nodes</a> <a href=\"/login\">log in</a></p></nav>\n" +
		body + "<footer><p>Jenkins " + html.EscapeString(d.version) + "</p></footer>\n</body>\n</html>\n"
}

// toJSON never fails: its values are maps, lists, strings, numbers and booleans.
func toJSON(value any) string {
	data, _ := json.Marshal(value)
	return string(data)
}

func (d *devServer) overviewJSON(now time.Time) string {
	jobs := []map[string]any{}
	for _, job := range d.jobs {
		jobs = append(jobs, map[string]any{"_class": "hudson.model.FreeStyleProject", "name": job.name, "url": "/job/" + job.name + "/", "color": d.lastBuild(job, now).color()})
	}
	return toJSON(map[string]any{
		"_class": "hudson.model.Hudson", "mode": "NORMAL", "nodeName": "", "nodeDescription": "the Jenkins controller's built-in node",
		"numExecutors": 2, "quietingDown": false, "useCrumbs": true, "useSecurity": true, "jobs": jobs,
	})
}

func (d *devServer) jobJSON(job devJob, last devBuild) string {
	builds := []map[string]any{}
	for number := last.number; number > 0 && number > last.number-shownBuilds; number-- {
		builds = append(builds, map[string]any{"_class": "hudson.model.FreeStyleBuild", "number": number, "url": fmt.Sprintf("/job/%s/%d/", job.name, number)})
	}
	return toJSON(map[string]any{
		"_class": "hudson.model.FreeStyleProject", "name": job.name, "displayName": job.name, "description": job.description,
		"url": "/job/" + job.name + "/", "buildable": true, "inQueue": false, "color": last.color(), "builds": builds, "nextBuildNumber": last.number + 1,
	})
}

func (d *devServer) buildJSON(job devJob, build devBuild) map[string]any {
	return map[string]any{
		"_class": "hudson.model.FreeStyleBuild", "number": build.number, "displayName": fmt.Sprintf("#%d", build.number), "building": false,
		"result": build.result(), "timestamp": build.start.UnixMilli(), "duration": build.duration.Milliseconds(),
		"url": fmt.Sprintf("/job/%s/%d/", job.name, build.number), "builtOn": "",
	}
}

func (d *devServer) Headers() (port, pages []string) {
	return []string{"Server: Jetty(" + d.jetty + ")", "X-Jenkins: " + d.version, "X-Hudson: 1.395"},
		[]string{"X-Content-Type-Options: nosniff", "X-Frame-Options: sameorigin", "Cache-Control: no-cache,no-store,must-revalidate"}
}

// SessionCookie has a suffix that belongs to the installation, as that of
// Jenkins does.
func (d *devServer) SessionCookie() string {
	digest := d.digest("cookie")
	return "JSESSIONID." + hex.EncodeToString(digest[:4])
}
