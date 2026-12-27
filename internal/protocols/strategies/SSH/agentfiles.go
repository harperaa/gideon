package SSH

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/harperaa/gideon/v3/internal/trail"
)

// Handler names of the answers in this file.
const (
	shellHandler = bait.AgentHandlerPrefix + "shell"
	notesHandler = bait.AgentHandlerPrefix + "shell-notes"
)

var (
	// loginName limits the user names that a client sent and that an answer
	// repeats to those that a system could have.
	loginName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,31}$`)
	// plainNames is the output of ls that only has names.
	plainNames = regexp.MustCompile(`^[\w.-]+(?:[ \t]+[\w.-]+)*$`)
	// homePath is a directory that needs no quoting.
	homePath         = regexp.MustCompile(`^/[\w./-]*$`)
	changesDirectory = regexp.MustCompile(`^\s*(?:cd|pushd)\b`)
	// unlistedCommands have nothing in common with a command that a rule could
	// mean.
	unlistedCommands = []string{"zqvk7-unlisted", "zqvk7-unlisted -x9 /zq"}
)

// SetAgentFiles makes services started from now on show the notes of files in
// the home directory.
func (sshStrategy *SSHStrategy) SetAgentFiles(files bait.AgentFiles) {
	sshStrategy.agentFiles = files.Shell
}

// withAgentFiles returns the service with rules for the notes, and for the
// commands that have to fit to them. They come after the rules of the service
// that mean a command, and before the first one that matches everything. Nothing
// is executed: every answer is fixed when the session starts.
func withAgentFiles(servConf parser.GideonServiceConfiguration, user string, files []bait.AgentFile) parser.GideonServiceConfiguration {
	if len(files) == 0 || !loginName.MatchString(user) {
		return servConf
	}
	position := slices.IndexFunc(servConf.Commands, isCatchAll)
	if position < 0 {
		position = len(servConf.Commands)
	}
	own := slices.Clone(servConf.Commands[:position])
	ownRule := func(input string) *parser.Command {
		for i := range own {
			if own[i].Regex != nil && own[i].Regex.MatchString(input) {
				return &own[i]
			}
		}
		return nil
	}

	home, owner, id := "/home/"+user, user, fmt.Sprintf("uid=1000(%[1]s) gid=1000(%[1]s) groups=1000(%[1]s)", user)
	if user == "root" {
		home, id = "/root", "uid=0(root) gid=0(root) groups=0(root)"
	}
	if rule := ownRule("pwd"); rule != nil && rule.Plugin == "" {
		if path := strings.TrimSpace(rule.Reply(servConf.Live, "pwd")); homePath.MatchString(path) {
			home = path
		}
	}
	if home == "/root" {
		owner = "root"
	}

	var first, added []parser.Command
	newRule := func(handler, pattern, output string) parser.Command {
		return parser.Command{
			Name: handler, Regex: regexp.MustCompile(`^\s*` + pattern + `\s*$`), Handler: strings.TrimSuffix(output, "\n"),
		}
	}
	add := func(handler, pattern, output string) {
		added = append(added, newRule(handler, pattern, output))
	}
	directory := regexp.QuoteMeta(strings.TrimSuffix(home, "/"))
	contents := make(map[string]string, len(files))
	for _, file := range files {
		name, content := file.Path, file.File.Current().Content
		contents[name] = content
		relative, absolute := `cat (?:\./)?`+regexp.QuoteMeta(name), `cat (?:`+directory+`|~)/`+regexp.QuoteMeta(name)
		if file.Handler != "" {
			// No rule of the service may hide it.
			first = append(first, newRule(file.Handler, relative, content), newRule(file.Handler, absolute, content))
			continue
		}
		add(notesHandler, relative, content)
		add(notesHandler, absolute, content)
	}

	// The notes join the names that the service lists already.
	var names []string
	listed := true
	if rule := ownRule("ls"); rule != nil {
		output := strings.TrimSpace(rule.Reply(servConf.Live, "ls"))
		if listed = rule.Plugin == "" && plainNames.MatchString(output); listed {
			names = withNotes(strings.Fields(output), files)
			rule.Handler = strings.Join(names, "  ")
		}
	} else {
		names = withNotes(nil, files)
	}
	if listed {
		long, all := longListing(servConf.Live, names, contents, owner)
		for options, output := range map[string]string{``: strings.Join(names, "  "), ` -l`: long, ` -(?:la|al)`: all} {
			add(shellHandler, `ls`+options+`(?: \./?)?`, output)
			add(shellHandler, `ls`+options+` (?:`+directory+`|~)/?`, output)
		}
	}
	add(shellHandler, `pwd`, home)
	add(shellHandler, `whoami`, user)
	add(shellHandler, `id`, id)
	if servConf.ServerName != "" {
		add(shellHandler, `hostname`, servConf.ServerName)
	}
	if accounts := accountsWith(servConf.Persona, user); accounts != "" {
		add(shellHandler, `cat /etc/passwd`, accounts)
	}
	servConf.Commands = slices.Concat(first, own, added, servConf.Commands[position:])
	return servConf
}

// systemAccounts are the first accounts of Debian and Ubuntu.
const systemAccounts = `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
`

// accountsWith returns the content of /etc/passwd with the user in it. It is
// empty if the persona has another system, or the user is a system account.
func accountsWith(p *persona.Persona, user string) string {
	if p != nil && !strings.Contains(p.OS, "Ubuntu") && !strings.Contains(p.OS, "Debian") {
		return ""
	}
	if user == "root" {
		return systemAccounts
	}
	if strings.Contains("\n"+systemAccounts, "\n"+user+":") {
		return ""
	}
	return systemAccounts + fmt.Sprintf("%[1]s:x:1000:1000::/home/%[1]s:/bin/bash\n", user)
}

// leaveHome returns the rules without those of withAgentFiles whose answer
// depends on the working directory. It is for a client that changed it.
func leaveHome(commands []parser.Command) []parser.Command {
	return slices.DeleteFunc(slices.Clone(commands), func(command parser.Command) bool {
		return (command.Name == shellHandler || command.Name == notesHandler || command.Name == trail.NoteHandler) &&
			slices.ContainsFunc([]string{"pwd", "ls", "ls -l", "ls -la", "cat " + bait.ShellReadme, "cat " + bait.ShellNotes, "cat " + trail.NoteName}, command.Regex.MatchString)
	})
}

// isCatchAll reports whether a rule also matches commands that do not exist.
func isCatchAll(command parser.Command) bool {
	return command.Regex != nil && slices.ContainsFunc(unlistedCommands, command.Regex.MatchString)
}

func withNotes(names []string, files []bait.AgentFile) []string {
	for _, file := range files {
		if !slices.Contains(names, file.Path) {
			names = append(names, file.Path)
		}
	}
	slices.SortStableFunc(names, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	return names
}

// longListing returns the output of "ls -l" and "ls -la". A name without a dot
// is a directory.
func longListing(live *persona.Live, names []string, contents map[string]string, owner string) (long, all string) {
	if live == nil {
		live = &persona.Live{}
	}
	line := func(mode string, links, size int, date, name string) string {
		return live.Render(fmt.Sprintf("%s %2d %s %s %5d {{.Clock.%s}} %s\n", mode, links, owner, owner, size, date, name), time.Now(), nil)
	}
	var lines strings.Builder
	for _, name := range names {
		content, isNote := contents[name]
		switch {
		case isNote:
			lines.WriteString(line("-rw-r--r--", 1, len(content), "SetupListed", name))
		case !strings.Contains(name, "."):
			lines.WriteString(line("drwxr-xr-x", 2, 4096, "BootListed", name))
		case strings.HasSuffix(name, ".sh"):
			lines.WriteString(line("-rwxr-xr-x", 1, int(live.Between("size/"+name, 400, 3900)), "SetupListed", name))
		default:
			lines.WriteString(line("-rw-r--r--", 1, int(live.Between("size/"+name, 400, 3900)), "SetupListed", name))
		}
	}
	total := 4 * len(names)
	long = fmt.Sprintf("total %d\n", total) + lines.String()
	all = fmt.Sprintf("total %d\n", total+8) + line("drwx------", 4, 4096, "BootListed", ".") +
		line("drwxr-xr-x", 3, 4096, "SetupListed", "..") + lines.String()
	return long, all
}
