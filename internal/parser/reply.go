package parser

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/harperaa/gideon/v3/internal/persona"
)

var groupReference = regexp.MustCompile(`\$[0-9]+`)

// Reply returns the static handler of a shell command for one input. Live
// variables are filled first, so that input is never searched for them. Then
// "$1", "$2" and so on become what the groups of the regex matched. Text that
// refers to no group of the regex stays as it is.
func (c Command) Reply(live *persona.Live, input string) string {
	handler := live.Render(c.Handler, time.Now(), nil)
	if c.Regex == nil || c.Regex.NumSubexp() == 0 || !strings.Contains(handler, "$") {
		return handler
	}
	groups := c.Regex.FindStringSubmatch(input)
	return groupReference.ReplaceAllStringFunc(handler, func(reference string) string {
		n, err := strconv.Atoi(reference[1:])
		if err != nil || n == 0 || n >= len(groups) {
			return reference
		}
		return groups[n]
	})
}

// CommandNotFound is the answer of bash to a program that does not exist.
func CommandNotFound(input string) string {
	fields := strings.Fields(input)
	if len(fields) == 0 {
		return ""
	}
	return "bash: " + fields[0] + ": command not found"
}
