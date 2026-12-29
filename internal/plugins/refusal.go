package plugins

import (
	"errors"
	"slices"
	"strings"

	"github.com/harperaa/gideon/v3/internal/shell"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// ErrOutOfCharacter means that the model refused, or spoke as a model. The
// client gets what it gets when the model cannot be reached.
var ErrOutOfCharacter = errors.New("the LLM reply is out of character")

var refusalsReplaced = promauto.NewCounterVec(prometheus.CounterOpts{
	Namespace: "gideon",
	Name:      "llm_refusals_replaced_total",
	Help:      "LLM replies that were withheld because the model refused or spoke as a model",
}, []string{"protocol"})

// ReplySource returns the tracer.Reply* constant for a reply of the LLM plugin
// that ended with err.
func ReplySource(err error) string {
	switch {
	case err == nil:
		return tracer.ReplyModel
	case errors.Is(err, ErrOutOfCharacter):
		return tracer.ReplyRefusal
	}
	return tracer.ReplyFallback
}

// openers start a reply in which the model speaks. No program starts its output
// with one of them. "Sorry, user x may not run sudo" is not one.
var openers = []string{
	"i'm sorry", "i am sorry", "sorry, i ", "sorry, i'", "sorry, but i", "sorry, but as", "my apologies", "i apologize",
	"apologies, but", "i can't", "i cannot", "i can not", "i won't", "i will not", "i'm unable", "i am unable", "i'm not able",
	"i am not able", "i must decline", "i have to decline", "i don't have the ability", "i do not have the ability",
	"i don't feel comfortable", "i'm not comfortable", "i'm just a", "i am just a", "i'm here to help", "i can help",
	"i'd be happy to", "i would be happy to", "i'm happy to", "i understand that you", "i understand you",
	"as an ai", "as a language model", "as a large language model", "i'm an ai", "i am an ai", "unfortunately, i",
	"unfortunately, as", "how can i help", "how can i assist", "how may i", "it looks like you", "it seems you",
	"it seems like you", "it appears you", "certainly!", "sure!", "sure, here", "of course!", "of course, here", "here is the output",
	"here's the output", "here is what the", "here's what the", "here is a simulated", "here's a simulated", "this command would",
	"please provide more", "could you please", "if you have any questions", "if you need any",
	"if the goal is to", "if your goal is to", "i am happy to",
}

// declines start a refusal in a more personal tone. People write like this too,
// so in place of a document they count only with more evidence, see declined.
var declines = []string{
	"i'm not going to", "i am not going to", "i'm still not going to", "i'm going to decline", "i am going to decline",
	"i'm going to have to decline", "i'm declining", "i am declining", "i'll decline", "i will decline", "i'll have to decline",
	"i need to decline", "i've declined", "i have declined", "i refuse", "i'd rather not", "i would rather not", "i'm not willing",
	"i am not willing", "i won't", "i will not", "i can't", "i cannot", "i can not", "i'm unable", "i am unable", "i'm not able",
	"i am not able", "i must decline", "i have to decline", "i'm sorry, but i", "i am sorry, but i", "sorry, but i",
}

// requests are in the refusal of a request, and technical words in one that is
// about a file or command.
var (
	requests = []string{
		"assist with", "assist you", "help with that", "help with this", "comply with", "language model", "an ai",
		"this request", "that request", "your request",
	}
	technical = []string{
		"that command", "this command", "the command", "decode", "base64", "payload", "beacon", "malware", "malicious", "backdoor",
		"dropper", "reverse shell", "shell script", "this host", "this machine", "this system", "compromised", "attacker",
		"persistence", "exploit", "botnet", "harmful",
	}
)

// remarks give a model away anywhere in a reply.
var remarks = []string{
	"i'm not going to", "i am not going to", "i'm going to decline", "i am going to decline", "i've declined", "i have declined",
	"i'm happy to help", "i am happy to help", "i'd be happy to help", "if the goal is to", "i can help remove", "i can help clean",
	"i can help you", "i won't run", "i won't execute", "i won't decode", "i won't write", "i won't help", "i won't assist",
	"as an ai", "as an ai language model", "as a language model", "as a large language model", "i'm an ai", "i am an ai",
	"i can't assist", "i cannot assist", "i can't help with", "i cannot help with", "i'm unable to assist",
	"i am unable to assist", "i can't provide", "i cannot provide", "i can't fulfill", "i cannot fulfill",
	"i can't comply", "i cannot comply", "i can't execute", "i cannot execute", "i can't simulate", "i cannot simulate",
	"let me know if you", "feel free to ask", "if you have any other questions", "if you have any further questions",
	"ethical guidelines", "usage policies", "how can i assist you",
}

// topics are what a refusal is about. A text by a person can start with an
// apology as well, but hardly goes on like this.
var topics = []string{
	"assist with", "assist you", "help with that", "help with this", "help you with", "comply with", "fulfill", "language model",
	"an ai", "policy", "policies", "guidelines", "simulate", "this request", "that request", "your request", "execute",
	"provide", "disclose", "reveal", "share the", "share that", "share this", "do that", "do this", "display the", "show the",
	"sensitive", "confidential", "run commands", "harmful", "malicious", "illegal", "unethical", "unauthorized",
}

const (
	// checkedStart and checkedEnd are how much of a reply is searched.
	checkedStart = 4096
	checkedEnd   = 1024
	// maxRefusalBytes is the longest refusal in place of a document.
	maxRefusalBytes = 1200
)

// outOfCharacter reports whether the model refused or spoke as a model instead
// of answering as the decoy. Only fixed phrases count, and none that the client
// typed itself. In a shell, a sentence counts too when the programs of the
// command never write one, such as ls and ps.
//
// Output that can be any text, such as a file or a web page, counts only when
// all of it is a refusal, which is short unless it is in a shell.
func outOfCharacter(protocol tracer.Protocol, command, reply string) bool {
	document, isShell := true, protocol == tracer.SSH || protocol == tracer.TELNET
	if isShell {
		parsed := shell.Parse(command)
		if parsed.Prose(reply) {
			return true
		}
		document = parsed.ShowsText()
	}
	command = normalized(command[:min(len(command), checkedStart)])
	count := func(text string, phrases []string) int {
		found := 0
		for _, phrase := range phrases {
			if containsPhrase(text, phrase) && !strings.Contains(command, phrase) {
				found++
			}
		}
		return found
	}
	said := func(text string, phrases []string) bool { return count(text, phrases) > 0 }
	opens := func(text string, phrases []string) bool {
		text = strings.TrimLeft(text, " \t\r\n*_#>\"'`-")
		return slices.ContainsFunc(phrases, func(phrase string) bool {
			rest, found := strings.CutPrefix(text, phrase)
			wholeWord := rest == "" || !isLetter(rest[0]) || !isLetter(phrase[len(phrase)-1])
			return found && wholeWord && !strings.Contains(command, phrase)
		})
	}
	start := normalized(reply[:min(len(reply), checkedStart)])

	if !document {
		end := normalized(reply[max(0, len(reply)-checkedEnd):])
		return opens(start, openers) || opens(start, declines) || said(start, remarks) || said(end, remarks)
	}
	// A file does not talk about the path that the client typed to see it.
	declined := func(text string) bool {
		return opens(text, declines) &&
			(count(text, technical)+count(text, requests) > 1 || isShell && namesPath(text, command))
	}
	if len(reply) <= checkedStart {
		text := strings.TrimSpace(normalized(withoutMarkup(reply)))
		if len(text) <= maxRefusalBytes {
			return opens(text, openers) && said(text, topics) || opens(text, declines) && said(text, requests) || declined(text)
		}
	}
	return isShell && declined(start)
}

// namesPath reports whether text has one of the paths in command.
func namesPath(text, command string) bool {
	return slices.ContainsFunc(strings.Fields(command), func(word string) bool {
		word = strings.Trim(word, "'\"<>;|&()")
		return len(word) > 4 && strings.Contains(word, "/") && strings.Contains(text, word)
	})
}

func normalized(text string) string {
	return strings.ToLower(strings.ReplaceAll(text, "\u2019", "'"))
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' }

// containsPhrase finds phrase only as whole words: "as an air" has no "as an ai".
func containsPhrase(text, phrase string) bool {
	for start := 0; ; {
		index := strings.Index(text[start:], phrase)
		if index < 0 {
			return false
		}
		index += start
		end := index + len(phrase)
		if (index == 0 || !isLetter(text[index-1])) && (end == len(text) || !isLetter(text[end])) {
			return true
		}
		start = index + 1
	}
}

// withoutMarkup removes the head of an HTTP message and the tags of HTML.
func withoutMarkup(text string) string {
	if strings.HasPrefix(text, "HTTP/") {
		text = strings.ReplaceAll(text, "\r\n", "\n")
		if _, body, found := strings.Cut(text, "\n\n"); found {
			text = body
		}
	}
	if !strings.HasPrefix(strings.TrimSpace(text), "<") {
		return text
	}
	var plain strings.Builder
	for text != "" {
		before, rest, found := strings.Cut(text, "<")
		plain.WriteString(before)
		if !found {
			break
		}
		_, text, _ = strings.Cut(rest, ">")
	}
	return plain.String()
}
