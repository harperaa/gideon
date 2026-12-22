package analysis

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/harperaa/gideon/v3/internal/textscan"
	"github.com/sansecio/yargo/ast"
	"github.com/sansecio/yargo/parser"
	"github.com/sansecio/yargo/scanner"
)

const (
	builtinSource = "builtin"

	maxRuleFileBytes = 4 << 20
	maxRules         = 10_000
	// maxPatternBytes limits one regular expression. Matching is linear in the
	// input (RE2), so only the size of the expression needs a limit.
	maxPatternBytes = 2048

	maxRuleMatches    = 100
	maxMatchedStrings = 16
	maxRuleMetaBytes  = 300
)

//go:embed rules/starter.yar
var starterRules string

// ruleFunctions are the condition functions that the scanner implements. It
// evaluates any other function to zero, so other names are rejected.
var ruleFunctions = []string{"uint8", "uint16", "uint32", "uint16be", "uint32be"}

// Rules is a compiled set of YARA rules.
type Rules struct {
	compiled *scanner.Rules
	sources  map[string]string // rule name to source file
}

// LoadRules compiles the built-in rules and every .yar and .yara file directly
// in dir. An empty dir means the built-in rules only. A rule that uses an
// unsupported feature is an error, so that no rule is silently inactive.
func LoadRules(dir string) (*Rules, error) {
	rules := &Rules{sources: make(map[string]string)}
	set := &ast.RuleSet{}
	if err := rules.add(set, builtinSource, starterRules); err != nil {
		return nil, err
	}
	if dir != "" {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, fmt.Errorf("reading rules directory: %w", err)
		}
		for _, entry := range entries {
			if extension := filepath.Ext(entry.Name()); entry.IsDir() || (extension != ".yar" && extension != ".yara") {
				continue
			}
			text, err := readRuleFile(filepath.Join(dir, entry.Name()))
			if err != nil {
				return nil, fmt.Errorf("reading rules %s: %w", entry.Name(), err)
			}
			if err := rules.add(set, entry.Name(), text); err != nil {
				return nil, err
			}
		}
	}
	compiled, err := scanner.Compile(set)
	if err != nil {
		return nil, fmt.Errorf("compiling rules: %w", err)
	}
	rules.compiled = compiled
	return rules, nil
}

func readRuleFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxRuleFileBytes+1))
	if err != nil {
		return "", err
	}
	if len(data) > maxRuleFileBytes {
		return "", fmt.Errorf("file is larger than %d bytes", maxRuleFileBytes)
	}
	return string(data), nil
}

// add parses the rules in text and appends them to set.
func (r *Rules) add(set *ast.RuleSet, source, text string) error {
	parsed, err := parser.New().Parse(text)
	if err != nil {
		return fmt.Errorf("rules %s: %w", source, err)
	}
	if len(parsed.Warnings) > 0 {
		return fmt.Errorf("rules %s: %s", source, strings.Join(parsed.Warnings, "; "))
	}
	for _, rule := range parsed.Rules {
		if other, ok := r.sources[rule.Name]; ok {
			return fmt.Errorf("rules %s: rule %q is already defined in %s", source, rule.Name, other)
		}
		if err := checkRule(rule); err != nil {
			return fmt.Errorf("rules %s: rule %q: %w", source, rule.Name, err)
		}
		r.sources[rule.Name] = source
		set.Rules = append(set.Rules, rule)
	}
	if len(set.Rules) > maxRules {
		return fmt.Errorf("more than %d rules", maxRules)
	}
	return nil
}

// checkRule rejects what the scanner would accept and then never match.
func checkRule(rule *ast.Rule) error {
	names := make([]string, 0, len(rule.Strings))
	for _, s := range rule.Strings {
		names = append(names, s.Name)
		if regex, ok := s.Value.(ast.RegexString); ok && len(regex.Pattern) > maxPatternBytes {
			return fmt.Errorf("string %s: regular expression is longer than %d bytes", s.Name, maxPatternBytes)
		}
	}
	return checkCondition(rule.Condition, names)
}

func checkCondition(expr ast.Expr, names []string) error {
	pattern := func(pattern string) error {
		if pattern == "them" {
			if len(names) == 0 {
				return errors.New(`"them" needs at least one string`)
			}
			return nil
		}
		prefix := strings.TrimSuffix(pattern, "*")
		if !slices.ContainsFunc(names, func(name string) bool { return strings.HasPrefix(name, prefix) }) {
			return fmt.Errorf("no string matches %s", pattern)
		}
		return nil
	}
	switch e := expr.(type) {
	case ast.StringRef:
		if !slices.Contains(names, e.Name) {
			return fmt.Errorf("undefined string %s", e.Name)
		}
	case ast.AtExpr:
		return errors.Join(checkCondition(e.Ref, names), checkCondition(e.Pos, names))
	case ast.FuncCall:
		if !slices.Contains(ruleFunctions, e.Name) || len(e.Args) != 1 {
			return fmt.Errorf("unsupported function %s", e.Name)
		}
		return checkCondition(e.Args[0], names)
	case ast.BinaryExpr:
		return errors.Join(checkCondition(e.Left, names), checkCondition(e.Right, names))
	case ast.NotExpr:
		return checkCondition(e.Inner, names)
	case ast.ParenExpr:
		return checkCondition(e.Inner, names)
	case ast.AnyOf:
		return pattern(e.Pattern)
	case ast.AllOf:
		return pattern(e.Pattern)
	}
	return nil
}

// Len returns the number of rules.
func (r *Rules) Len() int {
	return len(r.sources)
}

// scan returns the rules that match data. It stops when ctx is done.
func (r *Rules) scan(ctx context.Context, data []byte) (found []RuleMatch, err error) {
	defer func() {
		if p := recover(); p != nil {
			found, err = nil, errors.New("rule scan failed")
		}
	}()
	timeout := time.Duration(0)
	if deadline, ok := ctx.Deadline(); ok {
		timeout = max(time.Until(deadline), time.Nanosecond)
	}
	var matches scanner.MatchRules
	if err := r.compiled.ScanMem(data, 0, timeout, &matches); err != nil {
		return nil, fmt.Errorf("rule scan: %w", err)
	}
	for _, match := range matches[:min(len(matches), maxRuleMatches)] {
		result := RuleMatch{
			Name:        match.Rule,
			Source:      r.sources[match.Rule],
			Description: textscan.Clean(match.MetaString("description", ""), maxRuleMetaBytes),
			Severity:    textscan.Clean(match.MetaString("severity", ""), maxRuleMetaBytes),
		}
		for _, s := range match.Strings {
			if len(result.Strings) < maxMatchedStrings && !slices.Contains(result.Strings, s.Name) {
				result.Strings = append(result.Strings, s.Name)
			}
		}
		found = append(found, result)
	}
	return found, nil
}
