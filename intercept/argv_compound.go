package intercept

import (
	"encoding/json"
	"path"
	"strings"

	"github.com/Autumn-27/artex/safety"
)

// argvCompoundMatches reports whether any command executed within a Bash tool
// call matches the deny/ask prefix rule tokens. safety.Walk visits every
// command the line runs, including those inside wrappers, eval, shell -c, env
// -S, flock -c, and parallel payloads.
//
// Parse errors never panic and always return false (no match).
func argvCompoundMatches(tokens []string, toolName string, input []byte) bool {
	if toolName != "Bash" || len(tokens) == 0 {
		return false
	}
	var in struct {
		Command string `json:"command"`
	}
	if json.Unmarshal(input, &in) != nil {
		return false
	}
	if strings.TrimSpace(in.Command) == "" {
		return false
	}
	m := &ruleMatcher{rule: tokens}
	safety.Walk(in.Command, m)
	return m.matched
}

// ruleMatcher is a safety.Visitor that stops at the first call matching rule.
type ruleMatcher struct {
	rule    []string
	matched bool
}

func (m *ruleMatcher) Call(argv []safety.Word, _ bool) bool {
	m.matched = argvMatchesRulePrefix(m.rule, argv)
	return m.matched
}

func (m *ruleMatcher) Opaque(string) {}

// argvMatchesRulePrefix compares rule against the first len(rule) tokens of
// argv. For token 0, a rule token without a path separator matches the basename
// of the actual program; a rule token with a separator must match verbatim.
func argvMatchesRulePrefix(rule []string, argv []safety.Word) bool {
	if len(rule) == 0 || len(argv) < len(rule) {
		return false
	}
	for i, want := range rule {
		if !argv[i].Literal {
			return false
		}
		got := argv[i].Value
		if i == 0 {
			if got == "" {
				return false
			}
			if !strings.ContainsAny(want, "/\\") {
				got = path.Base(got)
			}
		}
		if got != want {
			return false
		}
	}
	return true
}
