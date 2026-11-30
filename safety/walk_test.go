package safety

import (
	"slices"
	"strings"
	"testing"
)

// recorder is a Visitor that records every Call and Opaque it receives.
type recorder struct {
	calls  []string
	opaque []string
}

func (r *recorder) Call(argv []Word, followed bool) bool {
	vals := make([]string, len(argv))
	for i, w := range argv {
		vals[i] = w.Value
	}
	s := strings.Join(vals, " ")
	if followed {
		s += " [followed]"
	}
	r.calls = append(r.calls, s)
	return false
}

func (r *recorder) Opaque(reason string) { r.opaque = append(r.opaque, reason) }

func TestWalk(t *testing.T) {
	cases := []struct {
		cmd    string
		calls  []string // each must appear among the recorded calls
		opaque []string // exact recorded reasons, in order
	}{
		{cmd: "nmap -sV 10.0.0.1", calls: []string{"nmap -sV 10.0.0.1"}},
		{cmd: "sudo -u root sh -c 'redis-cli FLUSHALL'", calls: []string{"sudo -u root sh -c redis-cli FLUSHALL [followed]", "sh -c redis-cli FLUSHALL [followed]", "redis-cli FLUSHALL"}},
		{cmd: `find . -name '*.bak' -exec rm {} \;`, calls: []string{"find . -name *.bak -exec rm {} ;", "rm {}"}},
		{cmd: "bash script.sh", calls: []string{"bash script.sh"}},
		{cmd: "sh --unknown -c 'id'", calls: []string{"sh --unknown -c id"}},
		{cmd: `sh -c "$CMD"`, opaque: []string{"payload_not_literal"}},
		{cmd: "sudo $FLAGS rm -rf /x", opaque: []string{"wrapper_not_followed"}},
		{cmd: `sh -c "sh -c \"sh -c 'sh -c id'\""`, opaque: []string{"nested_too_deep"}},
		{cmd: "if then", opaque: []string{"parse_error"}},
		{cmd: "command -v nmap", calls: []string{"command -v nmap"}},
		{cmd: "sshpass -p pw ssh root@t id", calls: []string{"sshpass -p pw ssh root@t id [followed]", "ssh root@t id"}},
		{cmd: "proxychains4 -q -f p.conf nmap t", calls: []string{"proxychains4 -q -f p.conf nmap t [followed]", "nmap t"}},
		{cmd: "torsocks -i curl http://t", calls: []string{"torsocks -i curl http://t [followed]", "curl http://t"}},
		{cmd: "sudo -Z -Z nmap t", calls: []string{"nmap t"}},
		{cmd: "sudo -Z sudo -Z nmap t", calls: []string{"nmap t"}},
		{cmd: "env -Z -Z nmap t", calls: []string{"nmap t"}},
	}
	for _, tc := range cases {
		t.Run(tc.cmd, func(t *testing.T) {
			var r recorder
			Walk(tc.cmd, &r)
			for _, want := range tc.calls {
				if !slices.Contains(r.calls, want) {
					t.Errorf("call %q not recorded; got %q", want, r.calls)
				}
			}
			if !slices.Equal(r.opaque, tc.opaque) {
				t.Errorf("opaque = %q, want %q", r.opaque, tc.opaque)
			}
		})
	}
	t.Run("find and non-executing wrappers are not followed", func(t *testing.T) {
		var r recorder
		Walk(`find . -exec rm {} \; ; command -v nmap`, &r)
		if want := []string{"find . -exec rm {} ;", "rm {}", "command -v nmap"}; !slices.Equal(r.calls, want) {
			t.Errorf("calls = %q, want exactly %q", r.calls, want)
		}
	})
	t.Run("a line that does not parse runs nothing", func(t *testing.T) {
		var r recorder
		Walk("nmap t\n((", &r)
		if len(r.calls) != 0 || !slices.Equal(r.opaque, []string{"parse_error"}) {
			t.Errorf("calls = %q, opaque = %q, want none and parse_error", r.calls, r.opaque)
		}
	})
	t.Run("stacked wrappers are walked once each", func(t *testing.T) {
		var r recorder
		Walk("sudo -Z sudo -Z nmap t", &r)
		n := 0
		for _, c := range r.calls {
			if c == "nmap t" {
				n++
			}
		}
		if n != 1 {
			t.Errorf("nmap t recorded %d times, want once; got %q", n, r.calls)
		}
	})
	t.Run("stop", func(t *testing.T) {
		n := 0
		Walk("a; b; c", stopAt{&n})
		if n != 1 {
			t.Errorf("Call ran %d times after stop, want 1", n)
		}
	})
}

type stopAt struct{ n *int }

func (s stopAt) Call([]Word, bool) bool { *s.n++; return true }
func (stopAt) Opaque(string)            {}

// literalWords records whether each word of the first call is literal.
type literalWords struct{ literal []bool }

func (l *literalWords) Call(argv []Word, followed bool) bool {
	if l.literal == nil {
		for _, w := range argv {
			l.literal = append(l.literal, w.Literal)
		}
	}
	return false
}
func (*literalWords) Opaque(string) {}

func TestWalkBareBracketsAreLiteral(t *testing.T) {
	cases := []struct {
		cmd  string
		want []bool
	}{
		{"[ -f x ]", []bool{true, true, true, true}},
		{"echo [a]", []bool{true, false}},
		{"echo a]b", []bool{true, false}},
		{`echo 'a'["b"]`, []bool{true, false}},
		{`echo "["`, []bool{true, true}},
	}
	for _, tc := range cases {
		var l literalWords
		Walk(tc.cmd, &l)
		if !slices.Equal(l.literal, tc.want) {
			t.Errorf("%q: literal = %v, want %v", tc.cmd, l.literal, tc.want)
		}
	}
}
