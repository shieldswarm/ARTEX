package safety

import (
	"path"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// argvMaxNestedPayloads bounds how deeply nested shell/eval/env -S payloads
// (for example, bash -c "bash -c ...") are re-parsed and walked.
const argvMaxNestedPayloads = 3

// argvMaxWrapperCandidates bounds option-disambiguation branching (for example
// repeated ambiguous optional-value flags like xargs -l) so pathological input
// cannot cause exponential work.
const argvMaxWrapperCandidates = 8

// Reasons passed to Visitor.Opaque.
const (
	opaqueParseError         = "parse_error"
	opaquePayloadNotLiteral  = "payload_not_literal"
	opaqueNestedTooDeep      = "nested_too_deep"
	opaqueWrapperNotFollowed = "wrapper_not_followed"
)

// Word is one argument word of a *syntax.CallExpr. Literal is true when the
// word contains no runtime expansion; Value holds the unquoted text.
// AssignLike is true when the word begins with a literal NAME= prefix (for
// example FOO=1 or FOO=$(id)), so wrappers like env and sudo can skip
// environment assignments without skipping arbitrary opaque tokens.
// Prefix is, for a word that is not literal, its unquoted text up to the
// first expansion, with glob, brace and tilde characters as written:
// "/var/www/*" for /var/www/*, "~/x" for ~/x, "/tmp/" for /tmp/$X.
type Word struct {
	Value      string
	Literal    bool
	AssignLike bool
	Prefix     string
}

// Visitor receives the commands Walk finds.
type Visitor interface {
	// Call receives every command the line runs: each call expression, and each
	// command a wrapper or nested payload runs, at every unwrapping level.
	// followed is true when argv is a wrapper, an eval or a shell -c whose whole
	// effect is the commands Walk reports next. Returning true stops the walk.
	Call(argv []Word, followed bool) (stop bool)
	// Opaque reports that Walk could not follow part of the line.
	Opaque(reason string)
}

// Walk parses command as Bash and reports every command it runs to v: each call
// expression in the AST, with known wrapper programs stripped repeatedly and
// eval, shell -c, env -S, flock -c, and parallel command-string payloads
// re-parsed up to argvMaxNestedPayloads deep. Parse errors never panic; they
// are reported through Opaque, and a line that does not parse runs nothing.
func Walk(command string, v Visitor) {
	walkLine(command, v, false, 0)
}

// walkLine is Walk for a line already depth payloads deep. With partial, a line
// that does not parse still has the statements before the error walked: bash
// runs them before it reaches the error.
func walkLine(command string, v Visitor, partial bool, depth int) {
	(&walker{v: v, partial: partial, seen: map[argvKey]bool{}}).command(command, depth)
}

type walker struct {
	v       Visitor
	partial bool
	seen    map[argvKey]bool // the argv slices already walked
}

// argvKey identifies an argv slice. A wrapper's candidate commands are slices
// of its own argv, so stacked wrappers reach the same slice many ways.
type argvKey struct {
	first *Word
	n     int
}

// command parses one Bash line and walks every call in it. It reports whether
// the visitor stopped the walk.
func (w *walker) command(command string, depth int) bool {
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
	if err != nil {
		w.v.Opaque(opaqueParseError)
		if !w.partial || f == nil {
			return false
		}
	}
	stopped := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if stopped {
			return false
		}
		call, ok := n.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		words := make([]Word, len(call.Args))
		for i, a := range call.Args {
			words[i] = wordOf(a)
		}
		stopped = w.call(words, depth)
		return !stopped
	})
	return stopped
}

// call reports a single call's argv to the visitor, strips known wrappers
// repeatedly and recurses into nested Bash payloads up to argvMaxNestedPayloads
// deep. The call itself is reported once, before the commands it runs, and an
// argv slice already walked is not walked again. It reports whether the
// visitor stopped the walk.
func (w *walker) call(argv []Word, depth int) bool {
	key := argvKey{&argv[0], len(argv)}
	if w.seen[key] {
		return false
	}
	w.seen[key] = true
	announced := false
	announce := func(followed bool) bool {
		if announced {
			return false
		}
		announced = true
		return w.v.Call(argv, followed)
	}
	// follow reports argv as followed; handlers call it just before they walk
	// a command argv runs.
	follow := func() bool { return announce(true) }

	if !argv[0].Literal || argv[0].Value == "" {
		return announce(false)
	}
	prog := path.Base(argv[0].Value)
	rest := argv[1:]

	stopped := false
	switch {
	case prog == "eval":
		payload, opaque, ok := evalPayload(rest)
		if opaque {
			w.v.Opaque(opaquePayloadNotLiteral)
		}
		stopped = ok && w.nested(depth, follow, payload)

	case isShellWrapper(prog):
		if payload, ok := shellDashCPayload(rest); ok {
			stopped = w.payloadWord(payload, depth, follow)
		}

	case prog == "env":
		stopped = w.env(rest, depth, follow)

	case prog == "find":
		// find acts on its own as well as through -exec, so it is never followed.
		stopped = announce(false) || w.findExec(rest, depth)

	case prog == "flock":
		stopped = w.flock(rest, depth, follow)

	case prog == "parallel":
		stopped = w.parallel(rest, depth, follow)

	case prog == "su" || prog == "runuser":
		// They run -c's command string through the user's shell, and stay calls
		// of their own, reported before it; runuser -u USER runs an argv instead,
		// like sudo -u.
		opts := call{args: rest}
		if prog == "runuser" && len(opts.values("-u", "--user")) > 0 {
			stopped = w.wrapped(argv, prog, depth, follow)
		} else if cmds := opts.values("-c", "--command", "--session-command"); slices.Contains(cmds, "") {
			w.v.Opaque(opaquePayloadNotLiteral)
		} else if len(cmds) > 0 {
			stopped = announce(false) || w.nested(depth, func() bool { return false }, cmds...)
		}

	case prog == "watch":
		// watch runs its words joined with spaces through sh -c, unless -x gives
		// them as an argv. The argv is walked either way, so the payload only adds
		// calls. Only a lone word, as in watch -n 1 'cmd', is walked as a payload:
		// re-parsing several words for every candidate grows without bound along
		// a chain of watch calls, so shell syntax among them is reported instead.
		stopped = w.wrapped(argv, prog, depth, follow)
		cands, _ := stripOneWrapperCandidates(prog, rest)
		for _, next := range cands {
			opts := call{args: rest[:len(rest)-len(next)]}
			if stopped || opts.has("--exec") || opts.shortFlag("x", "nq") {
				continue
			}
			if len(next) == 1 {
				stopped = w.payloadWord(next[0], depth, follow)
			} else if hasShellSyntax(next) {
				w.v.Opaque(opaquePayloadNotLiteral)
			}
		}

	default:
		stopped = w.wrapped(argv, prog, depth, follow)
	}
	return stopped || announce(false)
}

// wrapped walks the command a known wrapper program runs.
func (w *walker) wrapped(argv []Word, prog string, depth int, follow func() bool) bool {
	cands, opaque := stripOneWrapperCandidates(prog, argv[1:])
	if opaque {
		w.v.Opaque(opaqueWrapperNotFollowed)
	}
	for _, next := range cands {
		if len(next) > 0 && len(next) < len(argv) && (follow() || w.call(next, depth)) {
			return true
		}
	}
	return false
}

// nested walks command-string payloads one level deeper, reporting
// nested_too_deep instead when the cap is reached. It reports whether the
// visitor stopped the walk.
func (w *walker) nested(depth int, follow func() bool, payloads ...string) bool {
	if depth >= argvMaxNestedPayloads {
		w.v.Opaque(opaqueNestedTooDeep)
		return false
	}
	if follow() {
		return true
	}
	for _, p := range payloads {
		if w.command(p, depth+1) {
			return true
		}
	}
	return false
}

// payloadWord walks a payload given as one argument word, reporting
// payload_not_literal when the word has a runtime expansion.
func (w *walker) payloadWord(word Word, depth int, follow func() bool) bool {
	if !word.Literal {
		w.v.Opaque(opaquePayloadNotLiteral)
		return false
	}
	return w.nested(depth, follow, word.Value)
}

// wordOf converts a Bash AST word into a Word. Words containing any
// expansion (parameter, command/process substitution, arithmetic, glob, brace
// expansion, tilde, ANSI-C/locale quoting) become opaque (Literal: false)
// rather than failing the whole call.
func wordOf(w *syntax.Word) Word {
	if w == nil || len(w.Parts) == 0 {
		return Word{}
	}
	if lit, ok := w.Parts[0].(*syntax.Lit); ok && len(w.Parts) == 1 && (lit.Value == "[" || lit.Value == "]") {
		return Word{Value: lit.Value, Literal: true} // the test command's brackets, not a glob
	}
	assignLike := false
	if firstLit, ok := w.Parts[0].(*syntax.Lit); ok && hasAssignPrefix(firstLit.Value) {
		assignLike = true
	}

	var sb strings.Builder
	literal := true
	prefix := ""
	// expansion marks the word not literal at its first expansion; rest is the
	// text of a part kept as written.
	expansion := func(rest string) {
		if literal {
			literal, prefix = false, sb.String()+rest
		}
	}
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			s, ok := unescapeBareLit(p.Value)
			if !ok {
				expansion(p.Value)
				continue
			}
			sb.WriteString(s)
		case *syntax.SglQuoted:
			if p.Dollar {
				expansion("")
				continue
			}
			sb.WriteString(p.Value)
		case *syntax.DblQuoted:
			if p.Dollar {
				expansion("")
				continue
			}
			for _, q := range p.Parts {
				lit, ok := q.(*syntax.Lit)
				if !ok {
					expansion("")
					break
				}
				sb.WriteString(unescapeDblQuotedLit(lit.Value))
			}
		default:
			expansion("")
		}
	}
	if !literal {
		return Word{Literal: false, AssignLike: assignLike, Prefix: prefix}
	}
	val := sb.String()
	if !assignLike && hasAssignPrefix(val) {
		assignLike = true
	}
	return Word{Value: val, Literal: true, AssignLike: assignLike}
}

func unescapeBareLit(s string) (string, bool) {
	var sb strings.Builder
	sb.Grow(len(s))
	hasOpenBrace := false
	hasCloseBrace := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' {
			if i+1 >= len(s) {
				return "", false
			}
			i++
			if s[i] == '\n' {
				continue
			}
			sb.WriteByte(s[i])
			continue
		}
		switch c {
		case '*', '?', '[', ']', '~':
			return "", false
		case '{':
			hasOpenBrace = true
		case '}':
			hasCloseBrace = true
		}
		sb.WriteByte(c)
	}
	if hasOpenBrace && hasCloseBrace && (strings.Contains(s, ",") || strings.Contains(s, "..")) {
		return "", false
	}
	return sb.String(), true
}

func unescapeDblQuotedLit(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case '\n':
				i++
				continue
			case '"', '$', '`', '\\':
				i++
				sb.WriteByte(s[i])
				continue
			}
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

func hasAssignPrefix(s string) bool {
	eq := strings.IndexByte(s, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := s[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func isShellWrapper(prog string) bool {
	switch prog {
	case "sh", "bash", "zsh", "dash", "ksh", "fish":
		return true
	}
	return false
}

// Known leading options of POSIX/Bash/Zsh/Dash/Ksh/Fish shells.
// Short flags may appear with '-' or '+' (only '-c' enables command mode);
// -o/+o and -O/+O take a single option-name value.
const shellShortNoArg = "abBCdefhHiklmnpPrstuvxETLN"

var (
	shellLongNoArg = strSet(
		"debugger", "dump-po-strings", "dump-strings", "interactive", "login",
		"no-config", "noediting", "noprofile", "norc", "posix", "pretty-print",
		"private", "restricted", "verbose",
	)
	shellLongArg = strSet("init-file", "rcfile")
)

// shellDashCPayload parses a shell's leading options (combined short clusters
// containing c, -o/+o and -O/+O with a value, known long options, and --) and
// returns the command-string word if -c (or --command) was given; the caller
// checks whether that word is literal.
// No -c (script/stdin mode), unknown options, or opaque options before -c
// return false.
func shellDashCPayload(args []Word) (Word, bool) {
	hasC := false
	i := 0
	for i < len(args) {
		if !args[i].Literal {
			// After -c, the first word that is not a known option is the payload.
			return args[i], hasC
		}
		tok := args[i].Value
		if tok == "--" || tok == "-" {
			i++
			break
		}
		if !strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "+") {
			break
		}
		if strings.HasPrefix(tok, "--") {
			name := tok[2:]
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				flagName, val := name[:eq], name[eq+1:]
				if flagName == "command" {
					return Word{Value: val, Literal: true}, true
				}
				if shellLongArg[flagName] {
					i++
					continue
				}
				return Word{}, false
			}
			if name == "command" {
				if i+1 >= len(args) {
					return Word{}, false
				}
				return args[i+1], true
			}
			if shellLongNoArg[name] {
				i++
				continue
			}
			if shellLongArg[name] {
				if i+1 >= len(args) {
					return Word{}, false
				}
				i += 2
				continue
			}
			return Word{}, false
		}

		// Short option or combined short-option cluster starting with '-' or '+'.
		sign := tok[0]
		flags := tok[1:]
		if flags == "" {
			break
		}
		consumedNext := false
		for j := 0; j < len(flags); j++ {
			ch := flags[j]
			switch {
			case ch == 'c' && sign == '-':
				hasC = true
			case ch == 'o' || ch == 'O':
				if j+1 < len(flags) {
					j = len(flags)
				} else {
					if i+1 >= len(args) {
						return Word{}, false
					}
					consumedNext = true
				}
			case strings.IndexByte(shellShortNoArg, ch) >= 0:
				continue
			default:
				return Word{}, false
			}
		}
		if consumedNext {
			i += 2
		} else {
			i++
		}
	}
	if !hasC || i >= len(args) {
		return Word{}, false
	}
	return args[i], true
}

// evalPayload joins eval's (or ssh's remote command) arguments with spaces for
// re-parsing as Bash.
// A leading "--" is stripped. Opaque arguments are substituted with an
// unexpanded placeholder ($__opaque) so they never shift a later literal word
// into command position, while trailing opaque args still let a leading literal
// command match. opaque is true when any argument had a runtime expansion; ok
// is false when there is no literal argument to walk.
func evalPayload(args []Word) (payload string, opaque, ok bool) {
	if len(args) > 0 && args[0].Literal && args[0].Value == "--" {
		args = args[1:]
	}
	parts := make([]string, 0, len(args))
	hasLiteral := false
	for _, a := range args {
		if a.Literal {
			parts = append(parts, a.Value)
			hasLiteral = true
		} else {
			parts = append(parts, "$__opaque")
			opaque = true
		}
	}
	return strings.Join(parts, " "), opaque, hasLiteral
}

// env handles env's options (including -S/--split-string, whose value is
// re-parsed as a Bash line at depth+1), NAME=VALUE assignments, and any
// trailing wrapped command. Unknown options are over-approximated (tried as
// 0-arg and, when applicable, 1-arg) up to argvMaxWrapperCandidates.
func (w *walker) env(args []Word, depth int, follow func() bool) bool {
	spec := wrapperSpecs["env"]
	checkSplitString := func(val string) bool {
		if strings.TrimSpace(val) == "" {
			return false
		}
		// If the split-string payload starts with env options (e.g. -i or -u),
		// also evaluate it as an env invocation.
		if strings.HasPrefix(strings.TrimSpace(val), "-") {
			return w.nested(depth, follow, val, "env "+val)
		}
		return w.nested(depth, follow, val)
	}
	checkSplitWord := func(word Word) bool {
		if !word.Literal {
			w.v.Opaque(opaquePayloadNotLiteral)
			return false
		}
		return checkSplitString(word.Value)
	}

	candidates := 0
	seenIdx := map[int]bool{}
	visited := map[int]bool{} // a walk from the same position finds the same commands
	var walk func(i int) bool
	walk = func(i int) bool {
		if visited[i] {
			return false
		}
		visited[i] = true
		if candidates >= argvMaxWrapperCandidates {
			w.v.Opaque(opaqueWrapperNotFollowed)
			return false
		}
		for i < len(args) {
			if !args[i].Literal {
				if args[i].AssignLike {
					break
				}
				w.v.Opaque(opaqueWrapperNotFollowed)
				return false
			}
			tok := args[i].Value
			if tok == "--" {
				i++
				break
			}
			if tok == "-" {
				i++
				continue
			}
			if !strings.HasPrefix(tok, "-") {
				break
			}
			if strings.HasPrefix(tok, "--") {
				name := tok[2:]
				if eq := strings.IndexByte(name, '='); eq >= 0 {
					flagName, val := name[:eq], name[eq+1:]
					if flagName == "split-string" && checkSplitString(val) {
						return true
					}
					// Known or unknown --flag=val skips one token.
					i++
					continue
				}
				if name == "help" || name == "version" {
					return false
				}
				if name == "split-string" {
					if i+1 >= len(args) {
						return false
					}
					if checkSplitWord(args[i+1]) {
						return true
					}
					i += 2
					continue
				}
				if spec.longNoArg[name] || spec.longOptVal[name] {
					i++
					continue
				}
				if spec.longArg[name] {
					if i+1 >= len(args) {
						return false
					}
					i += 2
					continue
				}
				// Unknown long option without "=": try 0-arg and 1-arg.
				if walk(i + 1) {
					return true
				}
				if i+1 < len(args) && walk(i+2) {
					return true
				}
				return false
			}

			flags := tok[1:]
			consumedNext := false
			unknownOpt := false
			for j := 0; j < len(flags); j++ {
				ch := flags[j]
				switch {
				case ch == 'S':
					if j+1 < len(flags) {
						if checkSplitString(flags[j+1:]) {
							return true
						}
						j = len(flags)
					} else {
						if i+1 >= len(args) {
							return false
						}
						if checkSplitWord(args[i+1]) {
							return true
						}
						consumedNext = true
					}
				case strings.IndexByte(spec.shortNoArg, ch) >= 0:
					continue
				case strings.IndexByte(spec.shortArg, ch) >= 0:
					if j+1 < len(flags) {
						j = len(flags)
					} else {
						if i+1 >= len(args) {
							return false
						}
						consumedNext = true
					}
				default:
					unknownOpt = true
					j = len(flags)
				}
			}
			if unknownOpt {
				if walk(i + 1) {
					return true
				}
				if i+1 < len(args) && walk(i+2) {
					return true
				}
				return false
			}
			if consumedNext {
				i += 2
			} else {
				i++
			}
		}

		for i < len(args) && args[i].AssignLike {
			i++
		}
		if i >= len(args) || seenIdx[i] {
			return false
		}
		seenIdx[i] = true
		candidates++
		return follow() || w.call(args[i:], depth)
	}
	return walk(0)
}

// findExec walks every -exec, -execdir, -ok, and -okdir clause inside a find
// invocation (terminated by literal ";" or "+") and walks each wrapped command.
func (w *walker) findExec(args []Word, depth int) bool {
	for i := 0; i < len(args); i++ {
		if !args[i].Literal {
			continue
		}
		switch args[i].Value {
		case "-exec", "-execdir", "-ok", "-okdir":
			start := i + 1
			end := start
			terminated := false
			for end < len(args) {
				if args[end].Literal && (args[end].Value == ";" || args[end].Value == "+") {
					terminated = true
					break
				}
				end++
			}
			if terminated && end > start {
				if w.call(args[start:end], depth) {
					return true
				}
				i = end
			}
		}
	}
	return false
}

// flock handles both "flock [opts] <file> <cmd...>" and
// "flock [opts] <file> -c <cmd-string>" / "flock [opts] -c <cmd-string> <file>".
func (w *walker) flock(args []Word, depth int, follow func() bool) bool {
	spec := wrapperSpecs["flock"]
	i := 0
	for i < len(args) {
		if !args[i].Literal {
			w.v.Opaque(opaqueWrapperNotFollowed)
			return false
		}
		tok := args[i].Value
		if tok == "--" {
			i++
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			break
		}
		if strings.HasPrefix(tok, "--") {
			name := tok[2:]
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				flagName, val := name[:eq], name[eq+1:]
				if flagName == "command" {
					if w.nested(depth, follow, val) {
						return true
					}
					i++
					continue
				}
				if spec.longArg[flagName] {
					i++
					continue
				}
				return false
			}
			if name == "command" {
				if i+1 >= len(args) {
					return false
				}
				if w.payloadWord(args[i+1], depth, follow) {
					return true
				}
				i += 2
				continue
			}
			if spec.longNoArg[name] {
				i++
				continue
			}
			if spec.longArg[name] {
				if i+1 >= len(args) {
					return false
				}
				i += 2
				continue
			}
			return false
		}

		flags := tok[1:]
		consumedNext := false
		for j := 0; j < len(flags); j++ {
			ch := flags[j]
			switch {
			case ch == 'c':
				if j+1 < len(flags) {
					if w.nested(depth, follow, flags[j+1:]) {
						return true
					}
					j = len(flags)
				} else {
					if i+1 >= len(args) {
						return false
					}
					if w.payloadWord(args[i+1], depth, follow) {
						return true
					}
					consumedNext = true
				}
			case strings.IndexByte(spec.shortNoArg, ch) >= 0:
				continue
			case strings.IndexByte(spec.shortArg, ch) >= 0:
				if j+1 < len(flags) {
					j = len(flags)
				} else {
					if i+1 >= len(args) {
						return false
					}
					consumedNext = true
				}
			default:
				return false
			}
		}
		if consumedNext {
			i += 2
		} else {
			i++
		}
	}

	// Skip positional <lockfile>.
	if i >= len(args) {
		return false
	}
	i++
	if i >= len(args) {
		return false
	}
	// Handle "flock <file> -c <cmd-string>" / "flock <file> --command <cmd-string>".
	if args[i].Literal {
		tok := args[i].Value
		if tok == "-c" || tok == "--command" {
			return i+1 < len(args) && w.payloadWord(args[i+1], depth, follow)
		}
		if strings.HasPrefix(tok, "--command=") {
			return w.nested(depth, follow, strings.TrimPrefix(tok, "--command="))
		}
		if strings.HasPrefix(tok, "-c") && len(tok) > 2 {
			return w.nested(depth, follow, tok[2:])
		}
	}
	return follow() || w.call(args[i:], depth)
}

// parallel strips parallel's leading options, stops before GNU parallel's
// input separators (:::, :::+, ::::, ::::+), and walks the wrapped command
// (including single-string shell commands like
// "parallel 'nmap -p 80 {}' ::: target").
//
// When no command precedes ":::", GNU parallel executes each argument after
// ":::" as a command line, so each literal argument up to the next separator
// is parsed as a Bash line at depth+1.
//
// Note: "parallel -a FILE" / "--arg-file FILE" and "parallel :::: FILE" read
// command lines from a file that the walker does not read.
func (w *walker) parallel(args []Word, depth int, follow func() bool) bool {
	isParallelSep := func(word Word) bool {
		return word.Literal && (word.Value == ":::" || word.Value == ":::+" || word.Value == "::::" || word.Value == "::::+")
	}
	cands, opaque := stripOneWrapperCandidates("parallel", args)
	if opaque {
		w.v.Opaque(opaqueWrapperNotFollowed)
	}
	for _, cand := range cands {
		end := len(cand)
		for idx, word := range cand {
			if isParallelSep(word) {
				end = idx
				break
			}
		}
		cmd := cand[:end]
		if len(cmd) == 0 {
			// No command before separator: for ":::" each following literal
			// argument (until any subsequent separator) runs as a command line.
			// For ":::+", "::::", and "::::+", do not guess.
			if end < len(cand) && cand[end].Literal && cand[end].Value == ":::" {
				for _, arg := range cand[end+1:] {
					if isParallelSep(arg) {
						break
					}
					if w.payloadWord(arg, depth, follow) {
						return true
					}
				}
			}
			continue
		}
		if follow() || w.call(cmd, depth) {
			return true
		}
		if len(cmd) == 1 && w.payloadWord(cmd[0], depth, follow) {
			return true
		}
		// Without -q, parallel joins the words for the shell, as watch does.
		opts := call{args: args[:len(args)-len(cand)]}
		if len(cmd) > 1 && !opts.has("--quote") && !opts.shortFlag("q", wrapperSpecs["parallel"].shortArg) && hasShellSyntax(cmd) {
			w.v.Opaque(opaquePayloadNotLiteral)
		}
	}
	return false
}

// hasShellSyntax reports whether a literal word holds a character the shell
// reads as syntax, so that joining the words for sh -c runs more than the argv.
func hasShellSyntax(words []Word) bool {
	return slices.ContainsFunc(words, func(w Word) bool { return strings.ContainsAny(w.Value, ";&|<>`$()\n") })
}

// wrapperSpec describes the leading-option layout for a known wrapper program.
// Explicit non-executing modes (stopShort / stopLong, plus --help / --version)
// skip unwrapping. Unknown options on a known wrapper are over-approximated
// (trying both 0-arg and 1-arg interpretations, capped by
// argvMaxWrapperCandidates) rather than returning no match.
type wrapperSpec struct {
	shortNoArg   string          // short flags that take no argument
	shortArg     string          // short flags that take one argument (attached or next token)
	shortOptAtt  string          // short flags that accept only an optional attached argument (never next token)
	shortOptAmb  string          // short flags with optional attached OR separate next-token value (try both)
	stopShort    string          // short flags indicating a non-executing mode (skip unwrapping)
	longNoArg    map[string]bool // --flag (no value)
	longArg      map[string]bool // --flag VAL or --flag=VAL
	longOptVal   map[string]bool // --flag or --flag=VAL (never consumes next token)
	stopLong     map[string]bool // --flag indicating a non-executing mode (skip unwrapping)
	allowBareMin bool            // treat bare "-" as a no-arg option
	allowNumFlag bool            // treat -<digits> as a no-arg option (nice -10)
	skipAssigns  bool            // skip NAME=VALUE tokens after options (env, sudo)
	posBeforeCmd int             // required positional arguments before the wrapped command
}

func strSet(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

var wrapperSpecs = map[string]wrapperSpec{
	"env": {
		shortNoArg:   "i0v",
		shortArg:     "uCa",
		longNoArg:    strSet("ignore-environment", "null", "debug"),
		longArg:      strSet("unset", "chdir", "argv0"),
		longOptVal:   strSet("block-signal", "default-signal", "ignore-signal"),
		allowBareMin: true,
		skipAssigns:  true,
	},
	"command": {
		shortNoArg: "p",
		stopShort:  "vV",
	},
	"builtin": {},
	"exec": {
		shortNoArg: "cl",
		shortArg:   "a",
	},
	"nohup": {},
	"setsid": {
		shortNoArg: "cfw",
		longNoArg:  strSet("ctty", "fork", "wait"),
	},
	"stdbuf": {
		shortArg: "ioe",
		longArg:  strSet("input", "output", "error"),
	},
	"nice": {
		shortArg:     "n",
		longArg:      strSet("adjustment"),
		allowNumFlag: true,
	},
	"ionice": {
		shortNoArg: "t",
		shortArg:   "cn",
		stopShort:  "pPu",
		longNoArg:  strSet("ignore"),
		longArg:    strSet("class", "classdata"),
		stopLong:   strSet("pid", "pgid", "uid"),
	},
	"timeout": {
		shortNoArg:   "fpv",
		shortArg:     "ks",
		longNoArg:    strSet("foreground", "preserve-status", "verbose"),
		longArg:      strSet("kill-after", "signal"),
		posBeforeCmd: 1, // DURATION
	},
	"taskset": {
		shortNoArg:   "ca",
		stopShort:    "p",
		longNoArg:    strSet("cpu-list", "all-tasks"),
		stopLong:     strSet("pid"),
		posBeforeCmd: 1, // MASK / CPU-LIST
	},
	"chrt": {
		shortNoArg:   "abdforiRv",
		shortArg:     "TPD",
		stopShort:    "pm",
		longNoArg:    strSet("all-tasks", "batch", "deadline", "fifo", "idle", "other", "rr", "reset-on-fork", "verbose"),
		longArg:      strSet("sched-runtime", "sched-period", "sched-deadline"),
		stopLong:     strSet("pid", "max"),
		posBeforeCmd: 1, // PRIORITY
	},
	"sudo": {
		shortNoArg:  "AbBEHikKnPsSv",
		shortArg:    "CDghprRtTuU",
		stopShort:   "elV",
		longNoArg:   strSet("askpass", "background", "bell", "set-home", "login", "reset-timestamp", "remove-timestamp", "non-interactive", "preserve-groups", "shell", "stdin", "validate"),
		longArg:     strSet("close-from", "chdir", "group", "host", "prompt", "role", "chroot", "type", "command-timeout", "user", "other-user"),
		longOptVal:  strSet("preserve-env"),
		stopLong:    strSet("edit", "list"),
		skipAssigns: true,
	},
	"doas": {
		shortNoArg: "Lns",
		shortArg:   "au",
		stopShort:  "C",
	},
	"watch": {
		shortNoArg:  "bcCegprtwx",
		shortArg:    "nq",
		shortOptAmb: "d",
		longNoArg:   strSet("beep", "color", "no-color", "errexit", "chgexit", "precise", "no-rerun", "no-title", "no-wrap", "exec"),
		longArg:     strSet("interval", "equexit"),
		longOptVal:  strSet("differences"),
	},
	"flock": {
		shortNoArg:   "sxeunFo",
		shortArg:     "wE",
		longNoArg:    strSet("shared", "exclusive", "unlock", "nb", "nonblock", "no-fork", "close", "verbose"),
		longArg:      strSet("timeout", "wait", "conflict-exit-code"),
		posBeforeCmd: 1, // LOCKFILE
	},
	"strace": {
		shortNoArg: "cCdfFikqrtTvwxyYzZ",
		shortArg:   "abeEIoOpPsSuUX",
		longNoArg:  strSet("summary-only", "summary", "debug", "follow-forks", "instruction-pointer", "stack-traces", "quiet", "relative-timestamps", "absolute-timestamps", "syscall-times", "no-abbrev", "summary-wall-clock", "hex", "decode-fds", "decode-pids", "successful-only", "failed-only"),
		longArg:    strSet("columns", "detach-on", "trace", "env", "interruptible", "output", "output-separately", "attach", "trace-path", "string-limit", "summary-sort-by", "user", "signal", "status", "inject", "fault", "raw", "read", "write", "abbrev", "verbose", "silence", "strings-in-hex", "const-print-style"),
	},
	"ltrace": {
		shortNoArg: "bcCfiLrStT",
		shortArg:   "aADeFlnopsuwx",
		longNoArg:  strSet("no-signals", "demangle", "syscalls"),
		longArg:    strSet("align", "arraylen", "config", "debug", "library", "indent", "output", "attach", "strsize", "username", "where"),
	},
	"xargs": {
		shortNoArg:  "0oprtx",
		shortArg:    "adEILnPsR",
		shortOptAtt: "ei",
		shortOptAmb: "l",
		longNoArg:   strSet("null", "open-tty", "interactive", "no-run-if-empty", "verbose", "exit", "show-limits"),
		longArg:     strSet("arg-file", "delimiter", "eof", "replace", "max-lines", "max-args", "max-procs", "max-chars", "process-slot-var"),
	},
	"sshpass": {
		shortNoArg:  "v",
		shortArg:    "dfPp",
		shortOptAtt: "e", // -e or -eNAME: the password is in an environment variable
		stopShort:   "hV",
	},
	"proxychains":  {shortNoArg: "q", shortArg: "f"},
	"proxychains4": {shortNoArg: "q", shortArg: "f"},
	"torsocks": {
		shortNoArg: "di",
		shortArg:   "aPpu",
		longNoArg:  strSet("debug", "isolate"),
		longArg:    strSet("address", "port", "user", "pass"),
	},
	"busybox": {
		stopLong: strSet("list", "list-full", "list-modules", "install"),
	},
	"runuser": {
		shortNoArg: "lmpPf",
		shortArg:   "ugGsw",
		longNoArg:  strSet("login", "preserve-environment", "pty", "fast"),
		longArg:    strSet("user", "group", "supp-group", "shell", "whitelist-environment"),
	},
	"chroot": {
		longNoArg:    strSet("skip-chdir"),
		longArg:      strSet("userspec", "groups"),
		posBeforeCmd: 1, // NEWROOT
	},
	"parallel": {
		shortNoArg: "0kmquvXi",
		shortArg:   "jnNPILSadEC",
		longNoArg:  strSet("null", "keep-order", "quote", "ungroup", "verbose", "bar", "eta", "progress", "no-notice", "will-cite", "plain", "pipe", "pipepart", "line-buffer", "group", "dry-run", "shuf", "link", "xargs"),
		longArg:    strSet("jobs", "max-args", "max-procs", "max-lines", "sshlogin", "sshloginfile", "basefile", "transferfile", "total-jobs", "block", "recstart", "recend", "compress-program", "use-compress-program", "nice", "sshdelay", "arg-file", "delimiter", "colsep", "tagstring", "timeout", "delay", "retries", "results", "joblog", "workdir", "wd", "env", "halt", "memfree", "load"),
		longOptVal: strSet("tag"),
	},
}

// stripOneWrapperCandidates returns the possible wrapped-command slices after
// stripping prog's options, assignments, and required positional arguments.
// For unambiguous known options it returns one slice; for optional-argument
// flags (such as xargs -l) or unknown options on a known wrapper it tries both
// 0-arg and 1-arg interpretations up to argvMaxWrapperCandidates. opaque is true
// when a non-literal word or that cap cut a branch short.
func stripOneWrapperCandidates(prog string, args []Word) (out [][]Word, opaque bool) {
	spec, ok := wrapperSpecs[prog]
	if !ok {
		return nil, false
	}
	seenIdx := map[int]bool{}
	visited := map[int]bool{} // a walk from the same position finds the same commands
	var walk func(i int)
	walk = func(i int) {
		if visited[i] {
			return
		}
		visited[i] = true
		if len(out) >= argvMaxWrapperCandidates {
			opaque = true
			return
		}
		for i < len(args) {
			if !args[i].Literal {
				if spec.skipAssigns && args[i].AssignLike {
					break
				}
				opaque = true
				return
			}
			tok := args[i].Value
			if tok == "--" {
				i++
				break
			}
			if tok == "-" {
				if spec.allowBareMin {
					i++
					continue
				}
				break
			}
			if !strings.HasPrefix(tok, "-") {
				break
			}
			if strings.HasPrefix(tok, "--") {
				name := tok[2:]
				if eq := strings.IndexByte(name, '='); eq >= 0 {
					flagName := name[:eq]
					if spec.stopLong[flagName] {
						return
					}
					// Known or unknown --flag=val consumes one token.
					i++
					continue
				}
				if name == "help" || name == "version" || spec.stopLong[name] {
					return
				}
				if spec.longNoArg[name] || spec.longOptVal[name] {
					i++
					continue
				}
				if spec.longArg[name] {
					if i+1 >= len(args) {
						return
					}
					i += 2
					continue
				}
				// Unknown long option without "=": try both 0-arg and 1-arg.
				walk(i + 1)
				if i+1 < len(args) {
					walk(i + 2)
				}
				return
			}

			flags := tok[1:]
			if spec.allowNumFlag && isAllDigits(flags) {
				i++
				continue
			}
			consumedNext := false
			ambiguousNext := false
			unknownNext := false
			for j := 0; j < len(flags); j++ {
				ch := flags[j]
				switch {
				case strings.IndexByte(spec.stopShort, ch) >= 0:
					return
				case strings.IndexByte(spec.shortNoArg, ch) >= 0:
					continue
				case strings.IndexByte(spec.shortOptAtt, ch) >= 0:
					j = len(flags)
				case strings.IndexByte(spec.shortOptAmb, ch) >= 0:
					if j+1 < len(flags) {
						// Attached value (e.g. -l5) consumes the rest of this token.
						j = len(flags)
					} else {
						// Bare flag: try treating as no-arg AND (if a next token
						// could be its optional argument) consuming the next token.
						ambiguousNext = true
					}
				case strings.IndexByte(spec.shortArg, ch) >= 0:
					if j+1 < len(flags) {
						j = len(flags)
					} else {
						if i+1 >= len(args) {
							return
						}
						consumedNext = true
					}
				default:
					// Unknown short flag on a known wrapper: try both 0-arg and 1-arg.
					unknownNext = true
					j = len(flags)
				}
			}
			if unknownNext {
				walk(i + 1)
				if i+1 < len(args) {
					walk(i + 2)
				}
				return
			}
			if ambiguousNext && !consumedNext {
				// Interpretation 1: no-arg.
				walk(i + 1)
				// Interpretation 2: consumes next token as optional value
				// (e.g. xargs -l 5 nmap, watch -d permanent nmap).
				if i+1 < len(args) && optAmbMayConsume(prog, args[i+1]) {
					walk(i + 2)
				}
				return
			}
			if consumedNext {
				i += 2
			} else {
				i++
			}
		}

		if spec.skipAssigns {
			for i < len(args) && args[i].AssignLike {
				i++
			}
		}
		if spec.posBeforeCmd > 0 {
			if i+spec.posBeforeCmd > len(args) {
				return
			}
			i += spec.posBeforeCmd
		}
		if i >= len(args) || seenIdx[i] {
			return
		}
		seenIdx[i] = true
		out = append(out, args[i:])
	}
	walk(0)
	return out, opaque
}

func optAmbMayConsume(prog string, next Word) bool {
	if !next.Literal {
		return true
	}
	switch prog {
	case "xargs":
		return isAllDigits(next.Value)
	case "watch":
		return next.Value == "permanent" || next.Value == "cumulative"
	default:
		return !strings.HasPrefix(next.Value, "-")
	}
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
