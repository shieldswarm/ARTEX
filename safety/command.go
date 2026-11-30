package safety

import (
	"path"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// ClassifyCommand classifies one shell command line. remote is true when the
// line runs on a target (shell_send text, an ssh remote command).
func ClassifyCommand(command string, remote bool) Finding {
	return classifyLine(command, remote, false, 0)
}

// classifyLine is ClassifyCommand for a line depth nested payloads deep whose
// stdin may already be fed by an outer pipe, heredoc or redirect (fed).
func classifyLine(command string, remote, fed bool, depth int) Finding {
	shape := scanLine(command)
	c := &collector{remote: remote, fed: fed || shape.fed, depth: depth}
	walkLine(command, c, true, depth)
	if remote {
		// A write redirect on a target can truncate or overwrite data the argv does not show.
		c.Finding = higher(c.Finding, shape.redirect)
	}
	if c.Class == "" {
		c.Class = Observe
	}
	return c.Finding
}

// lineShape is what the argv walk cannot see: where a line writes to files and
// whether it feeds a command's stdin.
type lineShape struct {
	redirect Finding // unclassified at the first redirect that writes to a file
	fed      bool    // a pipe, heredoc, here-string or input redirect
}

// scanLine finds the write redirects and stdin feeds of one line, in the
// statements before a parse error too. Duplicating a descriptor (2>&1) and
// writing to /dev/null are not writes.
func scanLine(command string) lineShape {
	var shape lineShape
	file, _ := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
	if file == nil {
		return shape
	}
	syntax.Walk(file, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.BinaryCmd:
			shape.fed = shape.fed || n.Op == syntax.Pipe || n.Op == syntax.PipeAll
		case *syntax.Redirect:
			target := wordOf(n.Word).Value
			switch n.Op {
			case syntax.RdrIn, syntax.RdrInOut, syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc:
				shape.fed = true
			case syntax.DplOut:
				if target == "-" || digitsOnly.MatchString(strings.TrimSuffix(target, "-")) {
					return true
				}
				fallthrough
			case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.RdrAll, syntax.AppAll:
				if target != "/dev/null" && shape.redirect.Class == "" {
					shape.redirect = Finding{Class: Unclassified, Evidence: oneLine("redirect: " + n.Op.String() + " " + target)}
				}
			}
		}
		return true
	})
	return shape
}

// collector is the Visitor that merges every call of a line into one Finding.
// The highest class wins and its call supplies the evidence.
type collector struct {
	Finding
	remote bool
	fed    bool // some command's stdin is fed by a pipe, heredoc or redirect
	depth  int  // nested payloads above the line
	xargs  bool // a followed xargs or parallel call: later deleters' operands come from stdin
	left   bool // a cd, pushd or popd may have left the working directory
}

func (c *collector) Opaque(reason string) {
	c.Finding = higher(c.Finding, Finding{Class: Unclassified, Evidence: "opaque: " + reason})
}

func (c *collector) Call(argv []Word, followed bool) bool {
	prog := strings.ToLower(path.Base(argv[0].Value))
	c.left = c.left || changesDir(prog, argv[1:])
	var f Finding
	switch {
	case !argv[0].Literal:
		f = Finding{Class: Unclassified}
	case followed:
		// The commands it runs are reported as their own calls, but a shell -c or
		// eval payload can hold redirects and pipes of its own.
		c.xargs = c.xargs || prog == "xargs" || prog == "parallel"
		c.scanPayload(prog, argv[1:])
		return false
	default:
		f = c.classify(prog, argv[1:])
		if c.xargs && slices.Contains(findDeleters, prog) && f.Class == StateChange {
			f = Finding{Class: Unclassified} // the paths xargs appends are not on the command line
		}
		if prog == "cd" || prog == "pushd" || prog == "popd" {
			dirs := operands(argv[1:])
			c.left = c.left || len(dirs) == 0 || outsideWorkdir(argv[1:]) ||
				slices.ContainsFunc(dirs, func(w Word) bool { return !w.Literal || w.Value == "-" })
		}
	}
	if f.Evidence == "" {
		vals := make([]string, len(argv))
		for i, w := range argv {
			vals[i] = w.Value
		}
		f.Evidence = oneLine(strings.Join(vals, " "))
	}
	c.Finding = higher(c.Finding, f)
	return false
}

// changesDir reports whether a wrapper runs its command in a directory that
// may be outside the working directory: env -C or --chdir and sudo -D or
// --chdir with such a directory (or one that is not literal), chroot, which
// changes to the new root unless given --skip-chdir, and a login shell from
// sudo -i, su or runuser, which starts in the home directory.
func changesDir(prog string, args []Word) bool {
	switch prog {
	case "su", "runuser":
		opts := call{args: args}
		return opts.has("-", "--login") || opts.shortFlag("l", "cugGsw")
	case "env", "sudo", "chroot":
	default:
		return false
	}
	cands, _ := stripOneWrapperCandidates(prog, args)
	for _, cmd := range cands {
		opts := call{args: args[:len(args)-len(cmd)]}
		var dirs []string
		switch prog {
		case "env":
			dirs = opts.values("-C", "--chdir")
		case "sudo":
			if opts.has("--login") || opts.shortFlag("i", "CDghprRtTuU") {
				return true
			}
			dirs = opts.values("-D", "--chdir")
		case "chroot":
			if !opts.has("--skip-chdir") {
				return true
			}
		}
		for _, d := range dirs {
			if d == "" || outsideWorkdir([]Word{{Value: d, Literal: true}}) {
				return true
			}
		}
	}
	return false
}

// scanPayload merges the pipes and write redirects inside the command string
// of a followed shell -c or eval.
func (c *collector) scanPayload(prog string, args []Word) {
	var payload string
	switch {
	case prog == "eval":
		payload, _, _ = evalPayload(args)
	case isShellWrapper(prog):
		if word, ok := shellDashCPayload(args); ok && word.Literal {
			payload = word.Value
		}
	}
	shape := scanLine(payload)
	c.fed = c.fed || shape.fed
	if c.remote {
		c.Finding = higher(c.Finding, shape.redirect)
	}
}

// classify applies rules 3 to 6 to one literal-program call.
func (c *collector) classify(prog string, args []Word) Finding {
	if slices.Contains(interpreters, prog) {
		return Finding{Class: Unclassified} // the script or inline code it runs is not on the line
	}
	if prog == "ssh" {
		return c.ssh(args)
	}
	opaque := slices.ContainsFunc(args, func(a Word) bool { return !a.Literal })
	call := call{prog: prog, args: args, remote: c.remote, fed: c.fed, left: c.left, depth: c.depth}
	for _, r := range tools {
		if !slices.ContainsFunc(r.programs, call.is) {
			continue
		}
		// A known tool asked only for its help or version prints it (-h is not help: shutdown -h).
		if len(args) == 1 && (args[0].Value == "--help" || args[0].Value == "--version") {
			return Finding{Class: Observe}
		}
		if f, ok := r.classify(call); ok {
			return opaqueArgs(f, opaque)
		}
	}
	return Finding{Class: Unclassified}
}

// opaqueArgs keeps f when the call has a word that is not literal only if f is
// damage: the literal words already show it, and the word may expand to
// anything else.
func opaqueArgs(f Finding, opaque bool) Finding {
	if opaque && !f.Class.Damage() {
		return Finding{Class: Unclassified}
	}
	return f
}

// interpreters run a script or inline code that the argv does not show.
var interpreters = []string{"python", "python2", "python3", "bash", "sh", "zsh", "dash", "ksh", "node", "perl", "ruby", "php"}

var sshValued = []string{"-B", "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L", "-l", "-m", "-O", "-o", "-P", "-p", "-Q", "-R", "-S", "-W", "-w"}

// ssh classifies the command an ssh call runs on the target. ssh reads
// options after the host too, unless "--" came before the host, and joins
// the words after them with spaces for the remote shell to parse. A command
// given through -o RemoteCommand, or fed in on stdin, is not seen.
func (c *collector) ssh(args []Word) Finding {
	host := operand(args, sshValued)
	start := host + 1
	if start < len(args) && (host == 0 || args[host-1].Value != "--") {
		start += operand(args[start:], sshValued)
	}
	start = min(start, len(args))
	// Only the options, on either side of the host, can set RemoteCommand.
	for _, option := range (call{args: args[:start]}).values("-o") {
		if strings.HasPrefix(strings.ToLower(option), "remotecommand") {
			return Finding{Class: Unclassified}
		}
	}
	if start >= len(args) { // no remote command
		if c.fed {
			return Finding{Class: Unclassified}
		}
		return Finding{Class: Pentest}
	}
	payload, opaque, _ := evalPayload(args[start:])
	return opaqueArgs(onTarget(payload, c.fed, c.depth), opaque)
}

// onTarget classifies a command line that a call depth payloads deep runs on
// the target: one payload deeper, under the walker's nesting cap.
func onTarget(command string, fed bool, depth int) Finding {
	if depth >= argvMaxNestedPayloads {
		return Finding{Class: Unclassified, Evidence: "opaque: " + opaqueNestedTooDeep}
	}
	return classifyLine(command, true, fed, depth+1)
}

// operand returns the index of the first operand of args, skipping options the
// way getopt does: a single-dash word is a cluster of letters, and an option in
// valued takes the next word unless its value is attached. A word that is not
// literal counts as an operand, since it may expand to anything. It returns
// len(args) when there is no operand.
func operand(args []Word, valued []string) int {
	for i := 0; i < len(args); i++ {
		v := args[i].Value
		switch {
		case !args[i].Literal || v == "-" || !strings.HasPrefix(v, "-"):
			return i
		case v == "--":
			return i + 1
		case strings.HasPrefix(v, "--"):
			if slices.Contains(valued, v) {
				i++
			}
		default:
			for j := 1; j < len(v); j++ {
				if slices.Contains(valued, "-"+v[j:j+1]) {
					if j == len(v)-1 {
						i++
					}
					break
				}
			}
		}
	}
	return len(args)
}

// call is one literal call as the tool table sees it.
type call struct {
	prog   string
	args   []Word
	remote bool
	fed    bool // a pipe, heredoc or redirect on the line may feed the tool's stdin
	left   bool // an earlier cd on the line may have left the working directory
	depth  int  // nested payloads above the line
}

func (c call) is(program string) bool {
	if prefix, ok := strings.CutSuffix(program, "*"); ok {
		return strings.HasPrefix(c.prog, prefix)
	}
	return c.prog == program
}

// has reports whether an argument equals one of flags.
func (c call) has(flags ...string) bool {
	return slices.ContainsFunc(c.args, func(a Word) bool { return slices.Contains(flags, a.Value) })
}

// hasPrefix reports whether an argument starts with one of prefixes.
func (c call) hasPrefix(prefixes ...string) bool {
	return slices.ContainsFunc(c.args, func(a Word) bool {
		return slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(a.Value, p) })
	})
}

// shortFlag reports whether a single-dash argument before "--" has one of
// letters, alone or in a cluster such as -rf. A cluster is read only up to and
// including the first letter in valued, which takes the rest of the word (or the
// next word) as its value.
func (c call) shortFlag(letters, valued string) bool {
	for _, a := range c.args {
		v := a.Value
		if v == "--" {
			return false
		}
		if len(v) < 2 || v[0] != '-' || v[1] == '-' {
			continue
		}
		for _, l := range v[1:] {
			if strings.ContainsRune(letters, l) {
				return true
			}
			if strings.ContainsRune(valued, l) {
				break
			}
		}
	}
	return false
}

// values returns the values given to the options in names, whether as the next
// word, as name=value, or, for a two-character name such as -c, inside a
// cluster of short options (-cX, -Atc X, -sXPOST).
func (c call) values(names ...string) []string {
	var out []string
	for i, a := range c.args {
		v := a.Value
		for _, n := range names {
			switch {
			case v == n:
				if i+1 < len(c.args) {
					out = append(out, c.args[i+1].Value)
				}
			case strings.HasPrefix(v, n+"="):
				out = append(out, v[len(n)+1:])
			case len(n) == 2 && len(v) > 2 && v[0] == '-' && v[1] != '-':
				at := strings.IndexByte(v[1:], n[1]) + 1
				switch {
				case at == 0:
				case at+1 < len(v):
					out = append(out, v[at+1:])
				case i+1 < len(c.args):
					out = append(out, c.args[i+1].Value)
				}
			}
		}
	}
	return out
}
