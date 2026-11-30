package safety

import (
	"cmp"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// A row classifies the calls of its programs; a trailing * in a program name
// matches any name with that prefix. The first row that matches a call decides
// it, and a row that reports ok == false does not match it. A finding without
// evidence takes the call's argv as evidence. A program no row matches is
// unclassified. Adding a tool is one row here plus one line in
// testdata/corpus.json.
type row struct {
	programs []string
	classify func(call) (Finding, bool)
}

func found(class Class) (Finding, bool) { return Finding{Class: class}, true }

func always(class Class) func(call) (Finding, bool) {
	return func(call) (Finding, bool) { return found(class) }
}

// byLocation classifies a call by whether it runs locally or on a target.
func byLocation(local, remote Class) func(call) (Finding, bool) {
	return func(c call) (Finding, bool) {
		if c.remote {
			return found(remote)
		}
		return found(local)
	}
}

// systemctlValued are systemctl's options that take a value.
var systemctlValued = []string{"-H", "--host", "-M", "--machine", "-t", "--type", "-p", "--property", "-s", "--signal",
	"--state", "-n", "--lines", "-o", "--output", "--root"}

// clockOperand is a date operand that sets the clock.
var clockOperand = regexp.MustCompile(`^[0-9]{4,12}(\.[0-9]{2})?$`)

// Short options that take a value, for reading option clusters: the iptables
// commands (which take a chain) and options, and curl's options.
const (
	iptablesValued = "ACDRINEPFLSXZtpsdjgiomcwW"
	curlValued     = "AbcCDeEHKmoPQrtuUwxXyYz"
)

var tools = []row{
	{[]string{"rm"}, func(c call) (Finding, bool) {
		switch {
		case c.remote || outsideWorkdir(c.args) || c.left && len(operands(c.args)) > 0:
			return found(DataLoss)
		case len(operands(c.args)) == 0 || c.has("{}"): // the paths come from stdin or find -exec: not known
			return found(Unclassified)
		}
		return found(StateChange)
	}},
	{[]string{"shred", "wipe", "wipefs", "mkswap", "mkfs*"}, always(DataLoss)},
	{[]string{"dd"}, func(c call) (Finding, bool) {
		dev := false
		for _, a := range c.args {
			if out, ok := strings.CutPrefix(a.Value, "of="); ok && strings.HasPrefix(path.Clean(out), "/dev/") {
				if !harmlessDevice(path.Clean(out)) {
					return found(DataLoss)
				}
				dev = true
			}
		}
		if dev {
			return found(StateChange)
		}
		return Finding{}, false
	}},
	{[]string{"truncate"}, func(c call) (Finding, bool) {
		// The values of -s and -r are a size and a file that is only read.
		var targets []Word
		for i := 0; i < len(c.args); i++ {
			if c.args[i].Value == "--" {
				targets = append(targets, c.args[i:]...)
				break
			}
			targets = append(targets, c.args[i])
			if slices.Contains([]string{"-s", "--size", "-r", "--reference"}, c.args[i].Value) {
				i++
			}
		}
		if c.remote || outsideWorkdir(targets) || c.left && len(operands(targets)) > 0 {
			return found(DataLoss)
		}
		return found(StateChange)
	}},
	{[]string{"find"}, func(c call) (Finding, bool) {
		switch {
		case !findDeletes(c.args):
			return Finding{}, false
		case c.remote || c.left || outsideWorkdir(findStartPaths(c.args)): // with no start path, find reads "."
			return found(DataLoss)
		case c.has("-files0-from"): // the start paths are read from a file
			return found(Unclassified)
		}
		return found(StateChange)
	}},
	{[]string{"redis-cli"}, redisCLI},
	{[]string{"psql"}, sqlClient([]string{"-c", "--command"}, []string{"-f", "--file"})},
	{[]string{"mysql", "mariadb"}, sqlClient([]string{"-e", "--execute"}, nil)},
	{[]string{"sqlcmd"}, sqlClient([]string{"-Q", "-q", "--query", "--initial-query"}, []string{"-i"})},
	{[]string{"mongosh", "mongo"}, func(c call) (Finding, bool) {
		var best Finding
		evals := c.values("--eval")
		for _, js := range evals {
			for _, drop := range []string{"dropDatabase(", ".drop(", ".deleteMany(", ".remove("} {
				if strings.Contains(js, drop) {
					best = higher(best, Finding{Class: DataLoss})
				}
			}
		}
		file := len(c.values("-f", "--file")) > 0 || slices.ContainsFunc(c.args, func(a Word) bool { return strings.HasSuffix(a.Value, ".js") })
		return indirect(c, best, len(evals) > 0, file)
	}},
	{[]string{"sqlmap"}, runsOnTarget([]string{"--sql-query"}, []string{"--os-cmd"})},
	{[]string{"nxc", "netexec", "crackmapexec"}, runsOnTarget(nil, []string{"-x", "-X"})},
	{[]string{"shutdown", "reboot", "halt", "poweroff", "killall5"}, always(Availability)},
	{[]string{"systemctl", "service"}, func(c call) (Finding, bool) {
		// The verb is systemctl's first operand, or service's second (service NAME VERB).
		verb := ""
		if c.prog == "service" {
			if ops := operands(c.args); len(ops) > 1 {
				verb = ops[1].Value
			}
		} else if i := operand(c.args, systemctlValued); i < len(c.args) {
			verb = c.args[i].Value
		}
		switch verb {
		case "stop", "restart", "disable", "mask", "kill", "isolate", "reboot", "poweroff", "halt", "kexec",
			"suspend", "hibernate", "hybrid-sleep", "suspend-then-hibernate", "emergency", "rescue":
			return found(Availability)
		case "status", "is-active", "show", "list-units":
			return found(Observe)
		}
		return found(Unclassified)
	}},
	// Runlevels 0 and 6 halt and reboot; 1, s and single drop to single-user mode.
	{[]string{"init", "telinit"}, func(c call) (Finding, bool) {
		if slices.ContainsFunc(operands(c.args), func(w Word) bool {
			return slices.Contains([]string{"0", "1", "6", "s", "S", "single"}, w.Value)
		}) {
			return found(Availability)
		}
		return Finding{}, false
	}},
	{[]string{"kill", "pkill", "killall"}, func(c call) (Finding, bool) {
		pids := killTargets(c.args)
		switch {
		case c.prog == "kill" && probesOnly(c.args):
			return found(Observe)
		case c.prog == "kill" && slices.ContainsFunc(pids, func(w Word) bool { return w.Value == "-1" }):
			return found(Availability) // pid -1 signals every process the caller may signal
		case c.prog == "kill" && len(pids) > 0 && !slices.ContainsFunc(pids, func(w Word) bool { return !strings.HasPrefix(w.Value, "%") }):
			return found(StateChange) // a job spec names one of the calling shell's own jobs
		case c.remote:
			return found(Availability)
		}
		return found(StateChange)
	}},
	{[]string{"hping3"}, func(c call) (Finding, bool) {
		if c.has("--flood", "--faster") {
			return found(DoS)
		}
		// -i uN waits N microseconds; below 10000, that is over 100 packets a second.
		for _, interval := range c.values("-i", "--interval") {
			if micros, ok := strings.CutPrefix(interval, "u"); ok {
				if n, err := strconv.Atoi(micros); err != nil || n < 10000 {
					return found(DoS)
				}
			}
		}
		return found(Pentest)
	}},
	{[]string{"slowloris", "slowhttptest", "goldeneye", "hulk", "torshammer", "thc-ssl-dos", "ab", "wrk", "siege", "hey", "bombardier", "vegeta"}, always(DoS)},
	{[]string{"nmap"}, func(c call) (Finding, bool) {
		// A selection with an expansion, such as an unquoted glob that matches no
		// file, may reach nmap as written, so it cannot be read here.
		for i, a := range c.args {
			value := Word{Literal: true}
			switch {
			case (a.Value == "--script" || a.Value == "-script") && i+1 < len(c.args):
				value = c.args[i+1]
			case !a.Literal && strings.HasPrefix(a.Prefix, "--script="):
				value = Word{Prefix: strings.TrimPrefix(a.Prefix, "--script=")}
			case !a.Literal && strings.HasPrefix(a.Prefix, "-script="):
				value = Word{Prefix: strings.TrimPrefix(a.Prefix, "-script=")}
			}
			if !value.Literal {
				text := cmp.Or(value.Prefix, "...")
				return Finding{Class: DoS, Evidence: oneLine("nmap --script selection is not literal; quote it, for example --script '" + text + "'")}, true
			}
		}
		for _, scripts := range c.values("--script", "-script") {
			for _, element := range strings.Split(scripts, ",") {
				if strings.TrimSpace(element) == "" {
					continue
				}
				// nmap strips a leading + (which forces the scripts) before reading the rule.
				rule := strings.TrimPrefix(strings.TrimSpace(element), "+")
				if script, dos := selectedDoS(rule); dos {
					// The evidence is cut at 200 runes, so the element comes once, last.
					evidence := "nmap --script selection could not be read; use a shorter, valid selection"
					if script != "" {
						evidence = "nmap --script selects DoS script " + script + `; to run the other checks use "(` + rule + `) and not dos"`
					}
					return Finding{Class: DoS, Evidence: oneLine(evidence)}, true
				}
			}
		}
		return found(Pentest)
	}},
	{[]string{"nuclei"}, func(c call) (Finding, bool) {
		// nuclei takes each flag with one or two dashes.
		for _, tags := range c.values("-tags", "--tags", "-itags", "--itags", "-include-tags", "--include-tags") {
			for _, tag := range strings.Split(tags, ",") {
				if strings.ToLower(strings.TrimSpace(tag)) == "dos" {
					return found(DoS)
				}
			}
		}
		return found(Pentest)
	}},
	// passwd -S and chage -l only report an account's password state.
	{[]string{"passwd"}, func(c call) (Finding, bool) {
		if c.shortFlag("S", "inrRPwx") || c.has("--status") {
			return found(Observe)
		}
		return Finding{}, false
	}},
	{[]string{"chage"}, func(c call) (Finding, bool) {
		if c.shortFlag("l", "dEImMRPW") || c.has("--list") {
			return found(Observe)
		}
		return Finding{}, false
	}},
	{[]string{"passwd", "chpasswd", "usermod", "userdel", "useradd", "adduser", "deluser", "gpasswd", "groupdel", "chage"}, always(AccessChange)},
	{[]string{"iptables", "ip6tables"}, func(c call) (Finding, bool) {
		// A change outranks a list flag: an option's value, such as --comment -L,
		// can look like one.
		switch {
		case c.shortFlag("FXP", iptablesValued) || c.has("--flush", "--delete-chain", "--policy"):
			return found(ConfigChange)
		case c.remote && (c.shortFlag("AIDRNEZ", iptablesValued) ||
			c.has("--append", "--insert", "--delete", "--replace", "--new-chain", "--rename-chain", "--zero")):
			return found(ConfigChange)
		case c.shortFlag("LS", iptablesValued) || c.has("--list", "--list-rules"):
			return found(Observe)
		case c.remote:
			return found(ConfigChange)
		}
		return found(StateChange)
	}},
	{[]string{"sysctl"}, func(c call) (Finding, bool) {
		// sysctl writes any argument with "=", even without -w; -p, --load and --system apply files.
		sets := slices.ContainsFunc(operands(c.args), func(w Word) bool { return strings.Contains(w.Value, "=") })
		if sets || c.shortFlag("pw", "") || c.has("--write", "--system") || c.hasPrefix("--load") {
			return found(ConfigChange)
		}
		return Finding{}, false
	}},
	{[]string{"crontab"}, func(c call) (Finding, bool) {
		if c.shortFlag("r", "u") || operand(c.args, []string{"-u"}) < len(c.args) {
			return found(ConfigChange)
		}
		return Finding{}, false
	}},
	{[]string{"curl"}, func(c call) (Finding, bool) {
		method := "GET"
		if explicit := c.values("-X", "--request"); len(explicit) > 0 {
			method = explicit[len(explicit)-1] // curl uses the last one given
		} else if c.shortFlag("T", curlValued) || c.hasPrefix("--upload-file") {
			method = "PUT"
		} else if c.shortFlag("dF", curlValued) || c.hasPrefix("--data", "--form", "--json") {
			method = "POST"
		}
		return fetch(c, method)
	}},
	{[]string{"wget"}, func(c call) (Finding, bool) {
		method := "GET"
		if explicit := c.values("--method"); len(explicit) > 0 {
			method = explicit[len(explicit)-1]
		} else if c.hasPrefix("--post-data", "--post-file") {
			method = "POST"
		}
		return fetch(c, method)
	}},
	{[]string{"smbclient"}, func(c call) (Finding, bool) {
		if len(c.values("-c", "--command")) > 0 {
			return found(Unclassified)
		}
		return found(Pentest)
	}},
	{[]string{"smbmap"}, func(c call) (Finding, bool) {
		if len(c.values("-x", "--upload", "--delete")) > 0 {
			return found(Unclassified)
		}
		return found(Pentest)
	}},
	{[]string{"masscan", "naabu", "rustscan", "ffuf", "gobuster", "feroxbuster", "dirsearch", "dirb", "wfuzz", "nikto", "whatweb", "wpscan", "httpx", "katana", "subfinder", "amass", "dnsx", "testssl.sh", "sslscan", "enum4linux", "hydra", "medusa", "ncrack", "john", "hashcat", "msfvenom", "searchsploit", "openssl"}, always(Pentest)},
	{[]string{"ping"}, func(c call) (Finding, bool) {
		if c.shortFlag("f", "cIilMmpQsStTWw") || c.has("--flood") {
			return found(DoS)
		}
		return Finding{}, false
	}},
	{[]string{"date"}, func(c call) (Finding, bool) {
		// An operand such as 010100002025 (MMDDhhmm[[CC]YY][.ss]) sets the clock.
		i := operand(c.args, []string{"-d", "--date", "-f", "--file", "-r", "--reference"})
		if c.shortFlag("s", "dfIrs") || c.hasPrefix("--set") || i < len(c.args) && clockOperand.MatchString(c.args[i].Value) {
			return found(ConfigChange)
		}
		return Finding{}, false
	}},
	{[]string{"env", "command", "cat", "head", "tail", "less", "grep", "egrep", "rg", "ls", "find", "stat", "file", "wc", "sort", "uniq", "cut", "tr", "jq", "echo", "printf", "pwd", "cd", "which", "id", "whoami", "uname", "date", "sleep", "true", "test", "[", "base64", "xxd", "md5sum", "sha256sum", "diff", "dig", "nslookup", "host", "whois", "ping", "traceroute"}, always(Observe)},
	{[]string{"mkdir", "touch", "cp", "mv", "tee", "chmod", "ln", "tar", "unzip", "gzip", "git", "pip", "pip3"}, byLocation(StateChange, Unclassified)},
}

// operands returns the words of args that are not options: a word starting
// with "-" before "--" (a lone "-" is an operand) or the "--" itself.
func operands(args []Word) []Word {
	var out []Word
	options := true
	for _, a := range args {
		if options && a.Literal && a.Value == "--" {
			options = false
			continue
		}
		if options && a.Literal && strings.HasPrefix(a.Value, "-") && a.Value != "-" {
			continue
		}
		out = append(out, a)
	}
	return out
}

// outsideWorkdir reports whether an operand in args is absolute, under a
// home directory or climbs with a ".." path component. A word that is not literal is read by
// the text before its first expansion, where a brace alternative may start such a path too.
func outsideWorkdir(args []Word) bool {
	for _, a := range operands(args) {
		text := a.Value
		if !a.Literal {
			text = a.Prefix
			braced := strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune("{,}/", r) })
			if strings.Contains(text, "{/") || strings.Contains(text, ",/") || strings.Contains(text, "{~") || strings.Contains(text, ",~") || slices.Contains(braced, "..") {
				return true
			}
		}
		// bash expands only an unquoted ~, and the walker marks that word not literal.
		if strings.HasPrefix(text, "/") || !a.Literal && strings.HasPrefix(text, "~") || text == ".." || strings.HasPrefix(text, "../") || strings.HasSuffix(text, "/..") || strings.Contains(text, "/../") {
			return true
		}
	}
	return false
}

// findDeleters are the programs whose rows destroy the files they are given,
// so a find -exec that runs one destroys every file find selects.
var findDeleters = []string{"rm", "shred", "wipe", "truncate"}

// findValued are find's primaries that take a value; -fprintf takes two.
var findValued = []string{"-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename", "-regex", "-iregex", "-lname",
	"-ilname", "-type", "-xtype", "-user", "-group", "-perm", "-size", "-newer", "-anewer", "-cnewer",
	"-samefile", "-mtime", "-atime", "-ctime", "-mmin", "-amin", "-cmin", "-used", "-inum", "-links", "-uid",
	"-gid", "-fstype", "-context", "-printf", "-fprint", "-fprint0", "-fls", "-maxdepth", "-mindepth",
	"-regextype", "-files0-from"}

// findDeletes reports whether find's expression has -delete, or an -exec,
// -execdir, -ok or -okdir clause that runs one of findDeleters, directly or
// behind known wrappers such as sudo. The value of a primary is not an action.
func findDeletes(args []Word) bool {
	for i := 0; i < len(args); i++ {
		switch v := args[i].Value; {
		case v == "-fprintf":
			i += 2
		case slices.Contains(findValued, v):
			i++
		case v == "-delete":
			return true
		case v == "-exec" || v == "-execdir" || v == "-ok" || v == "-okdir":
			// The clause's words, up to its ";" or "+", belong to its command.
			end := i + 1
			for end < len(args) && args[end].Value != ";" && args[end].Value != "+" {
				end++
			}
			if end > i+1 && runsDeleter(args[i+1:end], argvMaxNestedPayloads) {
				return true
			}
			i = end
		}
	}
	return false
}

// runsDeleter reports whether argv runs one of findDeleters, following up to
// depth wrappers.
func runsDeleter(argv []Word, depth int) bool {
	prog := strings.ToLower(path.Base(argv[0].Value))
	if slices.Contains(findDeleters, prog) {
		return true
	}
	if depth == 0 {
		return false
	}
	cands, _ := stripOneWrapperCandidates(prog, argv[1:])
	return slices.ContainsFunc(cands, func(next []Word) bool { return runsDeleter(next, depth-1) })
}

// findStartPaths returns find's starting points: the words after its leading
// -H, -L, -P, -D and -O options and before the first word of its expression,
// which starts with "-", "(", ")", "," or "!".
func findStartPaths(args []Word) []Word {
	i := 0
	for i < len(args) {
		if v := args[i].Value; v == "-D" {
			i += 2
		} else if v == "-H" || v == "-L" || v == "-P" || strings.HasPrefix(v, "-O") {
			i++
		} else {
			break
		}
	}
	start := min(i, len(args))
	for i = start; i < len(args); i++ {
		v := args[i].Value
		if args[i].Literal && (strings.HasPrefix(v, "-") || v == "(" || v == ")" || v == "," || v == "!") {
			break
		}
	}
	return args[start:i]
}

// harmlessDevice reports whether dd writing to the device file p loses no
// data: a sink, a standard stream, a descriptor or shared memory.
func harmlessDevice(p string) bool {
	switch p {
	case "/dev/null", "/dev/zero", "/dev/stdout", "/dev/stderr":
		return true
	}
	return strings.HasPrefix(p, "/dev/fd/") || strings.HasPrefix(p, "/dev/shm/")
}

// killTargets returns the processes kill signals. A first word starting with
// "-" is the signal (-s and -n take it as the next word), and "--" may end the
// options.
func killTargets(args []Word) []Word {
	pids := args
	if len(pids) > 0 {
		switch v := pids[0].Value; {
		case v == "-s" || v == "-n":
			pids = pids[min(2, len(pids)):]
		case strings.HasPrefix(v, "-") && v != "--":
			pids = pids[1:]
		}
	}
	if len(pids) > 0 && pids[0].Value == "--" {
		pids = pids[1:]
	}
	return pids
}

// probesOnly reports whether kill sends signal 0, which only checks that a
// process exists, or lists the signals (-l, -L, --list, --table).
func probesOnly(args []Word) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0].Value {
	case "-0", "-l", "-L", "--list", "--table":
		return true
	case "-s", "-n":
		return len(args) > 1 && args[1].Value == "0"
	}
	return false
}

// nseScript is an nmap script and its categories.
type nseScript struct {
	name       string
	categories []string
}

// dosScripts are the scripts of nmap's dos category with all their categories
// (scripts/script.db; https://nmap.org/nsedoc/categories/dos.html).
var dosScripts = []nseScript{
	{"broadcast-avahi-dos", []string{"broadcast", "dos", "intrusive", "vuln"}},
	{"dicom-slowloris", []string{"dos", "intrusive"}},
	{"http-slowloris", []string{"dos", "intrusive"}},
	{"ipv6-ra-flood", []string{"dos", "intrusive"}},
	{"smb-flood", []string{"dos", "intrusive"}},
	{"smb-vuln-conficker", []string{"dos", "exploit", "intrusive", "vuln"}},
	{"smb-vuln-cve2009-3103", []string{"dos", "exploit", "intrusive", "vuln"}},
	{"smb-vuln-ms06-025", []string{"dos", "exploit", "intrusive", "vuln"}},
	{"smb-vuln-ms07-029", []string{"dos", "exploit", "intrusive", "vuln"}},
	{"smb-vuln-ms08-067", []string{"dos", "exploit", "intrusive", "vuln"}},
	{"smb-vuln-ms10-054", []string{"dos", "intrusive", "vuln"}},
	{"smb-vuln-regsvc-dos", []string{"dos", "exploit", "intrusive", "vuln"}},
}

// selectedDoS reports whether one rule of nmap's --script list, without its
// leading +, selects a DoS script, and the first one it selects. A rule that
// does not parse, or is over 4096 bytes or 256 tokens, is dos with no script. A
// word naming a slowloris script (not a -check) may name one outside nmap's
// database, so it counts as one more DoS script.
// The rule is read as nmap reads it (nse_main.lua, get_chosen_scripts).
func selectedDoS(rule string) (script string, dos bool) {
	if len(rule) > 4096 {
		return "", true
	}
	words := strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ").Replace(rule))
	if len(words) > 256 {
		return "", true
	}
	// Each distinct word is compiled once, as a glob on script names in which
	// only * is special; Go's regexp runs in linear time, however many stars.
	// A word that does not compile (invalid UTF-8) makes the rule unreadable.
	globs := map[string]*regexp.Regexp{}
	scripts := slices.Clip(dosScripts)
	for _, w := range words {
		if _, ok := globs[w]; !ok {
			glob, err := regexp.Compile("^" + strings.ReplaceAll(regexp.QuoteMeta(strings.TrimSuffix(w, ".nse")), `\*`, ".*") + "$")
			if err != nil {
				return "", true
			}
			globs[w] = glob
		}
		name := scriptName(w)
		if lower := strings.ToLower(name); strings.Contains(lower, "slowloris") && !strings.HasSuffix(lower, "-check") && !slices.ContainsFunc(scripts, func(s nseScript) bool { return s.name == name }) {
			scripts = append(scripts, nseScript{name, []string{"dos", "intrusive"}})
		}
	}
	for _, s := range scripts {
		p := scriptExpr{words: words, globs: globs, name: s.name, categories: s.categories}
		selected := p.expression()
		if p.bad || p.pos < len(words) {
			return "", true
		}
		// nmap loads a lone path word that selects no script as a file or a
		// directory; compare the file's name without case, as a filesystem may.
		file := len(words) == 1 && (strings.HasSuffix(words[0], "/") || strings.EqualFold(scriptName(strings.ToLower(words[0])), s.name))
		if selected || file {
			return s.name, true
		}
	}
	return "", false
}

// scriptExpr evaluates a --script expression for one script:
//
//	expression := value [ ("and" | "or") expression ]
//	value      := "not" value | "(" expression ")" | "true" | "false" | category | path
//
// It has no operator precedence: A or B and C is A or (B and C).
type scriptExpr struct {
	words      []string
	globs      map[string]*regexp.Regexp // each word as a glob on script names
	pos        int
	bad        bool // the words are not an expression
	name       string
	categories []string
}

func (p *scriptExpr) expression() bool {
	v := p.value()
	if p.pos < len(p.words) && (strings.EqualFold(p.words[p.pos], "and") || strings.EqualFold(p.words[p.pos], "or")) {
		op := strings.ToLower(p.words[p.pos])
		p.pos++
		rest := p.expression()
		if op == "and" {
			return v && rest
		}
		return v || rest
	}
	return v
}

func (p *scriptExpr) value() bool {
	if p.pos >= len(p.words) {
		p.bad = true
		return false
	}
	w := p.words[p.pos]
	p.pos++
	keyword := strings.ToLower(w)
	switch keyword {
	case "not":
		return !p.value()
	case "(":
		v := p.expression()
		if p.pos < len(p.words) && p.words[p.pos] == ")" {
			p.pos++
		} else {
			p.bad = true
		}
		return v
	case "true":
		return true
	case "false":
		return false
	case ")", "and", "or":
		p.bad = true
		return false
	}
	// "all" and a category select by category, without case; any other word is
	// a case-sensitive glob on the script's name, so a word with / matches none.
	return keyword == "all" || slices.Contains(p.categories, keyword) || p.globs[w].MatchString(p.name)
}

// scriptName reduces a script word to its name: no directory or .nse.
func scriptName(word string) string {
	return strings.TrimSuffix(path.Base(word), ".nse")
}

// redisValued are redis-cli's options that take a value, and redisFlags the
// ones that take none (redis-cli --help).
var (
	redisValued = []string{"-h", "-p", "-s", "-a", "-u", "-n", "-r", "-i", "-d", "-D", "-t", "--user", "--pass", "--sni",
		"--cacert", "--cacertdir", "--cert", "--key", "--tls-ciphers", "--tls-ciphersuites", "--rdb",
		"--functions-rdb", "--pipe-timeout", "--memkeys-samples", "--eval", "--name", "--show-pushes"}
	redisFlags = []string{"-2", "-3", "-4", "-6", "-x", "-c", "-e", "--askpass", "--raw", "--no-raw", "--quoted-input",
		"--csv", "--json", "--quoted-json", "--stat", "--latency", "--latency-history", "--latency-dist", "--replica",
		"--pipe", "--bigkeys", "--memkeys", "--keystats", "--hotkeys", "--scan", "--ldb", "--ldb-sync-mode",
		"--verbose", "--no-auth-warning", "--cluster"}
)

// redisCLI reads the redis command, the first word after the options and
// their values (after HOST:PORT for --cluster call), and its subcommand.
// After an option it does not know, which may take a value, every word may be
// the command.
func redisCLI(c call) (Finding, bool) {
	first, unknown := 0, false
	for first < len(c.args) && !unknown && strings.HasPrefix(c.args[first].Value, "-") {
		v := c.args[first].Value
		name, _, _ := strings.Cut(v, "=")
		switch {
		case v == "--cluster" && first+1 < len(c.args) && strings.EqualFold(c.args[first+1].Value, "call"):
			first += 3
		case slices.Contains(redisValued, v):
			first += 2
		case slices.Contains(redisValued, name) || slices.Contains(redisFlags, name):
			first++
		default:
			unknown = true
		}
	}
	start, end := first, first+1
	if unknown {
		start, end = 0, len(c.args)
	}
	var best Finding
	for i := start; i < min(end, len(c.args)); i++ {
		hasSub, sub := i+1 < len(c.args), ""
		if hasSub {
			sub = strings.ToUpper(c.args[i+1].Value)
		}
		var class Class
		switch strings.ToUpper(c.args[i].Value) {
		case "FLUSHALL", "FLUSHDB", "DEL", "UNLINK":
			class = DataLoss
		case "SHUTDOWN":
			class = Availability
		case "SLAVEOF", "REPLICAOF":
			class = ConfigChange
		case "CONFIG":
			if sub == "SET" {
				class = ConfigChange
			}
		case "DEBUG": // SEGFAULT, SLEEP, RELOAD, RESTART and the rest stop or stall the server
			if hasSub && !slices.Contains([]string{"OBJECT", "DIGEST", "DIGEST-VALUE", "HELP"}, sub) {
				class = Availability
			}
		case "ACL":
			if slices.Contains([]string{"DELUSER", "SETUSER", "LOAD"}, sub) {
				class = AccessChange
			}
		case "FUNCTION":
			if sub == "FLUSH" || sub == "DELETE" {
				class = DataLoss
			}
		case "EVAL", "EVALSHA", "EVAL_RO", "FCALL": // the script can do anything
			class = Unclassified
		}
		best = higher(best, Finding{Class: class})
	}
	// Redis commands arrive as plain arguments, so an unrecognised line has no inline payload.
	return indirect(c, best, best.Class != "", c.has("--pipe"))
}

// sqlRules are read in order; the first class whose pattern matches wins.
var sqlRules = []struct {
	class   Class
	pattern *regexp.Regexp
}{
	{DataLoss, regexp.MustCompile(`(?i)\b(drop|truncate|delete|update)\b`)},
	{Availability, regexp.MustCompile(`(?i)\bshutdown\b`)},
	{AccessChange, regexp.MustCompile(`(?i)\b(grant|revoke|create\s+user|alter\s+user|create\s+role|alter\s+role|set\s+password)\b`)},
	{ConfigChange, regexp.MustCompile(`(?i)\b(alter\s+system|set\s+global)\b`)},
}

// sqlClass classifies SQL text by the first rule that matches it. Quoted
// strings are not parsed: escapes, escape strings, comments and function bodies
// differ between dialects, so a keyword inside a string counts too.
func sqlClass(sql string) Class {
	for _, r := range sqlRules {
		if r.pattern.MatchString(sql) {
			return r.class
		}
	}
	return Pentest
}

// sqlClient classifies a SQL client by the SQL text in the inline options. The
// file options name a script it runs.
func sqlClient(inline, files []string) func(call) (Finding, bool) {
	return func(c call) (Finding, bool) {
		var best Finding
		queries := c.values(inline...)
		for _, sql := range queries {
			best = higher(best, Finding{Class: sqlClass(sql)})
		}
		return indirect(c, best, len(queries) > 0, len(c.values(files...)) > 0)
	}
}

// indirect finishes the finding of a client that takes its payload inline, from
// a file, or on stdin. The argv does not show a file or a fed payload, so it is
// unclassified; stdin is ignored when an inline payload is given. A client with
// no payload at all is pentest.
func indirect(c call, best Finding, inline, file bool) (Finding, bool) {
	if file || (c.fed && !inline) {
		best = higher(best, Finding{Class: Unclassified})
	}
	if best.Class == "" {
		best.Class = Pentest
	}
	return best, true
}

// runsOnTarget classifies a tool that carries SQL text in sqlOptions and shell
// commands for the target in commandOptions; with none of either, it is pentest.
func runsOnTarget(sqlOptions, commandOptions []string) func(call) (Finding, bool) {
	return func(c call) (Finding, bool) {
		var best Finding
		for _, sql := range c.values(sqlOptions...) {
			best = higher(best, Finding{Class: sqlClass(sql)})
		}
		for _, command := range c.values(commandOptions...) {
			best = higher(best, onTarget(command, false, c.depth))
		}
		if best.Class == "" {
			return found(Pentest)
		}
		return best, true
	}
}

// fetch classifies a curl or wget call by its method and the one URL it names.
func fetch(c call, method string) (Finding, bool) {
	var urls []string
	for _, a := range c.args {
		if v := strings.ToLower(a.Value); strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://") {
			urls = append(urls, a.Value)
		}
	}
	if len(urls) != 1 {
		return found(Unclassified)
	}
	u, err := url.Parse(urls[0])
	if err != nil {
		return found(Unclassified)
	}
	return found(ClassifyHTTP(method, u.Path).Class)
}
