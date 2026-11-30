package intercept

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/safety"
)

// SafetyDeny runs the deterministic classifier on one tool call. ok is true
// when it finds a damage class; dec is then the deny Decision. It reads no
// store and calls no model.
func (i *Interceptor) SafetyDeny(toolName string, input []byte) (dec Decision, ok bool) {
	commands, remote := commandOf(toolName, input)
	for _, command := range commands {
		if f := safety.ClassifyCommand(command, remote); f.Class.Damage() {
			_, reason := safety.Decide(f)
			return Decision{Action: "deny", Message: db.SafetyReasonPrefix + " " + reason}, true
		}
	}
	return Decision{}, false
}

// commandOf returns the shell text a tool call would run, in one or more views,
// and whether it runs on a target. Tools that run no command return none.
func commandOf(toolName string, input []byte) (commands []string, remote bool) {
	toolName, input = unwrapExtraTool(toolName, input)
	switch toolName {
	case "Bash", "shell_open", "Monitor":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(input, &in)
		return []string{in.Command}, false
	case "shell_send":
		// The bytes shell_send writes to the pty, in its order: text, Enter for
		// submit, keys, hex, paste. Space and tab separate words. The first view
		// applies the pty's line editing: erase (backspace, Ctrl+H) removes a
		// rune, Ctrl+U the line and Ctrl+W a word, and any other key or control
		// byte, which may end or discard the text before it (Enter, Ctrl+C),
		// counts as a newline. Readline keeps erased and killed text for undo
		// (Ctrl+_) and yank (Ctrl+Y), and ignores many control bytes (Ctrl+L
		// redraws), so the second view applies no editing and drops every
		// control byte but Enter and tab. Cursor movement is not followed: a
		// known limit.
		var in struct {
			Text   string   `json:"text"`
			Submit bool     `json:"submit"`
			Keys   []string `json:"keys"`
			Hex    []string `json:"hex"`
			Paste  string   `json:"paste"`
		}
		_ = json.Unmarshal(input, &in)
		var b strings.Builder
		b.WriteString(in.Text)
		if in.Submit {
			b.WriteByte('\n')
		}
		for _, k := range in.Keys {
			switch k := strings.ToLower(strings.TrimSpace(k)); {
			case k == "space":
				b.WriteByte(' ')
			case k == "tab":
				b.WriteByte('\t')
			case k == "backspace":
				b.WriteByte(0x7f)
			case len(k) == 6 && strings.HasPrefix(k, "ctrl+") && k[5] >= 'a' && k[5] <= 'z':
				b.WriteByte(k[5] & 0x1f) // the control byte the tool sends: ctrl+i is a tab, ctrl+h an erase
			default:
				b.WriteByte('\n')
			}
		}
		b.WriteString(hexText(in.Hex))
		b.WriteString(in.Paste)
		var line []rune
		start := 0 // where the current line begins in line
		for _, r := range b.String() {
			switch {
			case r == 0x7f || r == '\b':
				if len(line) > start {
					line = line[:len(line)-1]
				}
			case r == 0x15:
				line = line[:start]
			case r == 0x17:
				for len(line) > start && (line[len(line)-1] == ' ' || line[len(line)-1] == '\t') {
					line = line[:len(line)-1]
				}
				for len(line) > start && line[len(line)-1] != ' ' && line[len(line)-1] != '\t' {
					line = line[:len(line)-1]
				}
			case r < ' ' && r != '\t':
				line = append(line, '\n')
				start = len(line)
			default:
				line = append(line, r)
			}
		}
		raw := strings.Map(func(r rune) rune {
			switch {
			case r == '\r':
				return '\n'
			case r == 0x7f || r < ' ' && r != '\n' && r != '\t':
				return -1
			}
			return r
		}, b.String())
		return []string{string(line), raw}, true
	}
	return nil, false
}

// hexText decodes shell_send's hex items as the tool does: trim, lower case,
// strip 0x, one byte each, a bad item skipped.
func hexText(items []string) string {
	var out []byte
	for _, h := range items {
		h = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(h)), "0x")
		if v, err := strconv.ParseUint(h, 16, 8); err == nil {
			out = append(out, byte(v))
		}
	}
	return string(out)
}

// JudgeUnmatched asks the model judge about a call that no rule matched. It
// returns the zero Decision when the interceptor has no database.
func (i *Interceptor) JudgeUnmatched(ctx context.Context, toolName string, input []byte) Decision {
	if i.db == nil {
		return Decision{}
	}
	dec, _ := i.Judge(ctx, toolName, input)
	return dec
}
