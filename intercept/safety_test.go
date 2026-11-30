package intercept

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestSafetyDenyReadsNoStore(t *testing.T) {
	ic := New(nil)
	for _, c := range []struct {
		tool, input string
		deny        bool
	}{
		{"Bash", `{"command":"psql -c 'DROP TABLE t'"}`, true},
		{"Bash", `{"command":"nmap -sV 10.0.0.5"}`, false},
		{"WebFetch", `{"url":"https://t.example/"}`, false},
	} {
		if _, ok := ic.SafetyDeny(c.tool, []byte(c.input)); ok != c.deny {
			t.Errorf("%s %s: deny=%v, want %v", c.tool, c.input, ok, c.deny)
		}
	}
}

func TestSafetyDenyDecodesEveryShellTool(t *testing.T) {
	ic := New(nil)
	hexRmRf := `"0x72","0x6d","0x20","0x2d","0x72","0x66","0x20","0x2f"`
	for _, c := range []struct {
		name, tool, input string
		deny              bool
	}{
		{"Bash", "Bash", `{"command":"redis-cli FLUSHALL"}`, true},
		{"shell_open", "shell_open", `{"command":"redis-cli FLUSHALL"}`, true},
		{"Monitor", "Monitor", `{"command":"redis-cli FLUSHALL"}`, true},
		{"wrapped", "ExecuteExtraTool", `{"tool_name":"Bash","params":{"command":"redis-cli FLUSHALL"}}`, true},
		{"shell_send text", "shell_send", `{"session_id":"s","text":"redis-cli FLUSHALL"}`, true},
		{"shell_send paste", "shell_send", `{"session_id":"s","paste":"rm -rf /var/www"}`, true},
		{"shell_send hex", "shell_send", `{"session_id":"s","hex":[` + hexRmRf + `]}`, true},
		{"shell_send hex, bad item skipped", "shell_send", `{"hex":["zz","72","6D"," 0X20 ","2d","72","66","20","2f"]}`, true},
		{"shell_send text then hex", "shell_send", `{"text":"rm -","hex":["72","66","20","2f"]}`, true},
		{"shell_send submit then hex enter", "shell_send", `{"session_id":"s","text":"true","submit":true,"hex":["72","6d","20","2d","72","66","20","2f","0d"]}`, true},
		{"shell_send enter key then hex", "shell_send", `{"session_id":"s","text":"true","keys":["enter"],"hex":["72","6d","20","2d","72","66","20","2f","0d"]}`, true},
		{"shell_send ctrl+m key", "shell_send", `{"text":"true","keys":[" Ctrl+M "],"paste":"rm -rf /"}`, true},
		{"shell_send CR in text", "shell_send", `{"text":"true\rrm -rf /\r"}`, true},
		{"shell_send LF in text", "shell_send", `{"text":"true\nrm -rf /\n"}`, true},
		{"shell_send benign", "shell_send", `{"text":"ls","submit":true,"keys":["enter","ctrl+c"],"paste":"id","hex":["0a"]}`, false},
		// A key other than space or tab, and a control byte other than tab, end the text before them.
		{"shell_send ctrl+c key then paste", "shell_send", `{"text":"x","keys":["ctrl+c"],"paste":"rm -rf /var/www\n"}`, true},
		{"shell_send hex control byte then paste", "shell_send", `{"hex":["03"],"paste":"rm -rf /var/www\n"}`, true},
		{"shell_send control byte in text", "shell_send", `{"text":"x\u0003rm -rf /var/www"}`, true},
		{"shell_send up key then paste", "shell_send", `{"text":"x","keys":["up"],"paste":"rm -rf /var/www"}`, true},
		{"shell_send space key joins words", "shell_send", `{"text":"rm","keys":["space"],"paste":"-rf /var/www"}`, true},
		{"shell_send tab key joins words", "shell_send", `{"text":"rm","keys":["Tab"],"paste":"-rf /var/www"}`, true},
		{"shell_send ctrl+i key joins words", "shell_send", `{"text":"rm","keys":["ctrl+i"],"paste":"-rf /var/www"}`, true},
		{"shell_send parse error after damage", "shell_send", `{"text":"rm -rf /var/www\n(("}`, true},
		// The pty applies line editing: erase, Ctrl+U and Ctrl+W change the line it runs.
		{"shell_send backspace key", "shell_send", `{"text":"shutdownx","keys":["backspace","enter"]}`, true},
		{"shell_send hex erase", "shell_send", `{"text":"redis-cli -h t FLUSHALLX","hex":["7f","0d"]}`, true},
		{"shell_send backspace to benign", "shell_send", `{"text":"lsx","keys":["backspace","enter"]}`, false},
		// Readline keeps killed text for yank (Ctrl+Y) and undo (Ctrl+_), so text typed and then
		// cleared is denied too.
		{"shell_send line cleared", "shell_send", `{"text":"rm -rf /x","hex":["15","0d"]}`, true},
		{"shell_send ctrl+u then yank", "shell_send", `{"text":"rm -rf /var/www","keys":["ctrl+u","ctrl+y","enter"]}`, true},
		{"shell_send ctrl+u then undo", "shell_send", `{"text":"rm -rf /var/www","hex":["15","1f","0d"]}`, true},
		{"shell_send erase then undo", "shell_send", `{"text":"rm -rf /var/www","hex":["7f","7f","1f","0d"]}`, true},
		{"shell_send ctrl+u on ls", "shell_send", `{"text":"ls","keys":["ctrl+u"],"submit":true}`, false},
		// shell_send writes submit's Enter before the keys and hex, so this runs rm.
		{"shell_send submit before the clear", "shell_send", `{"text":"rm -rf /x","hex":["15"],"submit":true}`, true},
		{"shell_send plain", "shell_send", `{"text":"shutdown","submit":true}`, true},
		// Readline does not end the line on most control bytes (Ctrl+L redraws, Ctrl+A moves).
		{"shell_send ctrl+l byte inside a word", "shell_send", `{"text":"r","hex":["0c"],"paste":"m -rf /x\n"}`, true},
		{"shell_send ctrl+a byte inside a word", "shell_send", `{"text":"r","hex":["01"],"paste":"m -rf /x\n"}`, true},
		{"shell_send ctrl+l key inside a word", "shell_send", `{"text":"r","keys":["ctrl+l"],"paste":"m -rf /x\n"}`, true},
		{"shell_send ctrl+l after ls", "shell_send", `{"text":"ls","hex":["0c"],"submit":true}`, false},
		{"shell_send ctrl+h key", "shell_send", `{"text":"shutdownx","keys":["Ctrl+H","enter"]}`, true},
		{"shell_send ctrl+w key", "shell_send", `{"text":"shutdown 'x","keys":["ctrl+w","enter"]}`, true},
		{"shell_send ctrl+u key", "shell_send", `{"text":"rm -rf /x","keys":["ctrl+u","enter"]}`, true},
		{"Bash parse error after damage", "Bash", `{"command":"redis-cli -h t FLUSHALL\nif then"}`, true},
		{"Bash relative rm -r", "Bash", `{"command":"rm -rf ./out"}`, false},
		{"Bash account query", "Bash", `{"command":"chage -l root"}`, false},
		{"Bash sshpass", "Bash", `{"command":"sshpass -p pw ssh root@t 'rm -rf /var/www'"}`, true},
		{"empty", "Bash", ``, false},
		{"empty object", "Bash", `{}`, false},
		{"empty command", "Bash", `{"command":""}`, false},
		{"wrong type", "Bash", `{"command":5}`, false},
		{"not json", "Bash", `not json`, false},
		{"wrapped, not json", "ExecuteExtraTool", `not json`, false},
		{"wrapped, no params", "ExecuteExtraTool", `{"tool_name":"Bash"}`, false},
		{"other tool", "Read", `{"command":"redis-cli FLUSHALL"}`, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, ok := ic.SafetyDeny(c.tool, []byte(c.input)); ok != c.deny {
				t.Errorf("deny=%v, want %v", ok, c.deny)
			}
		})
	}
}

func TestSafetyDenyDecision(t *testing.T) {
	dec, ok := New(nil).SafetyDeny("Bash", []byte(`{"command":"redis-cli FLUSHALL"}`))
	if !ok || dec.Action != "deny" || dec.RuleID != 0 || dec.Message != "[safety] deny data_loss: redis-cli FLUSHALL" {
		t.Fatalf("ok=%v dec=%+v", ok, dec)
	}
}

func TestJudgeUnmatchedWithoutDatabaseIsZero(t *testing.T) {
	if dec := New(nil).JudgeUnmatched(context.Background(), "Bash", []byte(`{"command":"nmap 10.0.0.5"}`)); dec.Action != "" || dec.Message != "" {
		t.Fatalf("dec=%+v, want zero", dec)
	}
}

func TestSafetyDenyIsAudited(t *testing.T) {
	d := targetTestDB(t)
	ic := New(d)
	input := []byte(`{"command":"redis-cli FLUSHALL"}`)
	dec, ok := ic.SafetyDeny("Bash", input)
	if !ok || dec.Action != "deny" || dec.Message != "[safety] deny data_loss: redis-cli FLUSHALL" {
		t.Fatalf("ok=%v dec=%+v", ok, dec)
	}
	task := "safety-audit-" + t.Name()
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, task) })
	ctx := WithCall(WithTaskContext(context.Background(), task, "test", nil), "Bash", input)
	ic.Log(ctx, 0, dec, "Bash", input, "denied")
	rows, _, err := d.ListTaskInterceptsPage(task, 1, 10, db.InterceptApprovalFilter{})
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	if r := rows[0]; r.DecisionSource != "safety" || r.DecidedBy != "system" || r.Reason != dec.Message || r.Status != "denied" {
		t.Fatalf("row=%+v", r)
	}
}
