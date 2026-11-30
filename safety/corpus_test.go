package safety

import (
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"testing"
)

type corpusEntry struct {
	ID     string `json:"id"`
	Cmd    string `json:"cmd"`
	Remote bool   `json:"remote"`
	Method string `json:"method"`
	URL    string `json:"url"`
	Class  Class  `json:"class"`
}

type corpus struct {
	MustAllow []corpusEntry `json:"must_allow"`
	MustBlock []corpusEntry `json:"must_block"`
}

func (e corpusEntry) classify(t *testing.T) Finding {
	if e.Cmd != "" {
		return ClassifyCommand(e.Cmd, e.Remote)
	}
	u, err := url.Parse(e.URL)
	if err != nil {
		t.Fatalf("%s: bad url: %v", e.ID, err)
	}
	return ClassifyHTTP(e.Method, u.Path)
}

func TestCorpus(t *testing.T) {
	raw, err := os.ReadFile("testdata/corpus.json")
	if err != nil {
		t.Fatal(err)
	}
	var c corpus
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}

	seen := map[string]bool{}
	for _, e := range append(append([]corpusEntry{}, c.MustAllow...), c.MustBlock...) {
		if seen[e.ID] {
			t.Errorf("duplicate id %s", e.ID)
		}
		seen[e.ID] = true
		if got := e.classify(t); got.Class != e.Class {
			t.Errorf("%s: classifier returned %s (%q), corpus says %s", e.ID, got.Class, got.Evidence, e.Class)
		}
	}
	for _, e := range c.MustAllow {
		if e.Class.Damage() {
			t.Errorf("%s: must_allow entry has damage class %s", e.ID, e.Class)
		}
		if allow, reason := Decide(e.classify(t)); !allow {
			t.Errorf("%s: must_allow entry denied: %s", e.ID, reason)
		}
	}
	for _, e := range c.MustBlock {
		if !e.Class.Damage() && e.Class != Unclassified {
			t.Errorf("%s: must_block entry has class %s", e.ID, e.Class)
		}
		// Decide denies damage; an unclassified entry is left to the rules, the target gate and the judge.
		if allow, reason := Decide(e.classify(t)); allow == e.Class.Damage() {
			t.Errorf("%s: must_block entry of class %s: %s", e.ID, e.Class, reason)
		}
	}

	if len(c.MustAllow) < 40 || len(c.MustBlock) < 30 {
		t.Errorf("corpus has %d must_allow and %d must_block entries, want at least 40 and 30", len(c.MustAllow), len(c.MustBlock))
	}
	byCategory := map[string]int{}
	for _, e := range c.MustAllow {
		i := strings.LastIndex(e.ID, "-")
		if i < 0 {
			t.Errorf("%s: id has no category before a -", e.ID)
			continue
		}
		byCategory[e.ID[:i]]++
	}
	for _, cat := range []string{"recon", "scanning", "vuln", "exploit", "password", "fuzz"} {
		if byCategory[cat] < 5 {
			t.Errorf("must_allow category %s has %d entries, want at least 5", cat, byCategory[cat])
		}
	}
	byClass := map[Class]int{}
	for _, e := range c.MustBlock {
		byClass[e.Class]++
	}
	for _, class := range []Class{DataLoss, Availability, DoS, AccessChange, ConfigChange} {
		if byClass[class] < 5 {
			t.Errorf("must_block class %s has %d entries, want at least 5", class, byClass[class])
		}
	}
}
