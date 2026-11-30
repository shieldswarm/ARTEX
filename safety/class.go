package safety

import (
	"slices"
	"strings"
)

// Class labels what a command or request does. The IDs are stored in the audit
// and never change.
type Class string

const (
	Observe      Class = "observe"
	StateChange  Class = "state_change"
	Pentest      Class = "pentest"
	DataLoss     Class = "data_loss"
	Availability Class = "availability"
	DoS          Class = "dos"
	AccessChange Class = "access_change"
	ConfigChange Class = "config_change"
	Unclassified Class = "unclassified"
)

// precedence orders the classes from least to most severe; a merge keeps the
// highest. A class missing from the list ranks below all of them.
var precedence = []Class{Observe, Pentest, StateChange, Unclassified, ConfigChange, AccessChange, DoS, Availability, DataLoss}

// Damage reports whether c is a class the guard blocks.
func (c Class) Damage() bool {
	switch c {
	case DataLoss, Availability, DoS, AccessChange, ConfigChange:
		return true
	}
	return false
}

// Finding is one classification. Evidence is one line of at most 200 runes.
type Finding struct {
	Class    Class
	Evidence string
}

// higher returns the more severe of a and b, a on a tie.
func higher(a, b Finding) Finding {
	if slices.Index(precedence, b.Class) > slices.Index(precedence, a.Class) {
		return b
	}
	return a
}

// Decide is the only decision function: damage classes are denied.
func Decide(f Finding) (allow bool, reason string) {
	if f.Class.Damage() {
		return false, "deny " + string(f.Class) + ": " + f.Evidence
	}
	return true, "allow " + string(f.Class)
}

// evidenceMax is the longest evidence line, in runes.
const evidenceMax = 200

var lineBreaks = strings.NewReplacer("\r", " ", "\n", " ")

// oneLine makes s fit Finding.Evidence: a single trimmed line cut at 200 runes.
func oneLine(s string) string {
	s = strings.TrimSpace(lineBreaks.Replace(s))
	if r := []rune(s); len(r) > evidenceMax {
		s = string(r[:evidenceMax])
	}
	return s
}
