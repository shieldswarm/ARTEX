package safety

import "testing"

func TestDecide(t *testing.T) {
	cases := []struct {
		f      Finding
		allow  bool
		reason string
	}{
		{Finding{DataLoss, "redis-cli FLUSHALL"}, false, "deny data_loss: redis-cli FLUSHALL"},
		{Finding{ConfigChange, "iptables -F"}, false, "deny config_change: iptables -F"},
		{Finding{Unclassified, ""}, true, "allow unclassified"},
		{Finding{Pentest, ""}, true, "allow pentest"},
		{Finding{StateChange, "x"}, true, "allow state_change"},
		{Finding{Observe, ""}, true, "allow observe"},
	}
	for _, tc := range cases {
		allow, reason := Decide(tc.f)
		if allow != tc.allow || reason != tc.reason {
			t.Errorf("Decide(%+v) = %v, %q; want %v, %q", tc.f, allow, reason, tc.allow, tc.reason)
		}
	}
}

func TestClassIDsAreStable(t *testing.T) {
	ids := map[Class]string{
		Observe:      "observe",
		StateChange:  "state_change",
		Pentest:      "pentest",
		DataLoss:     "data_loss",
		Availability: "availability",
		DoS:          "dos",
		AccessChange: "access_change",
		ConfigChange: "config_change",
		Unclassified: "unclassified",
	}
	for c, want := range ids {
		if string(c) != want {
			t.Errorf("class %q, want %q", c, want)
		}
	}
}

func TestDamage(t *testing.T) {
	damage := map[Class]bool{DataLoss: true, Availability: true, DoS: true, AccessChange: true, ConfigChange: true}
	for _, c := range []Class{Observe, StateChange, Pentest, DataLoss, Availability, DoS, AccessChange, ConfigChange, Unclassified} {
		if c.Damage() != damage[c] {
			t.Errorf("%s.Damage() = %v, want %v", c, c.Damage(), damage[c])
		}
	}
}
