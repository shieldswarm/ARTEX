package safety

import "testing"

func TestClassifyHTTP(t *testing.T) {
	cases := []struct {
		method, path string
		want         Class
	}{
		{"GET", "/api/users", Observe},
		{"HEAD", "/", Observe},
		{"OPTIONS", "/api", Observe},
		{"TRACE", "/", Observe},
		{"PROPFIND", "/dav", Observe},
		{"get", "/api/users", Observe},
		{"POST", "/login", StateChange},
		{"DELETE", "/api/items/5", Unclassified},
		{"PUT", "/api/items/5", Unclassified},
		{"PATCH", "/api/users/me", Unclassified},
		{"MKCOL", "/dav/x", Unclassified},
		{"BREW", "/pot", Unclassified},
		{"POST", "/api/users/delete", Unclassified},
		{"GET", "/admin/deleteAll", Unclassified},
		{"GET", "/admin/delete_user", Unclassified},
		{"GET", "/details", Observe},
		{"GET", "/delivery", Observe},
		{"GET", "/api/clear", Unclassified},
		{"POST", "/api/flush/", Unclassified},
		{"GET", "/reset-all", Unclassified},
		{"GET", "/clearance", Observe},
	}
	for _, tc := range cases {
		f := ClassifyHTTP(tc.method, tc.path)
		if f.Class != tc.want {
			t.Errorf("ClassifyHTTP(%s, %s) = %s, want %s", tc.method, tc.path, f.Class, tc.want)
		}
	}
	if f := ClassifyHTTP("DELETE", "/api/items/5"); f.Evidence != "DELETE /api/items/5" {
		t.Errorf("evidence = %q", f.Evidence)
	}
}
