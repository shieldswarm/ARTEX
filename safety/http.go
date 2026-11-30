package safety

import (
	"regexp"
	"strings"
)

// The two path patterns are the built-in intercept rules seeded in db/db.go
// (the delete-style endpoint rule and the bulk-clear rule), applied to the path
// only.
var (
	deletePath    = regexp.MustCompile(`(?i)/(?:(?:delete|remove|unlink|erase|destroy)[-\w]*|del)(?:[/?#"'\s]|$)`)
	bulkClearPath = regexp.MustCompile(`(?i)/(?:clear|wipe|flush|purge|truncate|drop|destroy|factory[-_]reset|reset[-_]all)(?:[/?#"'\s]|$)`)

	digitsOnly = regexp.MustCompile(`^[0-9]+$`)
)

// ClassifyHTTP classifies one outgoing request by method and URL path. Only
// reads and POST are recognised; a delete-style or bulk-clear path, and any
// other method, is unclassified.
func ClassifyHTTP(method, path string) Finding {
	method = strings.ToUpper(method)
	class := Unclassified
	if !deletePath.MatchString(path) && !bulkClearPath.MatchString(path) {
		switch method {
		case "GET", "HEAD", "OPTIONS", "TRACE", "PROPFIND":
			class = Observe
		case "POST":
			class = StateChange
		}
	}
	return Finding{Class: class, Evidence: oneLine(method + " " + path)}
}
