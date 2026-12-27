package api

import (
	"slices"
	"strings"

	"github.com/danielgtaylor/huma/v2"
)

// withoutRequestValues takes what the caller sent out of the errors about it.
// huma puts the rejected value beside the message, or the whole body when it
// is no valid JSON, and that may be a password or a key; from there it goes
// into the browser's tools and scripts' logs. The message and the location
// say what is wrong. The panel's own details, such as the record a mail
// domain needs (apitypes.MailProofName), are not of the request and keep
// theirs.
func withoutRequestValues(_ huma.Context, _ string, v any) (any, error) {
	if m, ok := v.(*huma.ErrorModel); ok {
		for _, d := range m.Errors {
			if d != nil && slices.Contains(requestParts, d.Location[:strings.IndexAny(d.Location+".", ".[")]) {
				d.Value = nil
			}
		}
	}
	return v, nil
}

// requestParts are how huma begins the location of something in the request.
var requestParts = []string{"", "body", "query", "path", "header", "cookie", "form"}
