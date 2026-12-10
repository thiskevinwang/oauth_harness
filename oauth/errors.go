package oauth

import (
	"errors"
	"fmt"
	"strings"
)

// OAuthError is an error response from an OAuth endpoint (RFC 6749 §5.2),
// or an error redirect from the authorization endpoint (§4.1.2.1), which
// has no HTTP status.
type OAuthError struct {
	// Status is the HTTP status, or 0 for an error redirect.
	Status      int
	Code        string `json:"error"`
	Description string `json:"error_description"`
	Body        string
}

func (e *OAuthError) Error() string {
	msg := e.Code
	if e.Description != "" {
		msg += ": " + e.Description
	}
	switch {
	case e.Code == "":
		return fmt.Sprintf("HTTP %d: %s", e.Status, truncate(e.Body, 200))
	case e.Status == 0:
		return msg
	default:
		return fmt.Sprintf("%s (HTTP %d)", msg, e.Status)
	}
}

// ErrorCode returns the OAuth error code of err, or "" if err is not an
// *OAuthError.
func ErrorCode(err error) string {
	var oe *OAuthError
	if errors.As(err, &oe) {
		return oe.Code
	}
	return ""
}

// truncate trims s and shortens it to n bytes, for quoting response bodies in
// errors.
func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
