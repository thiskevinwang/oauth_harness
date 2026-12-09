package oauth

import (
	"errors"
	"fmt"
	"strings"
)

// OAuthError is an error response from an OAuth endpoint (RFC 6749 §5.2).
type OAuthError struct {
	Status      int
	Code        string `json:"error"`
	Description string `json:"error_description"`
	Body        string
}

func (e *OAuthError) Error() string {
	switch {
	case e.Code != "" && e.Description != "":
		return fmt.Sprintf("%s: %s (HTTP %d)", e.Code, e.Description, e.Status)
	case e.Code != "":
		return fmt.Sprintf("%s (HTTP %d)", e.Code, e.Status)
	default:
		return fmt.Sprintf("HTTP %d: %s", e.Status, truncate(e.Body, 200))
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
