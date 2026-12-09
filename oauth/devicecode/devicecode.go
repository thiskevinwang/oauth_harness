// Package devicecode implements the client side of the OAuth 2.0 Device
// Authorization Grant (RFC 8628).
package devicecode

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/thiskevinwang/oauth_harness/oauth"
)

// GrantType is the grant_type value for device code token requests.
const GrantType = "urn:ietf:params:oauth:grant-type:device_code"

// Error codes returned by the token endpoint while polling (RFC 8628 §3.5).
const (
	ErrAuthorizationPending = "authorization_pending"
	ErrSlowDown             = "slow_down"
	ErrAccessDenied         = "access_denied"
	ErrExpiredToken         = "expired_token"
)

// SlowDownStep is added to the polling interval on each slow_down response
// (RFC 8628 §3.5).
const SlowDownStep = 5 * time.Second

// Authorization is the device authorization endpoint response.
type Authorization struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// Request starts the flow at the device authorization endpoint.
func Request(ctx context.Context, c *oauth.Client, scopes []string) (Authorization, error) {
	var a Authorization
	if c.Metadata.DeviceAuthorizationEndpoint == "" {
		return a, errors.New("discovery document has no device_authorization_endpoint")
	}
	form := url.Values{}
	if len(scopes) > 0 {
		form.Set("scope", strings.Join(scopes, " "))
	}
	body, err := c.PostForm(ctx, c.Metadata.DeviceAuthorizationEndpoint, form)
	if err != nil {
		return a, err
	}
	if err := json.Unmarshal(body, &a); err != nil {
		return a, fmt.Errorf("decode device authorization response: %w", err)
	}
	if a.DeviceCode == "" || a.UserCode == "" || a.VerificationURI == "" {
		return a, fmt.Errorf("device authorization response missing required fields: %s", truncate(string(body), 200))
	}
	if a.Interval <= 0 {
		a.Interval = 5 // RFC 8628 §3.2 default.
	}
	return a, nil
}

// Poll makes one token request for deviceCode. While the user has not
// finished, it returns an *oauth.OAuthError whose Code is
// authorization_pending or slow_down. Pass the error to NextPoll to decide
// what to do next.
func Poll(ctx context.Context, c *oauth.Client, deviceCode string) (oauth.Token, error) {
	return c.Token(ctx, url.Values{
		"grant_type":  {GrantType},
		"device_code": {deviceCode},
	})
}

// Step is what to do after a poll response.
type Step struct {
	// Wait is how long to wait before polling again. It is set only when
	// Done is false and Err is nil.
	Wait time.Duration
	// Done reports that a token was issued.
	Done bool
	// Err, if set, means stop polling: the user denied the request, the
	// device code expired, or the request failed another way.
	Err error
}

// NextPoll decides what to do after a poll that returned err, given the
// current polling interval.
func NextPoll(err error, interval time.Duration) Step {
	if err == nil {
		return Step{Done: true}
	}
	switch oauth.ErrorCode(err) {
	case ErrAuthorizationPending:
		return Step{Wait: interval}
	case ErrSlowDown:
		return Step{Wait: interval + SlowDownStep}
	case ErrAccessDenied:
		return Step{Err: fmt.Errorf("the user denied the request: %w", err)}
	case ErrExpiredToken:
		return Step{Err: fmt.Errorf("the device code expired: %w", err)}
	default:
		return Step{Err: err}
	}
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
