// Package deviceflow implements the client side of the OAuth 2.0 Device
// Authorization Grant (RFC 8628) against an OpenID Connect provider.
package deviceflow

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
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

// Discovery holds the OpenID provider metadata fields this client uses.
type Discovery struct {
	Issuer                            string   `json:"issuer"`
	DeviceAuthorizationEndpoint       string   `json:"device_authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	UserinfoEndpoint                  string   `json:"userinfo_endpoint"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
}

// DeviceAuthorization is the device authorization endpoint response.
type DeviceAuthorization struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// Token is a successful token endpoint response. Raw keeps every field the
// server returned, including ones not modeled here.
type Token struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	Scope        string `json:"scope"`

	Raw map[string]any `json:"-"`
}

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

// Exchange records one HTTP round trip for display.
type Exchange struct {
	Method string
	URL    string
	// Form is the request body sent, with client_secret redacted.
	Form url.Values
	// AuthScheme is the Authorization header's scheme, such as "Basic" or
	// "Bearer", or "" when the header was not sent.
	AuthScheme string
	Status     int
	Duration   time.Duration
	Err        error
}

// Redacted replaces secret values in display output.
const Redacted = "[redacted]"

// Client talks to the provider's endpoints.
type Client struct {
	HTTP         *http.Client
	ClientID     string
	ClientSecret string
	Discovery    Discovery

	// Resources are sent as RFC 8707 resource indicators on the device
	// authorization and token requests.
	Resources []string

	// OnExchange, if set, is called after every HTTP request.
	OnExchange func(Exchange)
}

// Discover fetches the OpenID provider metadata document at discoveryURL.
func Discover(ctx context.Context, hc *http.Client, discoveryURL string) (Discovery, error) {
	var d Discovery
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return d, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return d, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return d, err
	}
	if resp.StatusCode != http.StatusOK {
		return d, fmt.Errorf("discovery returned HTTP %d: %s", resp.StatusCode, truncate(string(body), 200))
	}
	if err := json.Unmarshal(body, &d); err != nil {
		return d, fmt.Errorf("decode discovery document: %w", err)
	}
	if d.DeviceAuthorizationEndpoint == "" {
		return d, errors.New("discovery document has no device_authorization_endpoint")
	}
	if d.TokenEndpoint == "" {
		return d, errors.New("discovery document has no token_endpoint")
	}
	return d, nil
}

// AuthMethod returns the client authentication method the client uses:
// "none" without a secret, otherwise client_secret_basic unless the provider
// only advertises client_secret_post.
func (c *Client) AuthMethod() string {
	if c.ClientSecret == "" {
		return "none"
	}
	methods := c.Discovery.TokenEndpointAuthMethodsSupported
	if len(methods) == 0 || slices.Contains(methods, "client_secret_basic") {
		return "client_secret_basic"
	}
	if slices.Contains(methods, "client_secret_post") {
		return "client_secret_post"
	}
	return "client_secret_basic"
}

// RequestDeviceCode starts the flow at the device authorization endpoint.
func (c *Client) RequestDeviceCode(ctx context.Context, scopes []string) (DeviceAuthorization, error) {
	form := url.Values{}
	if len(scopes) > 0 {
		form.Set("scope", strings.Join(scopes, " "))
	}
	var da DeviceAuthorization
	body, err := c.postForm(ctx, c.Discovery.DeviceAuthorizationEndpoint, form)
	if err != nil {
		return da, err
	}
	if err := json.Unmarshal(body, &da); err != nil {
		return da, fmt.Errorf("decode device authorization response: %w", err)
	}
	if da.DeviceCode == "" || da.UserCode == "" || da.VerificationURI == "" {
		return da, fmt.Errorf("device authorization response missing required fields: %s", truncate(string(body), 200))
	}
	if da.Interval <= 0 {
		da.Interval = 5 // RFC 8628 §3.2 default.
	}
	return da, nil
}

// PollToken makes one token request for deviceCode. While the user has not
// finished, it returns an *OAuthError whose Code is authorization_pending or
// slow_down.
func (c *Client) PollToken(ctx context.Context, deviceCode string) (Token, error) {
	form := url.Values{
		"grant_type":  {GrantType},
		"device_code": {deviceCode},
	}
	var tok Token
	body, err := c.postForm(ctx, c.Discovery.TokenEndpoint, form)
	if err != nil {
		return tok, err
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		return tok, fmt.Errorf("decode token response: %w", err)
	}
	if err := json.Unmarshal(body, &tok.Raw); err != nil {
		return tok, fmt.Errorf("decode token response: %w", err)
	}
	if tok.AccessToken == "" {
		return tok, fmt.Errorf("token response has no access_token: %s", truncate(string(body), 200))
	}
	return tok, nil
}

// UserInfo calls the userinfo endpoint with accessToken.
func (c *Client) UserInfo(ctx context.Context, accessToken string) (map[string]any, error) {
	if c.Discovery.UserinfoEndpoint == "" {
		return nil, errors.New("discovery document has no userinfo_endpoint")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Discovery.UserinfoEndpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	body, err := c.do(req, nil)
	if err != nil {
		return nil, err
	}
	var info map[string]any
	if err := json.Unmarshal(body, &info); err != nil {
		return nil, fmt.Errorf("decode userinfo response: %w", err)
	}
	return info, nil
}

func (c *Client) postForm(ctx context.Context, endpoint string, form url.Values) ([]byte, error) {
	form.Set("client_id", c.ClientID)
	for _, r := range c.Resources {
		form.Add("resource", r)
	}
	method := c.AuthMethod()
	if method == "client_secret_post" {
		form.Set("client_secret", c.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if method == "client_secret_basic" {
		// RFC 6749 §2.3.1: form-encode the credentials before Basic encoding.
		creds := url.QueryEscape(c.ClientID) + ":" + url.QueryEscape(c.ClientSecret)
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(creds)))
	}
	return c.do(req, form)
}

// do sends req and returns the body of a 2xx response. form is the request
// body, recorded for display.
func (c *Client) do(req *http.Request, form url.Values) ([]byte, error) {
	start := time.Now()
	ex := Exchange{Method: req.Method, URL: req.URL.String(), Form: redactForm(form)}
	if scheme, _, ok := strings.Cut(req.Header.Get("Authorization"), " "); ok {
		ex.AuthScheme = scheme
	}
	defer func() {
		ex.Duration = time.Since(start)
		if c.OnExchange != nil {
			c.OnExchange(ex)
		}
	}()

	resp, err := c.HTTP.Do(req)
	if err != nil {
		ex.Err = err
		return nil, err
	}
	defer resp.Body.Close()
	ex.Status = resp.StatusCode
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		ex.Err = err
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		oe := &OAuthError{Status: resp.StatusCode, Body: string(body)}
		_ = json.Unmarshal(body, oe) // Non-JSON bodies leave Code empty.
		ex.Err = oe
		return nil, oe
	}
	return body, nil
}

func redactForm(form url.Values) url.Values {
	if form == nil {
		return nil
	}
	out := make(url.Values, len(form))
	for k, vs := range form {
		out[k] = slices.Clone(vs)
		if k == "client_secret" {
			for i := range out[k] {
				out[k][i] = Redacted
			}
		}
	}
	return out
}

// DecodeJWTClaims returns the payload of a JWT without verifying its
// signature. It returns an error for tokens that are not JWTs.
func DecodeJWTClaims(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode JWT payload: %w", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("decode JWT claims: %w", err)
	}
	return claims, nil
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
