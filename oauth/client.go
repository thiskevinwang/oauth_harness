// Package oauth is the client-side OAuth 2.0 and OpenID Connect code shared by
// every flow: discovery, client authentication, form posts to provider
// endpoints, token responses, and a record of each HTTP request.
//
// Each grant type lives in its own subpackage built on Client.PostForm and
// Client.Token.
package oauth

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

// Client talks to the provider's endpoints.
type Client struct {
	HTTP         *http.Client
	ClientID     string
	ClientSecret string
	Metadata     Metadata

	// Resources are sent as RFC 8707 resource indicators on every form post.
	Resources []string

	// OnExchange, if set, is called after every HTTP request.
	OnExchange func(Exchange)
}

// AuthMethod returns the client authentication method the client uses:
// "none" without a secret, otherwise client_secret_basic unless the provider
// only advertises client_secret_post.
func (c *Client) AuthMethod() string {
	if c.ClientSecret == "" {
		return "none"
	}
	methods := c.Metadata.TokenEndpointAuthMethodsSupported
	if len(methods) == 0 || slices.Contains(methods, "client_secret_basic") {
		return "client_secret_basic"
	}
	if slices.Contains(methods, "client_secret_post") {
		return "client_secret_post"
	}
	return "client_secret_basic"
}

// PostForm posts form to endpoint with client authentication and resource
// indicators added, and returns the body of a 2xx response. Other responses
// return an *OAuthError.
func (c *Client) PostForm(ctx context.Context, endpoint string, form url.Values) ([]byte, error) {
	for _, r := range c.Resources {
		form.Add("resource", r)
	}
	return c.post(ctx, endpoint, form)
}

// post posts form to endpoint with client authentication added.
func (c *Client) post(ctx context.Context, endpoint string, form url.Values) ([]byte, error) {
	form.Set("client_id", c.ClientID)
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

// Token posts form to the token endpoint and decodes the token response.
func (c *Client) Token(ctx context.Context, form url.Values) (Token, error) {
	var tok Token
	body, err := c.PostForm(ctx, c.Metadata.TokenEndpoint, form)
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
	if c.Metadata.UserinfoEndpoint == "" {
		return nil, errors.New("discovery document has no userinfo_endpoint")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Metadata.UserinfoEndpoint, nil)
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
