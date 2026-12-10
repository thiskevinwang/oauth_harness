// Package authcode implements the client side of the OAuth 2.0 Authorization
// Code Grant (RFC 6749 §4.1) with PKCE (RFC 7636).
package authcode

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/thiskevinwang/oauth_harness/oauth"
)

// GrantType is the grant_type value for authorization code token requests.
const GrantType = "authorization_code"

// MethodS256 is the PKCE code challenge method this package uses.
const MethodS256 = "S256"

// PKCE is a code verifier and its S256 challenge (RFC 7636 §4).
type PKCE struct {
	Verifier  string
	Challenge string
}

// NewPKCE returns a random code verifier and its S256 challenge.
func NewPKCE() (PKCE, error) {
	verifier, err := randomString(32)
	if err != nil {
		return PKCE{}, err
	}
	return PKCEFromVerifier(verifier), nil
}

// PKCEFromVerifier derives the S256 challenge for verifier.
func PKCEFromVerifier(verifier string) PKCE {
	sum := sha256.Sum256([]byte(verifier))
	return PKCE{Verifier: verifier, Challenge: base64.RawURLEncoding.EncodeToString(sum[:])}
}

// NewState returns a random state value for an authorization request.
func NewState() (string, error) {
	return randomString(16)
}

func randomString(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Request describes an authorization request.
type Request struct {
	RedirectURI string
	Scopes      []string
	State       string
	// PKCE, if set, adds an S256 code challenge.
	PKCE *PKCE
}

// AuthorizationURL returns the URL to open in the browser. It adds the
// client's resource indicators (RFC 8707).
func AuthorizationURL(c *oauth.Client, r Request) (string, error) {
	endpoint := c.Metadata.AuthorizationEndpoint
	if endpoint == "" {
		return "", errors.New("discovery document has no authorization_endpoint")
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", fmt.Errorf("parse authorization_endpoint: %w", err)
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", c.ClientID)
	q.Set("redirect_uri", r.RedirectURI)
	q.Set("state", r.State)
	if len(r.Scopes) > 0 {
		q.Set("scope", strings.Join(r.Scopes, " "))
	}
	if r.PKCE != nil {
		q.Set("code_challenge", r.PKCE.Challenge)
		q.Set("code_challenge_method", MethodS256)
	}
	for _, res := range c.Resources {
		q.Add("resource", res)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// ParseCallback checks the query of a redirect to the client and returns the
// authorization code. An error response (RFC 6749 §4.1.2.1) returns an
// *oauth.OAuthError with Status 0.
//
// When the response carries iss (RFC 9207), it must equal issuer. When
// issRequired is set, as it is when the server advertises
// authorization_response_iss_parameter_supported, iss must be present.
func ParseCallback(q url.Values, state, issuer string, issRequired bool) (string, error) {
	if got := q.Get("state"); got != state {
		return "", fmt.Errorf("state %q does not match the request's state", got)
	}
	if iss := q.Get("iss"); iss != "" || issRequired {
		if iss != issuer {
			return "", fmt.Errorf("iss %q does not match the issuer %q", iss, issuer)
		}
	}
	if code := q.Get("error"); code != "" {
		return "", &oauth.OAuthError{Code: code, Description: q.Get("error_description")}
	}
	code := q.Get("code")
	if code == "" {
		return "", errors.New("redirect has neither code nor error")
	}
	return code, nil
}

// Exchange redeems code at the token endpoint. verifier is the PKCE code
// verifier, or "" when the request had no code challenge.
func Exchange(ctx context.Context, c *oauth.Client, code, redirectURI, verifier string) (oauth.Token, error) {
	form := url.Values{
		"grant_type":   {GrantType},
		"code":         {code},
		"redirect_uri": {redirectURI},
	}
	if verifier != "" {
		form.Set("code_verifier", verifier)
	}
	return c.Token(ctx, form)
}
