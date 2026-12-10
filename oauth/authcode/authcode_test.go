package authcode

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/thiskevinwang/oauth_harness/oauth"
)

func TestPKCEFromVerifier(t *testing.T) {
	// Expected value from:
	// printf %s VERIFIER | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '='
	p := PKCEFromVerifier("dBjftJeZ4CVP-mJ92ZXkjxMvSHC5dTaxE6K5Ap7hOBk")
	if want := "GPLSIkh7q4SCCtLowZ3Iu0vHY_vS-MMs7lO5p-nTG-A"; p.Challenge != want {
		t.Errorf("challenge = %q, want %q", p.Challenge, want)
	}
	n, err := NewPKCE()
	if err != nil || len(n.Verifier) < 43 || PKCEFromVerifier(n.Verifier) != n {
		t.Errorf("NewPKCE = %+v, %v; want a verifier of at least 43 characters and its challenge", n, err)
	}
}

func TestAuthorizationURL(t *testing.T) {
	c := &oauth.Client{
		ClientID:  "https://client.example.com/oauth-client.json",
		Metadata:  oauth.Metadata{AuthorizationEndpoint: "https://issuer.example.com/oauth/authorize?prompt=consent"},
		Resources: []string{"https://api.example.com"},
	}
	p := PKCEFromVerifier("verifier")
	tests := []struct {
		name string
		pkce *PKCE
		want url.Values
	}{
		{
			name: "pkce",
			pkce: &p,
			want: url.Values{
				"prompt": {"consent"}, "response_type": {"code"}, "client_id": {c.ClientID},
				"redirect_uri": {"https://client.example.com/callback"}, "state": {"st"}, "scope": {"openid email"},
				"code_challenge": {p.Challenge}, "code_challenge_method": {"S256"}, "resource": {"https://api.example.com"},
			},
		},
		{
			name: "no pkce",
			want: url.Values{
				"prompt": {"consent"}, "response_type": {"code"}, "client_id": {c.ClientID},
				"redirect_uri": {"https://client.example.com/callback"}, "state": {"st"}, "scope": {"openid email"},
				"resource": {"https://api.example.com"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, err := AuthorizationURL(c, Request{
				RedirectURI: "https://client.example.com/callback",
				Scopes:      []string{"openid", "email"},
				State:       "st",
				PKCE:        tt.pkce,
			})
			if err != nil {
				t.Fatal(err)
			}
			u, _ := url.Parse(raw)
			if u.Host != "issuer.example.com" || u.Path != "/oauth/authorize" {
				t.Errorf("URL = %s, want the authorization endpoint", raw)
			}
			if got := u.Query(); got.Encode() != tt.want.Encode() {
				t.Errorf("query = %v\nwant    %v", got, tt.want)
			}
		})
	}

	if _, err := AuthorizationURL(&oauth.Client{}, Request{}); err == nil {
		t.Error("AuthorizationURL without authorization_endpoint succeeded")
	}
}

func TestParseCallback(t *testing.T) {
	const issuer = "https://issuer.example.com"
	tests := []struct {
		name        string
		query       string
		issRequired bool
		wantCode    string
		wantErr     string
		wantOAuth   string
	}{
		{name: "code", query: "code=abc&state=st", wantCode: "abc"},
		{name: "code with iss", query: "code=abc&state=st&iss=" + url.QueryEscape(issuer), issRequired: true, wantCode: "abc"},
		{name: "state mismatch", query: "code=abc&state=other", wantErr: "state"},
		{name: "wrong iss", query: "code=abc&state=st&iss=https://evil.example.com", wantErr: "iss"},
		{name: "missing required iss", query: "code=abc&state=st", issRequired: true, wantErr: "iss"},
		{name: "error response", query: "error=invalid_request&error_description=code_challenge+required&state=st", wantOAuth: "invalid_request"},
		{name: "neither", query: "state=st", wantErr: "neither"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			q, _ := url.ParseQuery(tt.query)
			code, err := ParseCallback(q, "st", issuer, tt.issRequired)
			switch {
			case tt.wantOAuth != "":
				var oe *oauth.OAuthError
				if !errors.As(err, &oe) || oe.Code != tt.wantOAuth || !strings.Contains(err.Error(), "code_challenge required") {
					t.Errorf("err = %v, want OAuth error %s with its description", err, tt.wantOAuth)
				}
			case tt.wantErr != "":
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("err = %v, want one mentioning %q", err, tt.wantErr)
				}
			case err != nil || code != tt.wantCode:
				t.Errorf("ParseCallback = %q, %v; want %q", code, err, tt.wantCode)
			}
		})
	}
}

func TestExchange(t *testing.T) {
	var got url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		got = r.PostForm
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer"})
	}))
	defer srv.Close()
	c := &oauth.Client{HTTP: srv.Client(), ClientID: "https://client.example.com/oauth-client.json", Metadata: oauth.Metadata{TokenEndpoint: srv.URL}}

	tok, err := Exchange(context.Background(), c, "abc", "https://client.example.com/callback", "verifier")
	if err != nil || tok.AccessToken != "at" {
		t.Fatalf("Exchange = %+v, %v", tok, err)
	}
	want := url.Values{
		"grant_type": {"authorization_code"}, "code": {"abc"}, "redirect_uri": {"https://client.example.com/callback"},
		"code_verifier": {"verifier"}, "client_id": {c.ClientID},
	}
	if got.Encode() != want.Encode() {
		t.Errorf("form = %v\nwant   %v", got, want)
	}

	if _, err := Exchange(context.Background(), c, "abc", "https://client.example.com/callback", ""); err != nil || got.Has("code_verifier") {
		t.Errorf("Exchange without verifier: err %v, form %v; want no code_verifier", err, got)
	}
}
