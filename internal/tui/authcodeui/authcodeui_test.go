package authcodeui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/thiskevinwang/oauth_harness/internal/clienthost"
	"github.com/thiskevinwang/oauth_harness/internal/config"
	"github.com/thiskevinwang/oauth_harness/internal/tui"
	"github.com/thiskevinwang/oauth_harness/oauth"
)

const redirectURI = "http://127.0.0.1:8976" + clienthost.CallbackPath

// setup returns a registered-client flow and a session whose token endpoint
// records the last form it received.
func setup(t *testing.T, pkce bool) (Flow, *tui.Session, *url.Values) {
	t.Helper()
	var form url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		form = r.PostForm
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer"})
	}))
	t.Cleanup(srv.Close)
	host, err := clienthost.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { host.Close() })

	s := &tui.Session{
		Config: config.Config{Scopes: []string{"openid"}},
		Client: &oauth.Client{
			HTTP:     srv.Client(),
			ClientID: "registered_client",
			Metadata: oauth.Metadata{
				Issuer:                "https://issuer.example.com",
				AuthorizationEndpoint: "https://issuer.example.com/oauth/authorize",
				TokenEndpoint:         srv.URL,
			},
		},
	}
	return New(Options{Server: host, PKCE: pkce, RedirectURI: redirectURI}), s, &form
}

func start(t *testing.T, f Flow, s *tui.Session) (Flow, url.Values) {
	t.Helper()
	next, cmd := f.Start(s)
	f = next.(Flow)
	if f.phase != phaseAuthorizing || cmd == nil {
		t.Fatalf("after Start: phase %d, cmd %v; want authorizing with a redirect reader", f.phase, cmd)
	}
	u, err := url.Parse(f.authURL)
	if err != nil {
		t.Fatal(err)
	}
	return f, u.Query()
}

func TestRegisteredClientFlow(t *testing.T) {
	f, s, form := setup(t, true)
	f, q := start(t, f, s)
	if q.Get("client_id") != "registered_client" || q.Get("redirect_uri") != redirectURI || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("authorization request = %v", q)
	}

	next, cmd := f.Update(s, callbackMsg{query: url.Values{"code": {"abc"}, "state": {q.Get("state")}}})
	f = next.(Flow)
	if f.phase != phaseExchanging || cmd == nil {
		t.Fatalf("after redirect: phase %d; want exchanging", f.phase)
	}
	f.Update(s, cmd())
	if tok, stage, err := s.Outcome(); tok == nil || tok.AccessToken != "at" {
		t.Fatalf("outcome = %v, %q, %v; want a token", tok, stage, err)
	}
	if form.Get("code") != "abc" || form.Get("code_verifier") != f.pkce.Verifier || form.Get("redirect_uri") != redirectURI {
		t.Errorf("token request form = %v", *form)
	}
}

func TestRedirectWithUnknownStateIsIgnored(t *testing.T) {
	f, s, _ := setup(t, true)
	f, _ = start(t, f, s)
	f.waiting = false // The reader returned this redirect.
	next, cmd := f.Update(s, callbackMsg{query: url.Values{"code": {"abc"}, "state": {"stale"}}})
	f = next.(Flow)
	if f.phase != phaseAuthorizing || cmd == nil {
		t.Fatalf("after stale redirect: phase %d, cmd %v; want still authorizing with a new reader", f.phase, cmd)
	}
	if tok, _, err := s.Outcome(); tok != nil || err != nil {
		t.Fatalf("stale redirect produced an outcome: %v, %v", tok, err)
	}
}

func TestErrorRedirectWithoutPKCE(t *testing.T) {
	f, s, _ := setup(t, false)
	f, q := start(t, f, s)
	if q.Has("code_challenge") {
		t.Fatalf("code_challenge sent with PKCE off: %v", q)
	}
	f.Update(s, callbackMsg{query: url.Values{
		"error": {"invalid_request"}, "error_description": {"PKCE is required"}, "state": {q.Get("state")},
	}})
	_, stage, err := s.Outcome()
	if stage != "authorization" || err == nil || !strings.Contains(err.Error(), "PKCE is off") {
		t.Fatalf("outcome = %q, %v; want an authorization failure noting PKCE is off", stage, err)
	}
}
