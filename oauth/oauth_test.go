package oauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// fakeProvider serves a discovery document without a device authorization
// endpoint, a token endpoint that issues a token for grant_type=test, and a
// userinfo endpoint.
func fakeProvider(t *testing.T, authMethods []string, checkAuth func(*http.Request)) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"issuer":                                srv.URL,
			"token_endpoint":                        srv.URL + "/token",
			"userinfo_endpoint":                     srv.URL + "/userinfo",
			"token_endpoint_auth_methods_supported": authMethods,
		})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		checkAuth(r)
		checkResources(t, r)
		if r.PostFormValue("grant_type") != "test" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unsupported_grant_type"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"access_token": "at", "token_type": "Bearer", "expires_in": 3600,
			"id_token": jwt(map[string]any{"sub": "user_1"}), "custom": "kept",
		})
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer at" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_token"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"sub": "user_1"})
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestClient(t *testing.T) {
	const id, secret = "client:1", "s3cr+t"
	tests := []struct {
		name        string
		secret      string
		authMethods []string
		wantMethod  string
		checkAuth   func(t *testing.T, r *http.Request)
	}{
		{
			name:       "basic encodes credentials",
			secret:     secret,
			wantMethod: "client_secret_basic",
			checkAuth: func(t *testing.T, r *http.Request) {
				want := "Basic " + base64.StdEncoding.EncodeToString([]byte("client%3A1:s3cr%2Bt"))
				if got := r.Header.Get("Authorization"); got != want {
					t.Errorf("Authorization = %q, want %q", got, want)
				}
				if r.PostFormValue("client_secret") != "" {
					t.Error("client_secret sent in body with basic auth")
				}
			},
		},
		{
			name:        "post when basic unsupported",
			secret:      secret,
			authMethods: []string{"client_secret_post"},
			wantMethod:  "client_secret_post",
			checkAuth: func(t *testing.T, r *http.Request) {
				if r.Header.Get("Authorization") != "" {
					t.Error("Authorization header sent with client_secret_post")
				}
				if r.PostFormValue("client_id") != id || r.PostFormValue("client_secret") != secret {
					t.Errorf("body credentials = %q/%q", r.PostFormValue("client_id"), r.PostFormValue("client_secret"))
				}
			},
		},
		{
			name:       "public client",
			wantMethod: "none",
			checkAuth: func(t *testing.T, r *http.Request) {
				if r.Header.Get("Authorization") != "" || r.PostFormValue("client_secret") != "" {
					t.Error("credentials sent for public client")
				}
				if r.PostFormValue("client_id") != id {
					t.Errorf("client_id = %q, want %q", r.PostFormValue("client_id"), id)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := fakeProvider(t, tt.authMethods, func(r *http.Request) { tt.checkAuth(t, r) })
			ctx := context.Background()

			md, err := Discover(ctx, srv.Client(), srv.URL+"/.well-known/openid-configuration")
			if err != nil {
				t.Fatalf("Discover: %v", err)
			}
			c := &Client{HTTP: srv.Client(), ClientID: id, ClientSecret: tt.secret, Metadata: md, Resources: wantResources}
			if got := c.AuthMethod(); got != tt.wantMethod {
				t.Errorf("AuthMethod = %q, want %q", got, tt.wantMethod)
			}

			tok, err := c.Token(ctx, url.Values{"grant_type": {"test"}})
			if err != nil {
				t.Fatalf("Token: %v", err)
			}
			if tok.AccessToken != "at" || tok.Raw["custom"] != "kept" {
				t.Errorf("token = %+v, want access_token at and raw custom field", tok)
			}
			claims, err := DecodeJWTClaims(tok.IDToken)
			if err != nil || claims["sub"] != "user_1" {
				t.Errorf("DecodeJWTClaims = %v, %v", claims, err)
			}

			info, err := c.UserInfo(ctx, tok.AccessToken)
			if err != nil || info["sub"] != "user_1" {
				t.Errorf("UserInfo = %v, %v", info, err)
			}
		})
	}
}

func TestTokenError(t *testing.T) {
	srv := fakeProvider(t, nil, func(*http.Request) {})
	c := &Client{HTTP: srv.Client(), ClientID: "id", Metadata: Metadata{TokenEndpoint: srv.URL + "/token"}, Resources: wantResources}
	_, err := c.Token(context.Background(), url.Values{"grant_type": {"other"}})
	if ErrorCode(err) != "unsupported_grant_type" {
		t.Fatalf("Token error = %v, want unsupported_grant_type", err)
	}
}

func TestExchangeRecordsRedactedForm(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
	}))
	defer srv.Close()
	var got Exchange
	c := &Client{
		HTTP: srv.Client(), ClientID: "id", ClientSecret: "s3cret",
		Metadata:   Metadata{TokenEndpoint: srv.URL, TokenEndpointAuthMethodsSupported: []string{"client_secret_post"}},
		Resources:  []string{"https://api.example.com"},
		OnExchange: func(ex Exchange) { got = ex },
	}
	_, _ = c.Token(context.Background(), url.Values{"code": {"abc"}})
	if got.Form.Get("client_secret") != Redacted {
		t.Errorf("client_secret = %q, want %q", got.Form.Get("client_secret"), Redacted)
	}
	if got.Form.Get("resource") != "https://api.example.com" || got.Form.Get("code") != "abc" {
		t.Errorf("Form = %v, want resource and code", got.Form)
	}

	c.Metadata.TokenEndpointAuthMethodsSupported = nil
	_, _ = c.Token(context.Background(), url.Values{"code": {"abc"}})
	if got.AuthScheme != "Basic" || got.Form.Has("client_secret") {
		t.Errorf("AuthScheme = %q, Form = %v, want Basic without client_secret", got.AuthScheme, got.Form)
	}
}

func TestDiscover(t *testing.T) {
	tests := []struct {
		name    string
		doc     map[string]any
		wantErr string
	}{
		{name: "device endpoint optional", doc: map[string]any{"token_endpoint": "https://x/token"}},
		{name: "token endpoint required", doc: map[string]any{"issuer": "https://x"}, wantErr: "token_endpoint"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writeJSON(w, http.StatusOK, tt.doc)
			}))
			defer srv.Close()
			_, err := Discover(context.Background(), srv.Client(), srv.URL)
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("Discover: %v", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Fatalf("Discover error = %v, want one mentioning %s", err, tt.wantErr)
			}
		})
	}
}

func TestOAuthErrorNonJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream exploded", http.StatusBadGateway)
	}))
	defer srv.Close()
	c := &Client{HTTP: srv.Client(), ClientID: "id", Metadata: Metadata{TokenEndpoint: srv.URL}}
	_, err := c.Token(context.Background(), url.Values{})
	if ErrorCode(err) != "" || !strings.Contains(err.Error(), "HTTP 502") {
		t.Fatalf("Token error = %v, want HTTP 502 without OAuth code", err)
	}
}

var wantResources = []string{"https://api.example.com", "urn:example:other"}

func checkResources(t *testing.T, r *http.Request) {
	t.Helper()
	if err := r.ParseForm(); err != nil {
		t.Fatal(err)
	}
	if got := r.PostForm["resource"]; !slices.Equal(got, wantResources) {
		t.Errorf("%s resource = %q, want %q", r.URL.Path, got, wantResources)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func jwt(claims map[string]any) string {
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return enc(map[string]any{"alg": "none"}) + "." + enc(claims) + ".sig"
}

func TestIntrospect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, secret, ok := r.BasicAuth(); !ok || id != "id" || secret != "s3cret" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "request_unauthorized"})
			return
		}
		if r.PostFormValue("token_type_hint") != HintAccessToken {
			t.Errorf("token_type_hint = %q, want %q", r.PostFormValue("token_type_hint"), HintAccessToken)
		}
		if r.PostForm.Has("resource") {
			t.Errorf("resource sent to introspection: %q", r.PostForm["resource"])
		}
		switch r.PostFormValue("token") {
		case "oat_live":
			writeJSON(w, http.StatusOK, map[string]any{"active": true, "sub": "user_1", "scope": "openid"})
		case "no_active":
			writeJSON(w, http.StatusOK, map[string]any{"sub": "user_1"})
		default:
			writeJSON(w, http.StatusOK, map[string]any{"active": false})
		}
	}))
	defer srv.Close()
	c := &Client{
		HTTP: srv.Client(), ClientID: "id", ClientSecret: "s3cret",
		Metadata:  Metadata{IntrospectionEndpoint: srv.URL},
		Resources: []string{"https://api.example.com"},
	}
	ctx := context.Background()

	in, err := c.Introspect(ctx, "oat_live", HintAccessToken)
	if err != nil || !in.Active || in.Raw["sub"] != "user_1" {
		t.Errorf("Introspect active token = %+v, %v", in, err)
	}
	in, err = c.Introspect(ctx, "oat_revoked", HintAccessToken)
	if err != nil || in.Active {
		t.Errorf("Introspect revoked token = %+v, %v, want inactive", in, err)
	}
	if _, err := c.Introspect(ctx, "no_active", HintAccessToken); err == nil || !strings.Contains(err.Error(), "active") {
		t.Errorf("Introspect without active field error = %v", err)
	}

	public := &Client{HTTP: srv.Client(), ClientID: "id", Metadata: c.Metadata}
	if _, err := public.Introspect(ctx, "oat_live", HintAccessToken); ErrorCode(err) != "request_unauthorized" {
		t.Errorf("Introspect as public client error = %v, want request_unauthorized", err)
	}

	c.Metadata.IntrospectionEndpoint = ""
	if _, err := c.Introspect(ctx, "oat_live", ""); err == nil || !strings.Contains(err.Error(), "introspection_endpoint") {
		t.Errorf("Introspect without endpoint error = %v", err)
	}
}

func TestOAuthErrorMessage(t *testing.T) {
	tests := []struct {
		err  OAuthError
		want string
	}{
		{OAuthError{Status: 400, Code: "invalid_grant", Description: "expired"}, "invalid_grant: expired (HTTP 400)"},
		{OAuthError{Status: 400, Code: "invalid_grant"}, "invalid_grant (HTTP 400)"},
		{OAuthError{Code: "access_denied", Description: "user declined"}, "access_denied: user declined"},
		{OAuthError{Status: 502, Body: "upstream exploded"}, "HTTP 502: upstream exploded"},
	}
	for _, tt := range tests {
		if got := tt.err.Error(); got != tt.want {
			t.Errorf("Error() = %q, want %q", got, tt.want)
		}
	}
}
