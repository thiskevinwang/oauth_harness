package deviceflow

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// fakeProvider serves a discovery document and a device flow whose token
// endpoint answers pending, then slow_down, then a token.
func fakeProvider(t *testing.T, authMethods []string, checkAuth func(*http.Request)) *httptest.Server {
	t.Helper()
	polls := 0
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"issuer":                                srv.URL,
			"device_authorization_endpoint":         srv.URL + "/device",
			"token_endpoint":                        srv.URL + "/token",
			"userinfo_endpoint":                     srv.URL + "/userinfo",
			"token_endpoint_auth_methods_supported": authMethods,
		})
	})
	mux.HandleFunc("POST /device", func(w http.ResponseWriter, r *http.Request) {
		checkAuth(r)
		checkResources(t, r)
		if got := r.PostFormValue("scope"); got != "openid email" {
			t.Errorf("scope = %q, want %q", got, "openid email")
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"device_code":      "dev-123",
			"user_code":        "ABCD-EFGH",
			"verification_uri": srv.URL + "/activate",
			"expires_in":       600,
		})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		checkAuth(r)
		checkResources(t, r)
		if r.PostFormValue("grant_type") != GrantType || r.PostFormValue("device_code") != "dev-123" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
			return
		}
		polls++
		switch polls {
		case 1:
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": ErrAuthorizationPending})
		case 2:
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": ErrSlowDown})
		default:
			writeJSON(w, http.StatusOK, map[string]any{
				"access_token": "at", "token_type": "Bearer", "expires_in": 3600,
				"id_token": jwt(map[string]any{"sub": "user_1"}), "custom": "kept",
			})
		}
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

func TestFlow(t *testing.T) {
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

			d, err := Discover(ctx, srv.Client(), srv.URL+"/.well-known/openid-configuration")
			if err != nil {
				t.Fatalf("Discover: %v", err)
			}
			c := &Client{HTTP: srv.Client(), ClientID: id, ClientSecret: tt.secret, Discovery: d, Resources: wantResources}
			if got := c.AuthMethod(); got != tt.wantMethod {
				t.Errorf("AuthMethod = %q, want %q", got, tt.wantMethod)
			}

			da, err := c.RequestDeviceCode(ctx, []string{"openid", "email"})
			if err != nil {
				t.Fatalf("RequestDeviceCode: %v", err)
			}
			if da.UserCode != "ABCD-EFGH" || da.Interval != 5 {
				t.Errorf("device authorization = %+v, want user code ABCD-EFGH and default interval 5", da)
			}

			for _, want := range []string{ErrAuthorizationPending, ErrSlowDown} {
				if _, err := c.PollToken(ctx, da.DeviceCode); ErrorCode(err) != want {
					t.Fatalf("PollToken error = %v, want %s", err, want)
				}
			}
			tok, err := c.PollToken(ctx, da.DeviceCode)
			if err != nil {
				t.Fatalf("PollToken: %v", err)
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

func TestExchangeRecordsRedactedForm(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": ErrAuthorizationPending})
	}))
	defer srv.Close()
	var got Exchange
	c := &Client{
		HTTP: srv.Client(), ClientID: "id", ClientSecret: "s3cret",
		Discovery:  Discovery{TokenEndpoint: srv.URL, TokenEndpointAuthMethodsSupported: []string{"client_secret_post"}},
		Resources:  []string{"https://api.example.com"},
		OnExchange: func(ex Exchange) { got = ex },
	}
	_, _ = c.PollToken(context.Background(), "dev")
	if got.Form.Get("client_secret") != Redacted {
		t.Errorf("client_secret = %q, want %q", got.Form.Get("client_secret"), Redacted)
	}
	if got.Form.Get("resource") != "https://api.example.com" || got.Form.Get("device_code") != "dev" {
		t.Errorf("Form = %v, want resource and device_code", got.Form)
	}

	c.Discovery.TokenEndpointAuthMethodsSupported = nil
	_, _ = c.PollToken(context.Background(), "dev")
	if got.AuthScheme != "Basic" || got.Form.Has("client_secret") {
		t.Errorf("AuthScheme = %q, Form = %v, want Basic without client_secret", got.AuthScheme, got.Form)
	}
}

func TestDiscoverRequiresDeviceEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"token_endpoint": "https://x/token"})
	}))
	defer srv.Close()
	_, err := Discover(context.Background(), srv.Client(), srv.URL)
	if err == nil || !strings.Contains(err.Error(), "device_authorization_endpoint") {
		t.Fatalf("Discover error = %v, want missing device_authorization_endpoint", err)
	}
}

func TestOAuthErrorNonJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream exploded", http.StatusBadGateway)
	}))
	defer srv.Close()
	c := &Client{HTTP: srv.Client(), ClientID: "id", Discovery: Discovery{TokenEndpoint: srv.URL}}
	_, err := c.PollToken(context.Background(), "dev")
	if ErrorCode(err) != "" || !strings.Contains(err.Error(), "HTTP 502") {
		t.Fatalf("PollToken error = %v, want HTTP 502 without OAuth code", err)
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
