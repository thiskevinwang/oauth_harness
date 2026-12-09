package devicecode

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/thiskevinwang/oauth_harness/oauth"
)

// fakeProvider serves a device authorization endpoint and a token endpoint
// that answers pending, then slow_down, then a token.
func fakeProvider(t *testing.T) *oauth.Client {
	t.Helper()
	polls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("POST /device", func(w http.ResponseWriter, r *http.Request) {
		if got := r.PostFormValue("scope"); got != "openid email" {
			t.Errorf("scope = %q, want %q", got, "openid email")
		}
		if got := r.PostFormValue("resource"); got != "https://api.example.com" {
			t.Errorf("resource = %q, want https://api.example.com", got)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"device_code":      "dev-123",
			"user_code":        "ABCD-EFGH",
			"verification_uri": "https://example.com/activate",
			"expires_in":       600,
		})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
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
			writeJSON(w, http.StatusOK, map[string]any{"access_token": "at", "token_type": "Bearer"})
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &oauth.Client{
		HTTP:     srv.Client(),
		ClientID: "id",
		Metadata: oauth.Metadata{
			DeviceAuthorizationEndpoint: srv.URL + "/device",
			TokenEndpoint:               srv.URL + "/token",
		},
		Resources: []string{"https://api.example.com"},
	}
}

func TestFlow(t *testing.T) {
	c := fakeProvider(t)
	ctx := context.Background()

	a, err := Request(ctx, c, []string{"openid", "email"})
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	if a.UserCode != "ABCD-EFGH" || a.Interval != 5 {
		t.Errorf("authorization = %+v, want user code ABCD-EFGH and default interval 5", a)
	}

	interval := time.Duration(a.Interval) * time.Second
	wantWaits := []time.Duration{5 * time.Second, 10 * time.Second}
	for i := 0; ; i++ {
		tok, err := Poll(ctx, c, a.DeviceCode)
		step := NextPoll(err, interval)
		if step.Err != nil {
			t.Fatalf("poll %d: %v", i+1, step.Err)
		}
		if step.Done {
			if i != len(wantWaits) || tok.AccessToken != "at" {
				t.Fatalf("done after %d polls with token %+v, want %d polls and access_token at", i+1, tok, len(wantWaits)+1)
			}
			break
		}
		if i >= len(wantWaits) || step.Wait != wantWaits[i] {
			t.Fatalf("poll %d: wait %s, want %v", i+1, step.Wait, wantWaits)
		}
		interval = step.Wait
	}
}

func TestRequestRequiresDeviceEndpoint(t *testing.T) {
	c := &oauth.Client{HTTP: http.DefaultClient, ClientID: "id", Metadata: oauth.Metadata{TokenEndpoint: "https://x/token"}}
	_, err := Request(context.Background(), c, nil)
	if err == nil || !strings.Contains(err.Error(), "device_authorization_endpoint") {
		t.Fatalf("Request error = %v, want missing device_authorization_endpoint", err)
	}
}

func TestNextPoll(t *testing.T) {
	const interval = 5 * time.Second
	oauthErr := func(code string) error { return &oauth.OAuthError{Status: http.StatusBadRequest, Code: code} }
	tests := []struct {
		name     string
		err      error
		wantWait time.Duration
		wantDone bool
		wantErr  string
	}{
		{name: "token issued", wantDone: true},
		{name: "pending keeps interval", err: oauthErr(ErrAuthorizationPending), wantWait: interval},
		{name: "slow_down adds 5s", err: oauthErr(ErrSlowDown), wantWait: interval + SlowDownStep},
		{name: "access_denied stops", err: oauthErr(ErrAccessDenied), wantErr: "the user denied the request: access_denied"},
		{name: "expired_token stops", err: oauthErr(ErrExpiredToken), wantErr: "the device code expired: expired_token"},
		{name: "other OAuth error stops", err: oauthErr("invalid_grant"), wantErr: "invalid_grant"},
		{name: "transport error stops", err: errors.New("connection refused"), wantErr: "connection refused"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NextPoll(tt.err, interval)
			if got.Wait != tt.wantWait || got.Done != tt.wantDone {
				t.Errorf("NextPoll = %+v, want Wait %s, Done %t", got, tt.wantWait, tt.wantDone)
			}
			switch {
			case tt.wantErr == "" && got.Err != nil:
				t.Errorf("Err = %v, want nil", got.Err)
			case tt.wantErr != "" && (got.Err == nil || !strings.Contains(got.Err.Error(), tt.wantErr)):
				t.Errorf("Err = %v, want one containing %q", got.Err, tt.wantErr)
			}
			if tt.wantErr != "" && !errors.Is(got.Err, tt.err) {
				t.Errorf("Err = %v does not wrap %v", got.Err, tt.err)
			}
		})
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
