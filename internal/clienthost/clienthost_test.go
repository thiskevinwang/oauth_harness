package clienthost

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/thiskevinwang/oauth_harness/oauth/cimd"
)

func TestServer(t *testing.T) {
	s, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	resp, err := http.Get(s.LocalURL() + MetadataPath)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("document before SetDocument: HTTP %d, want 404", resp.StatusCode)
	}

	doc := cimd.PublicClient("https://x.trycloudflare.com"+MetadataPath, "Name", "https://x.trycloudflare.com"+CallbackPath)
	if err := s.SetDocument(doc); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := WaitReachable(ctx, s.LocalURL()+MetadataPath); err != nil {
		t.Fatalf("WaitReachable: %v", err)
	}
	resp, err = http.Get(s.LocalURL() + MetadataPath)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil || resp.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("document = %s (%s), %v", body, resp.Header.Get("Content-Type"), err)
	}
	if got["client_id"] != doc.ClientID || got["token_endpoint_auth_method"] != "none" {
		t.Errorf("document = %v, want client_id %s and token_endpoint_auth_method none", got, doc.ClientID)
	}

	resp, err = http.Get(s.LocalURL() + CallbackPath + "?code=abc&state=st")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	select {
	case q := <-s.Callbacks():
		if q.Get("code") != "abc" || q.Get("state") != "st" {
			t.Errorf("callback query = %v", q)
		}
	case <-time.After(time.Second):
		t.Fatal("no callback delivered")
	}
}

func TestWaitReachableTimesOut(t *testing.T) {
	s, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	if err := WaitReachable(ctx, s.LocalURL()+MetadataPath); err == nil {
		t.Fatal("WaitReachable succeeded for a 404")
	}
}
