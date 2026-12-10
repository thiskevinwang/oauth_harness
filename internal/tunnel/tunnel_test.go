package tunnel

import "testing"

func TestParseURL(t *testing.T) {
	tests := []struct{ line, want string }{
		{"2026-12-09T22:50:01Z INF |  https://quiet-river-sample-words.trycloudflare.com                           |", "https://quiet-river-sample-words.trycloudflare.com"},
		{"2026-12-09T22:50:00Z INF Requesting new quick Tunnel on trycloudflare.com...", ""},
		{"2026-12-09T22:50:00Z INF Thank you for trying Cloudflare Tunnel. See https://developers.cloudflare.com/cloudflare-one/", ""},
	}
	for _, tt := range tests {
		if got := parseURL(tt.line); got != tt.want {
			t.Errorf("parseURL(%q) = %q, want %q", tt.line, got, tt.want)
		}
	}
}
