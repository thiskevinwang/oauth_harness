package tui

import (
	"errors"
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"

	"github.com/thiskevinwang/oauth_harness/internal/config"
	"github.com/thiskevinwang/oauth_harness/oauth"
)

func TestLogViewColorsByStatus(t *testing.T) {
	lipgloss.SetColorProfile(termenv.TrueColor)
	t.Cleanup(func() { lipgloss.SetColorProfile(termenv.Ascii) })

	m := Model{width: 200, log: []logEntry{
		{text: "POST /device → 200", status: 200},
		{text: "POST /token → 400 authorization_pending", status: 400},
		{text: "POST /token → 502", status: 502},
		{text: "issuer https://example.com"},
	}}
	for _, verbose := range []bool{false, true} {
		m.verbose = verbose
		out := m.logView(-1)
		for _, tt := range []struct {
			entry int
			style lipgloss.Style
		}{{0, okStyle}, {1, errStyle}, {2, errStyle}, {3, labelStyle}} {
			want := tt.style.Render(m.log[tt.entry].text)
			if !strings.Contains(out, want) {
				t.Errorf("verbose=%v: entry %q not rendered as %q", verbose, m.log[tt.entry].text, want)
			}
		}
	}
	if okStyle.Render("x") == errStyle.Render("x") {
		t.Fatal("okStyle and errStyle render identically; color profile not applied")
	}
}

func TestReadout(t *testing.T) {
	lipgloss.SetColorProfile(termenv.TrueColor)
	t.Cleanup(func() { lipgloss.SetColorProfile(termenv.Ascii) })

	base := Model{
		width:   120,
		envFile: ".env",
		cfg:     config.Config{ClientID: "client_1", DiscoveryURL: "https://issuer.example.com/.well-known/openid-configuration"},
		client:  &oauth.Client{Metadata: oauth.Metadata{TokenEndpoint: "https://issuer.example.com/token"}},
		log:     []logEntry{{text: "POST https://issuer.example.com/token → 200", status: 200}},
	}
	tests := []struct {
		name   string
		mutate func(*Model)
		want   []string
	}{
		{
			name: "done",
			mutate: func(m *Model) {
				m.phase = phaseDone
				m.token = &oauth.Token{AccessToken: "oat_opaque", TokenType: "Bearer"}
				m.userInfo = map[string]any{"sub": "user_1"}
			},
			want: []string{"OAuth Device Flow Tester\n", "client_id client_1", "✓ Device flow completed.", "access_token oat_opaque", `"sub": "user_1"`, "Log\n", "POST https://issuer.example.com/token → 200"},
		},
		{
			name: "failed",
			mutate: func(m *Model) {
				m.phase = phaseFailed
				m.failStage, m.failErr = "polling", errors.New("access_denied (HTTP 400)")
			},
			want: []string{"✗ polling failed", "access_denied (HTTP 400)", "POST https://issuer.example.com/token → 200"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := base
			tt.mutate(&m)
			m.notice = "✓ copied to clipboard"
			got := m.readout()
			for _, w := range tt.want {
				if !strings.Contains(got, w) {
					t.Errorf("readout missing %q:\n%s", w, got)
				}
			}
			for _, nw := range []string{"\x1b[", "printed to stdout", "q quit", "copied to clipboard"} {
				if strings.Contains(got, nw) {
					t.Errorf("readout contains %q:\n%s", nw, got)
				}
			}
			for _, l := range strings.Split(got, "\n") {
				if strings.HasSuffix(l, " ") {
					t.Errorf("line has trailing spaces: %q", l)
				}
			}
		})
	}
}
