package tui

import (
	"errors"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"

	"github.com/thiskevinwang/oauth_harness/internal/config"
	"github.com/thiskevinwang/oauth_harness/oauth"
)

// fakeFlow finishes or fails when it receives a fakeResult message.
type fakeFlow struct{ started int }

type fakeResult struct {
	token *oauth.Token
	err   error
}

func (fakeFlow) Title() string                                      { return "Fake Tester" }
func (fakeFlow) Name() string                                       { return "Fake flow" }
func (fakeFlow) NeedsClientCredentials() bool                       { return true }
func (fakeFlow) HeaderLines(*Session) []string                      { return []string{KV("fake", "header")} }
func (fakeFlow) Keys() string                                       { return "x fake key" }
func (fakeFlow) View(*Session, int, string) string                  { return "fake flow running" }
func (f fakeFlow) Start(*Session) (Flow, tea.Cmd)                   { f.started++; return f, nil }
func (f fakeFlow) HandleKey(*Session, string) (Flow, tea.Cmd, bool) { return f, nil, false }
func (f fakeFlow) Update(s *Session, msg tea.Msg) (Flow, tea.Cmd) {
	if r, ok := msg.(fakeResult); ok {
		if r.err != nil {
			s.Fail("fake stage", r.err)
		} else {
			s.Finish(*r.token)
		}
	}
	return f, nil
}

func newTestModel() Model {
	m := New(fakeFlow{}, config.Config{
		ClientID:     "client_1",
		DiscoveryURL: "https://issuer.example.com",
	}, ".env", true)
	m.inputs = nil // Skip the client_secret prompt.
	m.configureClient()
	m.width = 120
	m.session.Client.Metadata = oauth.Metadata{TokenEndpoint: "https://issuer.example.com/token"}
	m.phase = phaseRunning
	m.session.LogExchange(oauth.Exchange{Method: "POST", URL: "https://issuer.example.com/token", Status: 200})
	return m
}

func TestFlowOutcome(t *testing.T) {
	m := newTestModel()
	next, _ := m.Update(fakeResult{token: &oauth.Token{AccessToken: "at"}})
	got := next.(Model)
	if got.phase != phaseDone || got.Token().AccessToken != "at" {
		t.Fatalf("after finish: phase %d, token %v; want done with token", got.phase, got.Token())
	}

	next, _ = m.Update(fakeResult{err: errors.New("boom")})
	got = next.(Model)
	if got.phase != phaseFailed || got.failStage != "fake stage" {
		t.Fatalf("after fail: phase %d, stage %q; want failed in fake stage", got.phase, got.failStage)
	}

	// A late outcome on the error screen is ignored.
	next, _ = got.Update(fakeResult{token: &oauth.Token{AccessToken: "late"}})
	if late := next.(Model); late.phase != phaseFailed || late.Token() != nil {
		t.Fatalf("late finish changed the error screen: phase %d, token %v", late.phase, late.Token())
	}
}

func TestLogViewColorsByStatus(t *testing.T) {
	lipgloss.SetColorProfile(termenv.TrueColor)
	t.Cleanup(func() { lipgloss.SetColorProfile(termenv.Ascii) })

	l := Log{entries: []logEntry{
		{text: "POST /device → 200", status: 200},
		{text: "POST /token → 400 authorization_pending", status: 400},
		{text: "POST /token → 502", status: 502},
		{text: "issuer https://example.com"},
	}}
	for _, verbose := range []bool{false, true} {
		l.verbose = verbose
		out := l.view(200, -1)
		for _, tt := range []struct {
			entry int
			style lipgloss.Style
		}{{0, OKStyle}, {1, ErrStyle}, {2, ErrStyle}, {3, LabelStyle}} {
			want := tt.style.Render(l.entries[tt.entry].text)
			if !strings.Contains(out, want) {
				t.Errorf("verbose=%v: entry %q not rendered as %q", verbose, l.entries[tt.entry].text, want)
			}
		}
	}
	if OKStyle.Render("x") == ErrStyle.Render("x") {
		t.Fatal("OKStyle and ErrStyle render identically; color profile not applied")
	}
}

func TestReadout(t *testing.T) {
	lipgloss.SetColorProfile(termenv.TrueColor)
	t.Cleanup(func() { lipgloss.SetColorProfile(termenv.Ascii) })

	tests := []struct {
		name   string
		mutate func(*Model)
		want   []string
	}{
		{
			name: "running",
			want: []string{"Fake Tester\n", "fake header", "fake flow running"},
		},
		{
			name: "done",
			mutate: func(m *Model) {
				m.phase = phaseDone
				m.token = &oauth.Token{AccessToken: "oat_opaque", TokenType: "Bearer"}
				m.userInfo = map[string]any{"sub": "user_1"}
			},
			want: []string{"Fake Tester\n", "client_id client_1", "✓ Fake flow completed.", "access_token oat_opaque", `"sub": "user_1"`, "Log\n"},
		},
		{
			name: "failed",
			mutate: func(m *Model) {
				m.phase = phaseFailed
				m.failStage, m.failErr = "polling", errors.New("access_denied (HTTP 400)")
			},
			want: []string{"✗ polling failed", "access_denied (HTTP 400)"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newTestModel()
			if tt.mutate != nil {
				tt.mutate(&m)
			}
			m.notice = "✓ copied to clipboard"
			got := m.readout()
			for _, w := range append(tt.want, "POST https://issuer.example.com/token → 200") {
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
