package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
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
