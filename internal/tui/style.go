package tui

import (
	"encoding/json"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// Styles shared by every tester screen.
var (
	accentColor = lipgloss.AdaptiveColor{Light: "#5B3FD9", Dark: "#9D8CFF"}
	titleStyle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FFFFFF")).Background(accentColor).Padding(0, 1)
	helpStyle   = lipgloss.NewStyle().Faint(true)

	AccentStyle = lipgloss.NewStyle().Foreground(accentColor)
	LabelStyle  = lipgloss.NewStyle().Faint(true)
	HeadStyle   = lipgloss.NewStyle().Bold(true).Foreground(accentColor)
	OKStyle     = lipgloss.NewStyle().Foreground(lipgloss.AdaptiveColor{Light: "#1A7F37", Dark: "#3FB950"})
	ErrStyle    = lipgloss.NewStyle().Foreground(lipgloss.AdaptiveColor{Light: "#CF222E", Dark: "#F85149"})
	CodeStyle   = lipgloss.NewStyle().Bold(true).Foreground(accentColor).
			Border(lipgloss.RoundedBorder()).BorderForeground(accentColor).Padding(0, 3)
)

// KV renders a faint label followed by a value, or a dash for an empty value.
func KV(k, v string) string {
	if v == "" {
		v = LabelStyle.Render("—")
	}
	return LabelStyle.Render(k) + " " + v
}

// PrettyJSON renders v as indented JSON.
func PrettyJSON(v any) string {
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err.Error()
	}
	return string(out)
}

// Truncate cuts s to n runes, ending with an ellipsis when cut.
func Truncate(s string, n int) string {
	if n < 2 {
		n = 2
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// Wrap word-wraps s to width.
func Wrap(s string, width int) string {
	return lipgloss.NewStyle().Width(width).Render(s)
}

// Indent hard-wraps s to width, including inside long words such as URLs,
// and prefixes every line with n spaces.
func Indent(s string, n, width int) string {
	inner := max(width-n, 10)
	var out []string
	for _, line := range strings.Split(s, "\n") {
		r := []rune(line)
		for len(r) > inner {
			out = append(out, string(r[:inner]))
			r = r[inner:]
		}
		out = append(out, string(r))
	}
	pad := strings.Repeat(" ", n)
	return pad + strings.Join(out, "\n"+pad)
}
