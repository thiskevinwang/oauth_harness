package tui

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/thiskevinwang/oauth_harness/oauth"
)

const maxLogEntries = 30

// logEntry is one log line. details are shown only in verbose mode.
type logEntry struct {
	text    string
	details []string
	// status is the HTTP status of a request entry, or 0 for other entries
	// and requests that got no response.
	status int
}

// Log is the request log shown under every screen.
type Log struct {
	entries []logEntry
	verbose bool
}

func (l *Log) add(e logEntry) {
	e.text = time.Now().Format("15:04:05") + "  " + e.text
	l.entries = append(l.entries, e)
	if len(l.entries) > maxLogEntries {
		l.entries = l.entries[len(l.entries)-maxLogEntries:]
	}
}

func (l *Log) addExchange(ex oauth.Exchange) {
	if ex.Method == "" {
		return // The call failed before sending a request.
	}
	result := fmt.Sprintf("%d", ex.Status)
	var oe *oauth.OAuthError
	switch {
	case errors.As(ex.Err, &oe):
		result = fmt.Sprintf("%d %s", oe.Status, oe.Code)
	case ex.Err != nil:
		result = ex.Err.Error()
	}
	l.add(logEntry{
		text:    fmt.Sprintf("%-4s %s → %s (%dms)", ex.Method, ex.URL, strings.TrimSpace(result), ex.Duration.Milliseconds()),
		details: exchangeDetails(ex),
		status:  ex.Status,
	})
}

// exchangeDetails lists a request's query parameters, form parameters, and
// Authorization scheme, one per line.
func exchangeDetails(ex oauth.Exchange) []string {
	var lines []string
	if u, err := url.Parse(ex.URL); err == nil {
		lines = append(lines, ParamLines("query", u.Query())...)
	}
	lines = append(lines, ParamLines("form ", ex.Form)...)
	if ex.AuthScheme != "" {
		lines = append(lines, fmt.Sprintf("auth   Authorization: %s %s", ex.AuthScheme, oauth.Redacted))
	}
	return lines
}

// ParamLines lists parameters as "kind  key=value" lines, sorted by key, for
// log details.
func ParamLines(kind string, vs url.Values) []string {
	var lines []string
	for _, k := range slices.Sorted(maps.Keys(vs)) {
		for _, v := range vs[k] {
			lines = append(lines, fmt.Sprintf("%s  %s=%s", kind, k, v))
		}
	}
	return lines
}

// view renders the newest entries that fit in maxLines lines under a
// heading. A negative maxLines shows every entry. In verbose mode entries
// wrap and include their details; otherwise each is cut to one line.
func (l Log) view(width, maxLines int) string {
	if maxLines == 0 || len(l.entries) == 0 {
		return ""
	}
	var blocks []string
	used := 0
	for i := len(l.entries) - 1; i >= 0; i-- {
		e := l.entries[i]
		style := statusStyle(e.status)
		var lines []string
		if l.verbose {
			for _, line := range strings.Split(Indent(e.text, 0, width), "\n") {
				lines = append(lines, style.Render(line))
			}
			for _, d := range e.details {
				for _, line := range strings.Split(Indent(d, 4, width), "\n") {
					lines = append(lines, LabelStyle.Render(line))
				}
			}
		} else {
			lines = []string{style.Render(Truncate(e.text, width))}
		}
		if maxLines >= 0 && used+len(lines) > maxLines {
			if len(blocks) == 0 {
				// Show the start of the newest entry rather than nothing.
				blocks = append(blocks, strings.Join(lines[:maxLines], "\n"))
			}
			break
		}
		used += len(lines)
		blocks = append(blocks, strings.Join(lines, "\n"))
	}
	slices.Reverse(blocks)
	return HeadStyle.Render("Log") + "\n" + strings.Join(blocks, "\n")
}

// statusStyle colors request log lines by HTTP status class: 2xx green,
// 4xx and 5xx red. Other entries stay faint.
func statusStyle(status int) lipgloss.Style {
	switch {
	case status >= 200 && status < 300:
		return OKStyle
	case status >= 400 && status < 600:
		return ErrStyle
	default:
		return LabelStyle
	}
}
