package tui

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/thiskevinwang/oauth_harness/oauth"
)

var (
	accentColor = lipgloss.AdaptiveColor{Light: "#5B3FD9", Dark: "#9D8CFF"}
	titleStyle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FFFFFF")).Background(accentColor).Padding(0, 1)
	accentStyle = lipgloss.NewStyle().Foreground(accentColor)
	labelStyle  = lipgloss.NewStyle().Faint(true)
	headStyle   = lipgloss.NewStyle().Bold(true).Foreground(accentColor)
	okStyle     = lipgloss.NewStyle().Foreground(lipgloss.AdaptiveColor{Light: "#1A7F37", Dark: "#3FB950"})
	errStyle    = lipgloss.NewStyle().Foreground(lipgloss.AdaptiveColor{Light: "#CF222E", Dark: "#F85149"})
	helpStyle   = lipgloss.NewStyle().Faint(true)
	codeStyle   = lipgloss.NewStyle().Bold(true).Foreground(accentColor).
			Border(lipgloss.RoundedBorder()).BorderForeground(accentColor).Padding(0, 3)
)

// View implements tea.Model.
func (m Model) View() string {
	header := m.headerView()
	help := helpStyle.Render(m.helpText())
	if m.phase == phaseDone {
		return lipgloss.JoinVertical(lipgloss.Left, header, m.viewport.View(), help)
	}
	body := m.bodyView()
	// Show as many recent log lines as fit below the body.
	logLines := -1
	if m.height > 0 {
		// 2 blank separator lines and 1 log heading line.
		used := lipgloss.Height(header) + lipgloss.Height(body) + lipgloss.Height(help) + 3
		logLines = max(m.height-used, 0)
	}
	return lipgloss.JoinVertical(lipgloss.Left, header, body, "", m.logView(logLines), "", help)
}

func (m Model) headerView() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("OAuth Device Flow Tester") + "\n\n")
	if m.phase == phaseForm {
		if m.fileLoaded {
			b.WriteString(labelStyle.Render("Loaded "+m.envFile) + "\n")
		} else {
			b.WriteString(labelStyle.Render("No "+m.envFile+" found") + "\n")
		}
		b.WriteString(labelStyle.Render("Enter the missing settings.") + "\n")
		return b.String()
	}
	secret := "(none, public client)"
	if m.cfg.ClientSecret != "" {
		secret = "set"
	}
	auth := ""
	if m.client != nil && m.client.Metadata.TokenEndpoint != "" {
		auth = "  " + labelStyle.Render("auth ") + m.client.AuthMethod()
	}
	envFile := m.envFile
	if !m.fileLoaded {
		envFile = "none (environment only)"
	}
	b.WriteString(kv("env file", envFile) + "\n")
	b.WriteString(kv("client_id", m.cfg.ClientID) + "  " + labelStyle.Render("secret ") + secret + auth + "\n")
	b.WriteString(kv("discovery", m.cfg.DiscoveryURL) + "\n")
	b.WriteString(kv("scopes", strings.Join(m.cfg.Scopes, " ")) + "\n")
	if len(m.cfg.Resources) > 0 {
		b.WriteString(kv("resource", strings.Join(m.cfg.Resources, " ")) + "\n")
	}
	return b.String()
}

func (m Model) bodyView() string {
	switch m.phase {
	case phaseForm:
		return m.formView()
	case phaseDiscovering:
		return m.spinner.View() + " Fetching discovery document…"
	case phaseRequestingCode:
		return m.spinner.View() + " Requesting device code…"
	case phaseWaiting:
		return m.waitingView()
	case phaseFetchingUserInfo:
		return okStyle.Render("✓ Token issued.") + " " + m.spinner.View() + " Fetching userinfo…"
	case phaseFailed:
		return errStyle.Render(fmt.Sprintf("✗ %s failed", m.failStage)) + "\n\n" + wrap(m.failErr.Error(), m.contentWidth())
	}
	return ""
}

func (m Model) formView() string {
	var b strings.Builder
	for i, in := range m.inputs {
		label := map[field]string{
			fieldClientID:     "client_id",
			fieldClientSecret: "client_secret",
			fieldDiscoveryURL: "openid_discovery_url",
		}[in.field]
		marker := "  "
		if i == m.focus {
			marker = accentStyle.Render("› ")
			label = headStyle.Render(label)
		}
		b.WriteString(marker + label + "\n  " + in.input.View() + "\n\n")
	}
	if m.formErr != "" {
		b.WriteString(errStyle.Render(m.formErr) + "\n")
	}
	return b.String()
}

func (m Model) waitingView() string {
	var b strings.Builder
	b.WriteString("Open this URL and enter the code:\n\n")
	b.WriteString(accentStyle.Render(indent(m.auth.VerificationURI, 2, m.contentWidth())) + "\n\n")
	b.WriteString(codeStyle.Render(m.auth.UserCode) + "\n\n")
	if m.auth.VerificationURIComplete != "" {
		b.WriteString(labelStyle.Render("Or open the prefilled URL:") + "\n" + indent(m.auth.VerificationURIComplete, 2, m.contentWidth()) + "\n\n")
	}
	remaining := m.expiresIn()
	if remaining < 0 {
		remaining = 0
	}
	b.WriteString(m.spinner.View() + " Waiting for approval\n")
	b.WriteString(fmt.Sprintf("%s  %s  %s\n",
		kv("expires in", remaining.String()),
		kv("interval", m.interval.String()),
		kv("polls", fmt.Sprint(m.polls)),
	))
	b.WriteString(kv("last response", m.lastPoll))
	return b.String()
}

// logView renders the newest log entries that fit in maxLines lines under a
// heading. A negative maxLines shows every entry. In verbose mode entries
// wrap and include their details; otherwise each is cut to one line.
func (m Model) logView(maxLines int) string {
	if maxLines == 0 || len(m.log) == 0 {
		return ""
	}
	w := m.contentWidth()
	var blocks []string
	used := 0
	for i := len(m.log) - 1; i >= 0; i-- {
		e := m.log[i]
		style := statusStyle(e.status)
		var lines []string
		if m.verbose {
			for _, l := range strings.Split(indent(e.text, 0, w), "\n") {
				lines = append(lines, style.Render(l))
			}
			for _, d := range e.details {
				for _, l := range strings.Split(indent(d, 4, w), "\n") {
					lines = append(lines, labelStyle.Render(l))
				}
			}
		} else {
			lines = []string{style.Render(truncate(e.text, w))}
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
	return headStyle.Render("Log") + "\n" + strings.Join(blocks, "\n")
}

// statusStyle colors request log lines by HTTP status class: 2xx green,
// 4xx and 5xx red. Other entries stay faint.
func statusStyle(status int) lipgloss.Style {
	switch {
	case status >= 200 && status < 300:
		return okStyle
	case status >= 400 && status < 600:
		return errStyle
	default:
		return labelStyle
	}
}

// resultView renders the scrollable content of the done phase.
func (m Model) resultView() string {
	body := m.resultBody()
	if body == "" {
		return ""
	}
	return body + "\n\n" + labelStyle.Render("The full token response is printed to stdout on exit.")
}

// resultBody renders the token, claims, introspection, userinfo, and log
// sections of the done phase.
func (m Model) resultBody() string {
	if m.token == nil {
		return ""
	}
	w := m.contentWidth()
	tok := m.token
	var b strings.Builder
	b.WriteString(okStyle.Render("✓ Device flow completed.") + "\n\n")

	b.WriteString(headStyle.Render("Token response") + "\n")
	b.WriteString(kv("token_type", tok.TokenType) + "\n")
	if tok.ExpiresIn > 0 {
		exp := time.Now().Add(time.Duration(tok.ExpiresIn) * time.Second).Format(time.RFC3339)
		b.WriteString(kv("expires_in", fmt.Sprintf("%ds (%s)", tok.ExpiresIn, exp)) + "\n")
	}
	if tok.Scope != "" {
		b.WriteString(kv("scope", tok.Scope) + "\n")
	}
	b.WriteString(kv("access_token", truncate(tok.AccessToken, w-14)) + "\n")
	if tok.RefreshToken != "" {
		b.WriteString(kv("refresh_token", truncate(tok.RefreshToken, w-15)) + "\n")
	}
	if tok.IDToken != "" {
		b.WriteString(kv("id_token", truncate(tok.IDToken, w-10)) + "\n")
	}
	b.WriteString("\n")

	writeClaims := func(title, jwt string) {
		if jwt == "" {
			return
		}
		b.WriteString(headStyle.Render(title) + labelStyle.Render("  (signature not verified)") + "\n")
		claims, err := oauth.DecodeJWTClaims(jwt)
		if err != nil {
			b.WriteString(labelStyle.Render(err.Error()+", likely an opaque token") + "\n\n")
			return
		}
		b.WriteString(prettyJSON(claims) + "\n\n")
	}
	writeClaims("ID token claims", tok.IDToken)
	writeClaims("Access token claims", tok.AccessToken)
	b.WriteString(m.introspectionView())

	switch {
	case m.userInfoErr != nil:
		b.WriteString(headStyle.Render("Userinfo") + "\n" + errStyle.Render(wrap(m.userInfoErr.Error(), w)) + "\n\n")
	case m.userInfo != nil:
		b.WriteString(headStyle.Render("Userinfo") + "\n" + prettyJSON(m.userInfo) + "\n\n")
	}

	b.WriteString(m.logView(-1))
	return b.String()
}

// readout returns the screen as plain text for the clipboard: the header,
// the body, and the whole log, without key help or the note about stdout.
// Values cut to the screen width stay cut.
func (m Model) readout() string {
	body := m.resultBody()
	if m.phase != phaseDone {
		body = m.bodyView()
		if log := m.logView(-1); log != "" {
			body += "\n\n" + log
		}
	}
	lines := strings.Split(ansi.Strip(m.headerView()+"\n"+body), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " ")
	}
	lines[0] = strings.TrimSpace(lines[0]) // The title's padding.
	return strings.TrimSpace(strings.Join(lines, "\n")) + "\n"
}

// introspectionView renders the access token introspection section, or ""
// when the provider has no introspection endpoint.
func (m Model) introspectionView() string {
	if !m.canIntrospect() {
		return ""
	}
	w := m.contentWidth()
	var b strings.Builder
	b.WriteString(headStyle.Render("Access token introspection") + labelStyle.Render("  (RFC 7662)") + "\n")
	switch {
	case m.introspecting:
		b.WriteString(labelStyle.Render("Introspecting…") + "\n")
	case m.introspectionErr != nil:
		b.WriteString(errStyle.Render(wrap(m.introspectionErr.Error(), w)) + "\n")
		if m.cfg.ClientSecret == "" {
			b.WriteString(labelStyle.Render(wrap("This is a public client. Introspection endpoints usually require client credentials; Clerk's accepts only HTTP Basic with a client secret.", w)) + "\n")
		}
	case m.introspection != nil:
		if m.introspection.Active {
			b.WriteString(okStyle.Render("✓ active") + "\n")
		} else {
			b.WriteString(errStyle.Render("✗ inactive") + "\n")
		}
		b.WriteString(prettyJSON(m.introspection.Raw) + "\n")
	default:
		b.WriteString(labelStyle.Render(wrap("Press i to send the access token to "+m.client.Metadata.IntrospectionEndpoint, w)) + "\n")
	}
	return b.String() + "\n"
}

func (m Model) helpText() string {
	help := m.keyHelp()
	if m.notice != "" {
		return m.notice + " • " + help
	}
	return help
}

func (m Model) keyHelp() string {
	logKey := "c copy • W verbose log"
	if m.verbose {
		logKey = "c copy • W compact log"
	}
	switch m.phase {
	case phaseForm:
		return "tab/↑↓ move • enter next/submit • esc quit"
	case phaseWaiting:
		return "o open browser • " + logKey + " • q quit"
	case phaseDone:
		introspectKey := ""
		if m.canIntrospect() {
			introspectKey = "i introspect • "
		}
		return "↑↓/pgup/pgdn scroll • " + introspectKey + "r run again • " + logKey + " • q quit"
	case phaseFailed:
		return "r retry • " + logKey + " • q quit"
	default:
		return logKey + " • q quit"
	}
}

func (m *Model) syncViewport() {
	m.viewport.Width = m.width
	h := m.height - lipgloss.Height(m.headerView()) - 1
	if h < 3 {
		h = 3
	}
	m.viewport.Height = h
	m.viewport.SetContent(m.resultView())
}

func (m Model) contentWidth() int {
	if m.width <= 0 {
		return 100
	}
	return m.width
}

func kv(k, v string) string {
	if v == "" {
		v = labelStyle.Render("—")
	}
	return labelStyle.Render(k) + " " + v
}

func prettyJSON(v any) string {
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err.Error()
	}
	return string(out)
}

func truncate(s string, n int) string {
	if n < 2 {
		n = 2
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func wrap(s string, width int) string {
	return lipgloss.NewStyle().Width(width).Render(s)
}

// indent hard-wraps s to width, including inside long words such as URLs,
// and prefixes every line with n spaces.
func indent(s string, n, width int) string {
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
