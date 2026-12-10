package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/thiskevinwang/oauth_harness/oauth"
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
	return lipgloss.JoinVertical(lipgloss.Left, header, body, "", m.session.log.view(m.contentWidth(), logLines), "", help)
}

func (m Model) headerView() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render(m.flow.Title()) + "\n\n")
	if m.phase == phaseForm {
		if m.fileLoaded {
			b.WriteString(LabelStyle.Render("Loaded "+m.envFile) + "\n")
		} else {
			b.WriteString(LabelStyle.Render("No "+m.envFile+" found") + "\n")
		}
		b.WriteString(LabelStyle.Render("Enter the missing settings.") + "\n")
		return b.String()
	}
	cfg, c := m.session.Config, m.session.Client
	secret := "(none, public client)"
	if cfg.ClientSecret != "" {
		secret = "set"
	}
	clientID, auth := cfg.ClientID, ""
	if c != nil {
		clientID = c.ClientID
		if c.Metadata.TokenEndpoint != "" {
			auth = "  " + LabelStyle.Render("auth ") + c.AuthMethod()
		}
	}
	envFile := m.envFile
	if !m.fileLoaded {
		envFile = "none (environment only)"
	}
	b.WriteString(KV("env file", envFile) + "\n")
	b.WriteString(KV("client_id", clientID) + "  " + LabelStyle.Render("secret ") + secret + auth + "\n")
	b.WriteString(KV("discovery", cfg.DiscoveryURL) + "\n")
	b.WriteString(KV("scopes", strings.Join(cfg.Scopes, " ")) + "\n")
	if len(cfg.Resources) > 0 {
		b.WriteString(KV("resource", strings.Join(cfg.Resources, " ")) + "\n")
	}
	if c != nil {
		for _, line := range m.flow.HeaderLines(&m.session) {
			b.WriteString(line + "\n")
		}
	}
	return b.String()
}

func (m Model) bodyView() string {
	switch m.phase {
	case phaseForm:
		return m.formView()
	case phaseDiscovering:
		return m.spinner.View() + " Fetching discovery document…"
	case phaseRunning:
		return m.flow.View(&m.session, m.contentWidth(), m.spinner.View())
	case phaseFetchingUserInfo:
		return OKStyle.Render("✓ Token issued.") + " " + m.spinner.View() + " Fetching userinfo…"
	case phaseFailed:
		return ErrStyle.Render(fmt.Sprintf("✗ %s failed", m.failStage)) + "\n\n" + Wrap(m.failErr.Error(), m.contentWidth())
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
			marker = AccentStyle.Render("› ")
			label = HeadStyle.Render(label)
		}
		b.WriteString(marker + label + "\n  " + in.input.View() + "\n\n")
	}
	if m.formErr != "" {
		b.WriteString(ErrStyle.Render(m.formErr) + "\n")
	}
	return b.String()
}

// resultView renders the scrollable content of the done phase.
func (m Model) resultView() string {
	body := m.resultBody()
	if body == "" {
		return ""
	}
	return body + "\n\n" + LabelStyle.Render("The full token response is printed to stdout on exit.")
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
	b.WriteString(OKStyle.Render("✓ "+m.flow.Name()+" completed.") + "\n\n")

	b.WriteString(HeadStyle.Render("Token response") + "\n")
	b.WriteString(KV("token_type", tok.TokenType) + "\n")
	if tok.ExpiresIn > 0 {
		exp := time.Now().Add(time.Duration(tok.ExpiresIn) * time.Second).Format(time.RFC3339)
		b.WriteString(KV("expires_in", fmt.Sprintf("%ds (%s)", tok.ExpiresIn, exp)) + "\n")
	}
	if tok.Scope != "" {
		b.WriteString(KV("scope", tok.Scope) + "\n")
	}
	b.WriteString(KV("access_token", Truncate(tok.AccessToken, w-14)) + "\n")
	if tok.RefreshToken != "" {
		b.WriteString(KV("refresh_token", Truncate(tok.RefreshToken, w-15)) + "\n")
	}
	if tok.IDToken != "" {
		b.WriteString(KV("id_token", Truncate(tok.IDToken, w-10)) + "\n")
	}
	b.WriteString("\n")

	writeClaims := func(title, jwt string) {
		if jwt == "" {
			return
		}
		b.WriteString(HeadStyle.Render(title) + LabelStyle.Render("  (signature not verified)") + "\n")
		claims, err := oauth.DecodeJWTClaims(jwt)
		if err != nil {
			b.WriteString(LabelStyle.Render(err.Error()+", likely an opaque token") + "\n\n")
			return
		}
		b.WriteString(PrettyJSON(claims) + "\n\n")
	}
	writeClaims("ID token claims", tok.IDToken)
	writeClaims("Access token claims", tok.AccessToken)
	b.WriteString(m.introspectionView())

	switch {
	case m.userInfoErr != nil:
		b.WriteString(HeadStyle.Render("Userinfo") + "\n" + ErrStyle.Render(Wrap(m.userInfoErr.Error(), w)) + "\n\n")
	case m.userInfo != nil:
		b.WriteString(HeadStyle.Render("Userinfo") + "\n" + PrettyJSON(m.userInfo) + "\n\n")
	}

	b.WriteString(m.session.log.view(w, -1))
	return b.String()
}

// readout returns the screen as plain text for the clipboard: the header,
// the body, and the whole log, without key help or the note about stdout.
// Values cut to the screen width stay cut.
func (m Model) readout() string {
	body := m.resultBody()
	if m.phase != phaseDone {
		body = m.bodyView()
		if log := m.session.log.view(m.contentWidth(), -1); log != "" {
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
	b.WriteString(HeadStyle.Render("Access token introspection") + LabelStyle.Render("  (RFC 7662)") + "\n")
	switch {
	case m.introspecting:
		b.WriteString(LabelStyle.Render("Introspecting…") + "\n")
	case m.introspectionErr != nil:
		b.WriteString(ErrStyle.Render(Wrap(m.introspectionErr.Error(), w)) + "\n")
		if m.session.Client.ClientSecret == "" {
			b.WriteString(LabelStyle.Render(Wrap("This is a public client. Introspection endpoints usually require client credentials; Clerk's accepts only HTTP Basic with a client secret.", w)) + "\n")
		}
	case m.introspection != nil:
		if m.introspection.Active {
			b.WriteString(OKStyle.Render("✓ active") + "\n")
		} else {
			b.WriteString(ErrStyle.Render("✗ inactive") + "\n")
		}
		b.WriteString(PrettyJSON(m.introspection.Raw) + "\n")
	default:
		b.WriteString(LabelStyle.Render(Wrap("Press i to send the access token to "+m.session.Client.Metadata.IntrospectionEndpoint, w)) + "\n")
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
	common := "c copy • W verbose log • q quit"
	if m.session.log.verbose {
		common = "c copy • W compact log • q quit"
	}
	switch m.phase {
	case phaseForm:
		return "tab/↑↓ move • enter next/submit • esc quit"
	case phaseRunning:
		if keys := m.flow.Keys(); keys != "" {
			return keys + " • " + common
		}
		return common
	case phaseDone:
		introspectKey := ""
		if m.canIntrospect() {
			introspectKey = "i introspect • "
		}
		return "↑↓/pgup/pgdn scroll • " + introspectKey + "r run again • " + common
	case phaseFailed:
		return "r retry • " + common
	default:
		return common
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
