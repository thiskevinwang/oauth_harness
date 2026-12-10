// Package tui is the Bubble Tea shell shared by every tester. Each grant type
// plugs in as a Flow.
package tui

import (
	"context"
	"net/http"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/atotto/clipboard"
	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/thiskevinwang/oauth_harness/internal/config"
	"github.com/thiskevinwang/oauth_harness/oauth"
)

// RequestTimeout bounds each HTTP request a flow makes.
const RequestTimeout = 30 * time.Second

type phase int

const (
	phaseForm phase = iota
	phaseDiscovering
	phaseRunning
	phaseFetchingUserInfo
	phaseDone
	phaseFailed
)

type field int

const (
	fieldClientID field = iota
	fieldClientSecret
	fieldDiscoveryURL
)

type formInput struct {
	field field
	input textinput.Model
}

// Messages.
type (
	discoveredMsg struct {
		metadata oauth.Metadata
		exchange oauth.Exchange
		err      error
	}
	userInfoMsg struct {
		gen      int
		info     map[string]any
		exchange oauth.Exchange
		err      error
	}
	introspectMsg struct {
		gen      int
		result   oauth.Introspection
		exchange oauth.Exchange
		err      error
	}
	copiedMsg struct{ err error }
	// BrowserMsg reports the result of OpenBrowser.
	BrowserMsg struct{ Err error }
)

// Model is the root Bubble Tea model.
type Model struct {
	flow       Flow
	session    Session
	envFile    string
	fileLoaded bool

	phase   phase
	inputs  []formInput
	focus   int
	formErr string

	token            *oauth.Token
	userInfo         map[string]any
	userInfoErr      error
	introspecting    bool
	introspection    *oauth.Introspection
	introspectionErr error

	failStage string
	failErr   error

	notice   string // shown before the key help until the next key press
	spinner  spinner.Model
	viewport viewport.Model
	width    int
	height   int
}

// New returns a model that runs flow, prompting for any settings missing
// from cfg.
func New(flow Flow, cfg config.Config, envFile string, fileLoaded bool) Model {
	sp := spinner.New()
	sp.Spinner = spinner.Dot
	sp.Style = AccentStyle

	m := Model{
		flow:       flow,
		session:    Session{Config: cfg},
		envFile:    envFile,
		fileLoaded: fileLoaded,
		spinner:    sp,
		viewport:   viewport.New(80, 20),
	}
	m.inputs = buildInputs(cfg, flow.NeedsClientCredentials())
	if len(m.inputs) == 0 {
		m.phase = phaseDiscovering
		m.configureClient()
	}
	return m
}

func buildInputs(cfg config.Config, clientCredentials bool) []formInput {
	var inputs []formInput
	add := func(f field, placeholder string, secret bool) {
		ti := textinput.New()
		ti.Placeholder = placeholder
		ti.Prompt = ""
		ti.CharLimit = 2048
		ti.Width = 60
		if secret {
			ti.EchoMode = textinput.EchoPassword
			ti.EchoCharacter = '•'
		}
		inputs = append(inputs, formInput{field: f, input: ti})
	}
	if clientCredentials && cfg.ClientID == "" {
		add(fieldClientID, "your OAuth client ID", false)
	}
	if clientCredentials && cfg.ClientSecret == "" {
		add(fieldClientSecret, "leave blank for a public client", true)
	}
	if cfg.DiscoveryURL == "" {
		add(fieldDiscoveryURL, "https://issuer.example.com/.well-known/openid-configuration", false)
	}
	if len(inputs) > 0 {
		inputs[0].input.Focus()
	}
	return inputs
}

// Token returns the token obtained by the flow, or nil.
func (m Model) Token() *oauth.Token { return m.token }

// Init implements tea.Model.
func (m Model) Init() tea.Cmd {
	cmds := []tea.Cmd{m.spinner.Tick}
	if m.phase == phaseForm {
		cmds = append(cmds, textinput.Blink)
	} else {
		cmds = append(cmds, m.discover())
	}
	return tea.Batch(cmds...)
}

// Update implements tea.Model.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.syncViewport()
		return m, nil

	case tea.KeyMsg:
		return m.handleKey(msg)

	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		return m, cmd

	case discoveredMsg:
		m.session.LogExchange(msg.exchange)
		if msg.err != nil {
			return m.fail("discovery", msg.err), nil
		}
		m.session.Client.Metadata = msg.metadata
		m.session.Logf("issuer %s, client auth %s", msg.metadata.Issuer, m.session.Client.AuthMethod())
		m.phase = phaseRunning
		return m.startFlow()

	case userInfoMsg:
		if msg.gen != m.session.Gen {
			return m, nil
		}
		m.session.LogExchange(msg.exchange)
		m.userInfo, m.userInfoErr = msg.info, msg.err
		m.phase = phaseDone
		m.syncViewport()
		m.viewport.GotoTop()
		return m, nil

	case introspectMsg:
		if msg.gen != m.session.Gen {
			return m, nil
		}
		m.session.LogExchange(msg.exchange)
		m.introspecting = false
		m.introspection, m.introspectionErr = nil, msg.err
		if msg.err == nil {
			m.introspection = &msg.result
		}
		m.syncViewport()
		return m, nil

	case copiedMsg:
		m.notice = "✓ copied to clipboard"
		if msg.err != nil {
			m.notice = "copy failed: " + msg.err.Error()
		}
		return m, nil

	case BrowserMsg:
		if msg.Err != nil {
			m.session.Logf("open browser: %v", msg.Err)
		}
		return m, nil
	}

	if m.phase == phaseForm {
		return m.updateFocusedInput(msg)
	}
	var cmd tea.Cmd
	m.flow, cmd = m.flow.Update(&m.session, msg)
	return m.takeOutcome(cmd)
}

func (m Model) startFlow() (tea.Model, tea.Cmd) {
	var cmd tea.Cmd
	m.flow, cmd = m.flow.Start(&m.session)
	return m.takeOutcome(cmd)
}

// takeOutcome moves to the result or error screen when the flow finished or
// failed. A flow that reports an outcome when it is not running, such as a
// late redirect, is ignored.
func (m Model) takeOutcome(cmd tea.Cmd) (tea.Model, tea.Cmd) {
	o := m.session.outcome
	m.session.outcome = nil
	if o == nil || m.phase != phaseRunning {
		return m, cmd
	}
	if o.err != nil {
		return m.fail(o.stage, o.err), cmd
	}
	m.token = o.token
	if m.session.Client.Metadata.UserinfoEndpoint == "" || o.token.AccessToken == "" {
		m.phase = phaseDone
		m.syncViewport()
		return m, cmd
	}
	m.phase = phaseFetchingUserInfo
	return m, tea.Batch(cmd, m.fetchUserInfo(o.token.AccessToken))
}

func (m Model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	if key == "ctrl+c" {
		return m, tea.Quit
	}
	m.notice = ""
	if m.phase != phaseForm {
		switch key {
		case "W":
			m.session.log.verbose = !m.session.log.verbose
			m.syncViewport()
			return m, nil
		case "c":
			return m, copyToClipboard(m.readout())
		}
	}

	switch m.phase {
	case phaseForm:
		switch key {
		case "esc":
			return m, tea.Quit
		case "tab", "down":
			return m.moveFocus(1)
		case "shift+tab", "up":
			return m.moveFocus(-1)
		case "enter":
			if m.focus < len(m.inputs)-1 {
				return m.moveFocus(1)
			}
			return m.submitForm()
		}
		return m.updateFocusedInput(msg)

	case phaseRunning:
		if key == "q" || key == "esc" {
			return m, tea.Quit
		}
		f, cmd, handled := m.flow.HandleKey(&m.session, key)
		if handled {
			m.flow = f
			return m.takeOutcome(cmd)
		}

	case phaseDone:
		switch key {
		case "q", "esc":
			return m, tea.Quit
		case "r":
			return m.restart()
		case "i":
			return m.startIntrospection()
		}
		var cmd tea.Cmd
		m.viewport, cmd = m.viewport.Update(msg)
		return m, cmd

	case phaseFailed:
		switch key {
		case "q", "esc":
			return m, tea.Quit
		case "r":
			return m.restart()
		}

	default:
		if key == "q" || key == "esc" {
			return m, tea.Quit
		}
	}
	return m, nil
}

func (m Model) moveFocus(delta int) (tea.Model, tea.Cmd) {
	m.inputs[m.focus].input.Blur()
	m.focus = (m.focus + delta + len(m.inputs)) % len(m.inputs)
	return m, m.inputs[m.focus].input.Focus()
}

func (m Model) updateFocusedInput(msg tea.Msg) (tea.Model, tea.Cmd) {
	if len(m.inputs) == 0 {
		return m, nil
	}
	var cmd tea.Cmd
	m.inputs[m.focus].input, cmd = m.inputs[m.focus].input.Update(msg)
	return m, cmd
}

func (m Model) submitForm() (tea.Model, tea.Cmd) {
	cfg := &m.session.Config
	for _, in := range m.inputs {
		v := strings.TrimSpace(in.input.Value())
		switch in.field {
		case fieldClientID:
			cfg.ClientID = v
		case fieldClientSecret:
			cfg.ClientSecret = v
		case fieldDiscoveryURL:
			cfg.DiscoveryURL = v
		}
	}
	switch {
	case m.flow.NeedsClientCredentials() && cfg.ClientID == "":
		m.formErr = "client_id is required"
		return m, nil
	case cfg.DiscoveryURL == "":
		m.formErr = "openid_discovery_url is required"
		return m, nil
	}
	m.formErr = ""
	m.phase = phaseDiscovering
	m.configureClient()
	return m, m.discover()
}

func (m Model) restart() (tea.Model, tea.Cmd) {
	m.token, m.userInfo, m.userInfoErr = nil, nil, nil
	m.introspecting, m.introspection, m.introspectionErr = false, nil, nil
	m.failStage, m.failErr = "", nil
	m.session.Gen++
	if m.session.Client.Metadata.TokenEndpoint == "" {
		m.phase = phaseDiscovering
		return m, m.discover()
	}
	m.phase = phaseRunning
	m.session.Logf("restarting flow")
	return m.startFlow()
}

// canIntrospect reports whether the provider advertises an introspection
// endpoint and there is an access token to send to it.
func (m Model) canIntrospect() bool {
	return m.token != nil && m.token.AccessToken != "" && m.session.Client.Metadata.IntrospectionEndpoint != ""
}

// startIntrospection sends the access token to the introspection endpoint.
// Pressing the key again after a response introspects again, which shows a
// revoked or expired token turning inactive.
func (m Model) startIntrospection() (tea.Model, tea.Cmd) {
	if !m.canIntrospect() || m.introspecting {
		return m, nil
	}
	m.introspecting = true
	m.syncViewport()
	return m, m.introspect(m.token.AccessToken)
}

func (m Model) fail(stage string, err error) Model {
	m.phase = phaseFailed
	m.failStage = stage
	m.failErr = err
	m.session.Logf("%s failed: %v", stage, err)
	return m
}

// Commands.

func (m *Model) configureClient() {
	cfg := &m.session.Config
	cfg.DiscoveryURL = config.NormalizeDiscoveryURL(cfg.DiscoveryURL)
	m.session.Client = &oauth.Client{
		HTTP:         &http.Client{Timeout: RequestTimeout},
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		Resources:    cfg.Resources,
	}
}

func (m Model) discover() tea.Cmd {
	hc, url := m.session.Client.HTTP, m.session.Config.DiscoveryURL
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), RequestTimeout)
		defer cancel()
		start := time.Now()
		md, err := oauth.Discover(ctx, hc, url)
		ex := oauth.Exchange{Method: http.MethodGet, URL: url, Duration: time.Since(start), Err: err}
		if err == nil {
			ex.Status = http.StatusOK
		}
		return discoveredMsg{metadata: md, exchange: ex, err: err}
	}
}

func (m Model) fetchUserInfo(accessToken string) tea.Cmd {
	var ex oauth.Exchange
	client, gen := m.session.Traced(&ex), m.session.Gen
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), RequestTimeout)
		defer cancel()
		info, err := client.UserInfo(ctx, accessToken)
		return userInfoMsg{gen: gen, info: info, exchange: ex, err: err}
	}
}

func (m Model) introspect(token string) tea.Cmd {
	var ex oauth.Exchange
	client, gen := m.session.Traced(&ex), m.session.Gen
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), RequestTimeout)
		defer cancel()
		res, err := client.Introspect(ctx, token, oauth.HintAccessToken)
		return introspectMsg{gen: gen, result: res, exchange: ex, err: err}
	}
}

func copyToClipboard(text string) tea.Cmd {
	return func() tea.Msg {
		return copiedMsg{err: clipboard.WriteAll(text)}
	}
}

// OpenBrowser opens url in the default browser and reports the result as a
// BrowserMsg.
func OpenBrowser(url string) tea.Cmd {
	return func() tea.Msg {
		var cmd *exec.Cmd
		switch runtime.GOOS {
		case "darwin":
			cmd = exec.Command("open", url)
		case "windows":
			cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
		default:
			cmd = exec.Command("xdg-open", url)
		}
		return BrowserMsg{Err: cmd.Start()}
	}
}
