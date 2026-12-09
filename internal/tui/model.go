// Package tui is the Bubble Tea interface for the device flow tester.
package tui

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/atotto/clipboard"
	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/thiskevinwang/oauth_harness/internal/config"
	"github.com/thiskevinwang/oauth_harness/oauth"
	"github.com/thiskevinwang/oauth_harness/oauth/devicecode"
)

const (
	requestTimeout = 30 * time.Second
	maxLogEntries  = 30
)

type phase int

const (
	phaseForm phase = iota
	phaseDiscovering
	phaseRequestingCode
	phaseWaiting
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
		discovery oauth.Metadata
		exchange  oauth.Exchange
		err       error
	}
	deviceCodeMsg struct {
		auth     devicecode.Authorization
		exchange oauth.Exchange
		err      error
	}
	pollTickMsg   struct{ gen int }
	pollResultMsg struct {
		gen      int
		token    oauth.Token
		exchange oauth.Exchange
		err      error
	}
	userInfoMsg struct {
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
	clockMsg   struct{ gen int }
	browserMsg struct{ err error }
	copiedMsg  struct{ err error }
)

// Model is the root Bubble Tea model.
type Model struct {
	cfg        config.Config
	envFile    string
	fileLoaded bool

	phase   phase
	inputs  []formInput
	focus   int
	formErr string

	client *oauth.Client
	gen    int

	auth      devicecode.Authorization
	expiresAt time.Time
	interval  time.Duration
	polls     int
	lastPoll  string

	token       *oauth.Token
	userInfo    map[string]any
	userInfoErr error

	introspecting    bool
	introspection    *oauth.Introspection
	introspectionErr error

	failStage string
	failErr   error

	log      []logEntry
	verbose  bool
	notice   string // shown before the key help until the next key press
	spinner  spinner.Model
	viewport viewport.Model
	width    int
	height   int
}

// New returns a model that prompts for any settings missing from cfg.
func New(cfg config.Config, envFile string, fileLoaded bool) Model {
	sp := spinner.New()
	sp.Spinner = spinner.Dot
	sp.Style = accentStyle

	m := Model{
		cfg:        cfg,
		envFile:    envFile,
		fileLoaded: fileLoaded,
		spinner:    sp,
		viewport:   viewport.New(80, 20),
	}
	m.inputs = buildInputs(cfg)
	if len(m.inputs) == 0 {
		m.phase = phaseDiscovering
		m.configureClient()
	}
	return m
}

func buildInputs(cfg config.Config) []formInput {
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
	if cfg.ClientID == "" {
		add(fieldClientID, "your OAuth client ID", false)
	}
	if cfg.ClientSecret == "" {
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
		m.appendExchange(msg.exchange)
		if msg.err != nil {
			return m.fail("discovery", msg.err), nil
		}
		m.client.Metadata = msg.discovery
		m.addLog("issuer %s, client auth %s", msg.discovery.Issuer, m.client.AuthMethod())
		if gts := msg.discovery.GrantTypesSupported; len(gts) > 0 && !slices.Contains(gts, devicecode.GrantType) {
			m.addLog("warning: grant_types_supported does not list the device_code grant")
		}
		m.phase = phaseRequestingCode
		return m, m.requestDeviceCode()

	case deviceCodeMsg:
		m.appendExchange(msg.exchange)
		if msg.err != nil {
			return m.fail("device authorization", msg.err), nil
		}
		m.auth = msg.auth
		m.expiresAt = time.Now().Add(time.Duration(msg.auth.ExpiresIn) * time.Second)
		m.interval = time.Duration(msg.auth.Interval) * time.Second
		m.polls = 0
		m.lastPoll = "waiting for first poll"
		m.phase = phaseWaiting
		return m, tea.Batch(m.schedulePoll(), m.clock())

	case clockMsg:
		if msg.gen != m.gen || m.phase != phaseWaiting {
			return m, nil
		}
		if m.expiresIn() <= 0 {
			return m.fail("polling", fmt.Errorf("device code expired before the user finished")), nil
		}
		return m, m.clock()

	case pollTickMsg:
		if msg.gen != m.gen || m.phase != phaseWaiting {
			return m, nil
		}
		return m, m.poll()

	case pollResultMsg:
		if msg.gen != m.gen || m.phase != phaseWaiting {
			return m, nil
		}
		m.appendExchange(msg.exchange)
		return m.handlePollResult(msg)

	case userInfoMsg:
		m.appendExchange(msg.exchange)
		m.userInfo, m.userInfoErr = msg.info, msg.err
		m.phase = phaseDone
		m.syncViewport()
		m.viewport.GotoTop()
		return m, nil

	case introspectMsg:
		if msg.gen != m.gen {
			return m, nil
		}
		m.appendExchange(msg.exchange)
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

	case browserMsg:
		if msg.err != nil {
			m.addLog("open browser: %v", msg.err)
		}
		return m, nil
	}

	if m.phase == phaseForm {
		return m.updateFocusedInput(msg)
	}
	return m, nil
}

func (m Model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if msg.String() == "ctrl+c" {
		return m, tea.Quit
	}
	m.notice = ""
	if m.phase != phaseForm {
		switch msg.String() {
		case "W":
			m.verbose = !m.verbose
			m.syncViewport()
			return m, nil
		case "c":
			return m, copyToClipboard(m.readout())
		}
	}

	switch m.phase {
	case phaseForm:
		switch msg.String() {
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

	case phaseWaiting:
		switch msg.String() {
		case "q", "esc":
			return m, tea.Quit
		case "o":
			return m, openBrowser(m.verificationURL())
		}

	case phaseDone:
		switch msg.String() {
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
		switch msg.String() {
		case "q", "esc":
			return m, tea.Quit
		case "r":
			return m.restart()
		}

	default:
		if msg.String() == "q" || msg.String() == "esc" {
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
	for _, in := range m.inputs {
		v := strings.TrimSpace(in.input.Value())
		switch in.field {
		case fieldClientID:
			m.cfg.ClientID = v
		case fieldClientSecret:
			m.cfg.ClientSecret = v
		case fieldDiscoveryURL:
			m.cfg.DiscoveryURL = v
		}
	}
	switch {
	case m.cfg.ClientID == "":
		m.formErr = "client_id is required"
		return m, nil
	case m.cfg.DiscoveryURL == "":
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
	m.auth = devicecode.Authorization{}
	m.gen++
	if m.client.Metadata.TokenEndpoint == "" {
		m.phase = phaseDiscovering
		return m, m.discover()
	}
	m.phase = phaseRequestingCode
	m.addLog("restarting flow")
	return m, m.requestDeviceCode()
}

func (m Model) handlePollResult(msg pollResultMsg) (tea.Model, tea.Cmd) {
	m.polls++
	step := devicecode.NextPoll(msg.err, m.interval)
	switch {
	case step.Err != nil:
		return m.fail("polling", step.Err), nil
	case step.Done:
		tok := msg.token
		m.token = &tok
		m.lastPoll = "token issued"
		if m.client.Metadata.UserinfoEndpoint == "" || tok.AccessToken == "" {
			m.phase = phaseDone
			m.syncViewport()
			return m, nil
		}
		m.phase = phaseFetchingUserInfo
		return m, m.fetchUserInfo(tok.AccessToken)
	}

	m.lastPoll = oauth.ErrorCode(msg.err)
	if step.Wait != m.interval {
		m.lastPoll += fmt.Sprintf(", interval now %s", step.Wait)
	}
	m.interval = step.Wait
	return m, m.schedulePoll()
}

// canIntrospect reports whether the provider advertises an introspection
// endpoint and there is an access token to send to it.
func (m Model) canIntrospect() bool {
	return m.token != nil && m.token.AccessToken != "" && m.client.Metadata.IntrospectionEndpoint != ""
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
	m.addLog("%s failed: %v", stage, err)
	return m
}

// logEntry is one log line. details are shown only in verbose mode.
type logEntry struct {
	text    string
	details []string
	// status is the HTTP status of a request entry, or 0 for other entries
	// and requests that got no response.
	status int
}

func (m *Model) addLog(format string, args ...any) {
	m.addEntry(logEntry{text: fmt.Sprintf(format, args...)})
}

func (m *Model) addEntry(e logEntry) {
	e.text = time.Now().Format("15:04:05") + "  " + e.text
	m.log = append(m.log, e)
	if len(m.log) > maxLogEntries {
		m.log = m.log[len(m.log)-maxLogEntries:]
	}
}

func (m *Model) appendExchange(ex oauth.Exchange) {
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
	m.addEntry(logEntry{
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
		lines = append(lines, paramLines("query", u.Query())...)
	}
	lines = append(lines, paramLines("form ", ex.Form)...)
	if ex.AuthScheme != "" {
		lines = append(lines, fmt.Sprintf("auth   Authorization: %s %s", ex.AuthScheme, oauth.Redacted))
	}
	return lines
}

func paramLines(kind string, vs url.Values) []string {
	var lines []string
	for _, k := range slices.Sorted(maps.Keys(vs)) {
		for _, v := range vs[k] {
			lines = append(lines, fmt.Sprintf("%s  %s=%s", kind, k, v))
		}
	}
	return lines
}

func (m Model) expiresIn() time.Duration {
	return time.Until(m.expiresAt).Truncate(time.Second)
}

func (m Model) verificationURL() string {
	if m.auth.VerificationURIComplete != "" {
		return m.auth.VerificationURIComplete
	}
	return m.auth.VerificationURI
}

// Commands.

func (m *Model) configureClient() {
	m.cfg.DiscoveryURL = config.NormalizeDiscoveryURL(m.cfg.DiscoveryURL)
	m.client = &oauth.Client{
		HTTP:         &http.Client{Timeout: requestTimeout},
		ClientID:     m.cfg.ClientID,
		ClientSecret: m.cfg.ClientSecret,
		Resources:    m.cfg.Resources,
	}
}

// traced returns a copy of the client that records its HTTP exchange in ex,
// so a command can return the exchange in the same message as its result.
// Each call made with the client sends one request.
func (m Model) traced(ex *oauth.Exchange) *oauth.Client {
	c := *m.client
	c.OnExchange = func(e oauth.Exchange) { *ex = e }
	return &c
}

func (m Model) discover() tea.Cmd {
	hc, url := m.client.HTTP, m.cfg.DiscoveryURL
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
		defer cancel()
		start := time.Now()
		d, err := oauth.Discover(ctx, hc, url)
		ex := oauth.Exchange{Method: http.MethodGet, URL: url, Duration: time.Since(start), Err: err}
		if err == nil {
			ex.Status = http.StatusOK
		}
		return discoveredMsg{discovery: d, exchange: ex, err: err}
	}
}

func (m Model) requestDeviceCode() tea.Cmd {
	var ex oauth.Exchange
	client, scopes := m.traced(&ex), m.cfg.Scopes
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
		defer cancel()
		auth, err := devicecode.Request(ctx, client, scopes)
		return deviceCodeMsg{auth: auth, exchange: ex, err: err}
	}
}

func (m Model) schedulePoll() tea.Cmd {
	gen := m.gen
	return tea.Tick(m.interval, func(time.Time) tea.Msg { return pollTickMsg{gen: gen} })
}

func (m Model) poll() tea.Cmd {
	var ex oauth.Exchange
	client, gen, code := m.traced(&ex), m.gen, m.auth.DeviceCode
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
		defer cancel()
		tok, err := devicecode.Poll(ctx, client, code)
		return pollResultMsg{gen: gen, token: tok, exchange: ex, err: err}
	}
}

func (m Model) fetchUserInfo(accessToken string) tea.Cmd {
	var ex oauth.Exchange
	client := m.traced(&ex)
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
		defer cancel()
		info, err := client.UserInfo(ctx, accessToken)
		return userInfoMsg{info: info, exchange: ex, err: err}
	}
}

func (m Model) introspect(token string) tea.Cmd {
	var ex oauth.Exchange
	client, gen := m.traced(&ex), m.gen
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
		defer cancel()
		res, err := client.Introspect(ctx, token, oauth.HintAccessToken)
		return introspectMsg{gen: gen, result: res, exchange: ex, err: err}
	}
}

func (m Model) clock() tea.Cmd {
	gen := m.gen
	return tea.Tick(time.Second, func(time.Time) tea.Msg { return clockMsg{gen: gen} })
}

func copyToClipboard(text string) tea.Cmd {
	return func() tea.Msg {
		return copiedMsg{err: clipboard.WriteAll(text)}
	}
}

func openBrowser(url string) tea.Cmd {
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
		return browserMsg{err: cmd.Start()}
	}
}
