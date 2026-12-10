package tui

import (
	"fmt"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/thiskevinwang/oauth_harness/internal/config"
	"github.com/thiskevinwang/oauth_harness/oauth"
)

// Flow is one grant type's part of a tester: the steps between discovery and
// the token response. The shell (Model) owns the rest: the settings prompt,
// discovery, the header, the request log, the result screen with userinfo
// and introspection, copying, and restarts.
//
// Flows are values. Each method returns the updated flow, and takes the
// session by pointer so it can log, finish, or fail.
type Flow interface {
	// Title is the header title, such as "OAuth Device Flow Tester".
	Title() string
	// Name names the flow on the result screen, such as "Device flow".
	Name() string
	// NeedsClientCredentials reports whether the settings prompt asks for a
	// missing client_id and client_secret.
	NeedsClientCredentials() bool
	// HeaderLines returns extra header rows.
	HeaderLines(s *Session) []string
	// Start begins the flow once discovery is done, and again on restart.
	Start(s *Session) (Flow, tea.Cmd)
	// Update handles messages the shell does not know.
	Update(s *Session, msg tea.Msg) (Flow, tea.Cmd)
	// HandleKey handles a key press while the flow runs. handled is false
	// for keys the flow does not use.
	HandleKey(s *Session, key string) (f Flow, cmd tea.Cmd, handled bool)
	// View renders the running flow. spinner is the current spinner frame.
	View(s *Session, width int, spinner string) string
	// Keys describes the running flow's keys for the help line, or "".
	Keys() string
}

// Session is the state a flow shares with the shell.
type Session struct {
	Config config.Config
	Client *oauth.Client
	// Gen changes on every restart. Flows tag their commands with it and
	// drop messages from earlier runs.
	Gen int

	log     Log
	outcome *outcome // Set by Finish or Fail, taken by the shell.
}

type outcome struct {
	token *oauth.Token
	stage string
	err   error
}

// Logf adds a line to the request log.
func (s *Session) Logf(format string, args ...any) {
	s.log.add(logEntry{text: fmt.Sprintf(format, args...)})
}

// LogDetails adds a line with details shown in verbose mode.
func (s *Session) LogDetails(text string, details []string) {
	s.log.add(logEntry{text: text, details: details})
}

// LogExchange adds an HTTP request and its result to the log.
func (s *Session) LogExchange(ex oauth.Exchange) {
	s.log.addExchange(ex)
}

// Finish ends the flow with a token. The shell then fetches userinfo and
// shows the result screen.
func (s *Session) Finish(tok oauth.Token) {
	s.outcome = &outcome{token: &tok}
}

// Fail ends the flow with an error from stage, such as "polling".
func (s *Session) Fail(stage string, err error) {
	s.outcome = &outcome{stage: stage, err: err}
}

// Traced returns a copy of the client that records its HTTP exchange in ex,
// so a command can return the exchange in the same message as its result.
// Each call made with the client sends one request.
func (s *Session) Traced(ex *oauth.Exchange) *oauth.Client {
	c := *s.Client
	c.OnExchange = func(e oauth.Exchange) { *ex = e }
	return &c
}

// Outcome reports what Finish or Fail recorded and the shell has not yet
// taken: a token, or the failed stage and its error. It is for flow tests.
func (s *Session) Outcome() (tok *oauth.Token, stage string, err error) {
	if s.outcome == nil {
		return nil, "", nil
	}
	return s.outcome.token, s.outcome.stage, s.outcome.err
}
