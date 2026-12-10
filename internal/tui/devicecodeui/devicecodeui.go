// Package devicecodeui is the device authorization grant (RFC 8628) part of
// the device flow tester.
package devicecodeui

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/thiskevinwang/oauth_harness/internal/tui"
	"github.com/thiskevinwang/oauth_harness/oauth"
	"github.com/thiskevinwang/oauth_harness/oauth/devicecode"
)

type phase int

const (
	phaseRequestingCode phase = iota
	phaseWaiting
)

type (
	deviceCodeMsg struct {
		gen      int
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
	clockMsg struct{ gen int }
)

// Flow requests a device code, shows it, and polls for the token.
type Flow struct {
	phase     phase
	auth      devicecode.Authorization
	expiresAt time.Time
	interval  time.Duration
	polls     int
	lastPoll  string
}

var _ tui.Flow = Flow{}

// New returns the device flow.
func New() Flow { return Flow{} }

// Title implements tui.Flow.
func (Flow) Title() string { return "OAuth Device Flow Tester" }

// Name implements tui.Flow.
func (Flow) Name() string { return "Device flow" }

// NeedsClientCredentials implements tui.Flow.
func (Flow) NeedsClientCredentials() bool { return true }

// HeaderLines implements tui.Flow.
func (Flow) HeaderLines(*tui.Session) []string { return nil }

// Start implements tui.Flow.
func (f Flow) Start(s *tui.Session) (tui.Flow, tea.Cmd) {
	if gts := s.Client.Metadata.GrantTypesSupported; len(gts) > 0 && !slices.Contains(gts, devicecode.GrantType) {
		s.Logf("warning: grant_types_supported does not list the device_code grant")
	}
	f = Flow{phase: phaseRequestingCode}
	return f, requestDeviceCode(s)
}

// Update implements tui.Flow.
func (f Flow) Update(s *tui.Session, msg tea.Msg) (tui.Flow, tea.Cmd) {
	switch msg := msg.(type) {
	case deviceCodeMsg:
		if msg.gen != s.Gen {
			return f, nil
		}
		s.LogExchange(msg.exchange)
		if msg.err != nil {
			s.Fail("device authorization", msg.err)
			return f, nil
		}
		f.auth = msg.auth
		f.expiresAt = time.Now().Add(time.Duration(msg.auth.ExpiresIn) * time.Second)
		f.interval = time.Duration(msg.auth.Interval) * time.Second
		f.polls = 0
		f.lastPoll = "waiting for first poll"
		f.phase = phaseWaiting
		return f, tea.Batch(f.schedulePoll(s.Gen), clock(s.Gen))

	case clockMsg:
		if msg.gen != s.Gen || f.phase != phaseWaiting {
			return f, nil
		}
		if f.expiresIn() <= 0 {
			s.Fail("polling", fmt.Errorf("device code expired before the user finished"))
			return f, nil
		}
		return f, clock(s.Gen)

	case pollTickMsg:
		if msg.gen != s.Gen || f.phase != phaseWaiting {
			return f, nil
		}
		return f, poll(s, f.auth.DeviceCode)

	case pollResultMsg:
		if msg.gen != s.Gen || f.phase != phaseWaiting {
			return f, nil
		}
		s.LogExchange(msg.exchange)
		return f.handlePollResult(s, msg)
	}
	return f, nil
}

func (f Flow) handlePollResult(s *tui.Session, msg pollResultMsg) (tui.Flow, tea.Cmd) {
	f.polls++
	step := devicecode.NextPoll(msg.err, f.interval)
	switch {
	case step.Err != nil:
		s.Fail("polling", step.Err)
		return f, nil
	case step.Done:
		f.lastPoll = "token issued"
		s.Finish(msg.token)
		return f, nil
	}
	f.lastPoll = oauth.ErrorCode(msg.err)
	if step.Wait != f.interval {
		f.lastPoll += fmt.Sprintf(", interval now %s", step.Wait)
	}
	f.interval = step.Wait
	return f, f.schedulePoll(s.Gen)
}

// HandleKey implements tui.Flow.
func (f Flow) HandleKey(_ *tui.Session, key string) (tui.Flow, tea.Cmd, bool) {
	if key == "o" && f.phase == phaseWaiting {
		return f, tui.OpenBrowser(f.verificationURL()), true
	}
	return f, nil, false
}

// Keys implements tui.Flow.
func (f Flow) Keys() string {
	if f.phase == phaseWaiting {
		return "o open browser"
	}
	return ""
}

// View implements tui.Flow.
func (f Flow) View(_ *tui.Session, width int, spinner string) string {
	if f.phase == phaseRequestingCode {
		return spinner + " Requesting device code…"
	}
	var b strings.Builder
	b.WriteString("Open this URL and enter the code:\n\n")
	b.WriteString(tui.AccentStyle.Render(tui.Indent(f.auth.VerificationURI, 2, width)) + "\n\n")
	b.WriteString(tui.CodeStyle.Render(f.auth.UserCode) + "\n\n")
	if f.auth.VerificationURIComplete != "" {
		b.WriteString(tui.LabelStyle.Render("Or open the prefilled URL:") + "\n" + tui.Indent(f.auth.VerificationURIComplete, 2, width) + "\n\n")
	}
	remaining := max(f.expiresIn(), 0)
	b.WriteString(spinner + " Waiting for approval\n")
	b.WriteString(fmt.Sprintf("%s  %s  %s\n",
		tui.KV("expires in", remaining.String()),
		tui.KV("interval", f.interval.String()),
		tui.KV("polls", fmt.Sprint(f.polls)),
	))
	b.WriteString(tui.KV("last response", f.lastPoll))
	return b.String()
}

func (f Flow) expiresIn() time.Duration {
	return time.Until(f.expiresAt).Truncate(time.Second)
}

func (f Flow) verificationURL() string {
	if f.auth.VerificationURIComplete != "" {
		return f.auth.VerificationURIComplete
	}
	return f.auth.VerificationURI
}

func requestDeviceCode(s *tui.Session) tea.Cmd {
	var ex oauth.Exchange
	client, gen, scopes := s.Traced(&ex), s.Gen, s.Config.Scopes
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), tui.RequestTimeout)
		defer cancel()
		auth, err := devicecode.Request(ctx, client, scopes)
		return deviceCodeMsg{gen: gen, auth: auth, exchange: ex, err: err}
	}
}

func (f Flow) schedulePoll(gen int) tea.Cmd {
	return tea.Tick(f.interval, func(time.Time) tea.Msg { return pollTickMsg{gen: gen} })
}

func poll(s *tui.Session, deviceCode string) tea.Cmd {
	var ex oauth.Exchange
	client, gen := s.Traced(&ex), s.Gen
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), tui.RequestTimeout)
		defer cancel()
		tok, err := devicecode.Poll(ctx, client, deviceCode)
		return pollResultMsg{gen: gen, token: tok, exchange: ex, err: err}
	}
}

func clock(gen int) tea.Cmd {
	return tea.Tick(time.Second, func(time.Time) tea.Msg { return clockMsg{gen: gen} })
}
