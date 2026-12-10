// Package authcodeui is the authorization code grant part of the
// authorization code tester. By default the client is a public client
// identified by a client ID metadata document (CIMD) served through a
// cloudflared quick tunnel, and the request uses PKCE.
package authcodeui

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/thiskevinwang/oauth_harness/internal/clienthost"
	"github.com/thiskevinwang/oauth_harness/internal/tui"
	"github.com/thiskevinwang/oauth_harness/oauth"
	"github.com/thiskevinwang/oauth_harness/oauth/authcode"
	"github.com/thiskevinwang/oauth_harness/oauth/cimd"
)

// prepareTimeout bounds starting the tunnel and waiting until the metadata
// document resolves in public DNS.
const prepareTimeout = 90 * time.Second

// Options configures the flow.
type Options struct {
	// Server serves the redirect endpoint and, for a CIMD client, the
	// metadata document. The caller closes it.
	Server *clienthost.Server
	// PKCE adds an S256 code challenge to the request.
	PKCE bool
	// ClientName is the CIMD document's client_name.
	ClientName string
	// RedirectURI, if set, selects a registered client: the session's
	// client_id is used as is, with this loopback redirect URI, and no tunnel
	// or metadata document. Otherwise the client is a CIMD client.
	RedirectURI string
}

type phase int

const (
	phasePreparing phase = iota
	phaseAuthorizing
	phaseExchanging
)

type (
	readyMsg struct {
		gen         int
		clientID    string
		redirectURI string
		elapsed     time.Duration
		err         error
	}
	callbackMsg struct{ query url.Values }
	tokenMsg    struct {
		gen      int
		token    oauth.Token
		exchange oauth.Exchange
		err      error
	}
)

// Flow sends the browser to the authorization endpoint, receives the
// redirect, and redeems the code.
type Flow struct {
	opts Options

	phase       phase
	ready       bool // The client ID and redirect URI are known.
	warned      bool
	redirectURI string
	state       string
	pkce        *authcode.PKCE
	authURL     string
	// waiting is set while a command reads the next redirect, so restarts
	// do not start a second reader.
	waiting bool
}

var _ tui.Flow = Flow{}

// New returns the authorization code flow.
func New(opts Options) Flow { return Flow{opts: opts} }

func (f Flow) usesCIMD() bool { return f.opts.RedirectURI == "" }

// Title implements tui.Flow.
func (Flow) Title() string { return "OAuth Authorization Code Tester" }

// Name implements tui.Flow.
func (Flow) Name() string { return "Authorization code flow" }

// NeedsClientCredentials implements tui.Flow. A CIMD client's ID comes from
// the tunnel, and a registered client's from the -client-id flag.
func (Flow) NeedsClientCredentials() bool { return false }

// HeaderLines implements tui.Flow.
func (f Flow) HeaderLines(*tui.Session) []string {
	client := "registered, public"
	if f.usesCIMD() {
		client = "client ID metadata document, public"
	}
	pkce := "off (-no-pkce)"
	if f.opts.PKCE {
		pkce = authcode.MethodS256
	}
	redirect := f.redirectURI
	if redirect == "" {
		redirect = tui.LabelStyle.Render("waiting for tunnel")
	}
	return []string{
		tui.KV("client", client) + "  " + tui.LabelStyle.Render("pkce ") + pkce,
		tui.KV("redirect_uri", redirect),
	}
}

// Start implements tui.Flow.
func (f Flow) Start(s *tui.Session) (tui.Flow, tea.Cmd) {
	if !f.warned {
		f.warned = true
		f.warn(s)
	}
	if f.ready {
		return f.authorize(s)
	}
	if !f.usesCIMD() {
		f.ready = true
		f.redirectURI = f.opts.RedirectURI
		return f.authorize(s)
	}
	f.phase = phasePreparing
	s.Logf("starting cloudflared tunnel to %s", f.opts.Server.LocalURL())
	return f, prepare(f.opts.Server, f.opts.ClientName, s.Gen)
}

func (f Flow) warn(s *tui.Session) {
	md := s.Client.Metadata
	if gts := md.GrantTypesSupported; len(gts) > 0 && !slices.Contains(gts, authcode.GrantType) {
		s.Logf("warning: grant_types_supported does not list authorization_code")
	}
	if ms := md.CodeChallengeMethodsSupported; f.opts.PKCE && len(ms) > 0 && !slices.Contains(ms, authcode.MethodS256) {
		s.Logf("warning: code_challenge_methods_supported does not list S256")
	}
	if f.usesCIMD() && !md.ClientIDMetadataDocumentSupported {
		s.Logf("warning: discovery does not advertise client_id_metadata_document_supported")
	}
}

// authorize builds a new authorization request and waits for its redirect.
func (f Flow) authorize(s *tui.Session) (tui.Flow, tea.Cmd) {
	state, err := authcode.NewState()
	if err != nil {
		s.Fail("authorization request", err)
		return f, nil
	}
	f.state, f.pkce = state, nil
	if f.opts.PKCE {
		p, err := authcode.NewPKCE()
		if err != nil {
			s.Fail("authorization request", err)
			return f, nil
		}
		f.pkce = &p
	}
	f.authURL, err = authcode.AuthorizationURL(s.Client, authcode.Request{
		RedirectURI: f.redirectURI,
		Scopes:      s.Config.Scopes,
		State:       f.state,
		PKCE:        f.pkce,
	})
	if err != nil {
		s.Fail("authorization request", err)
		return f, nil
	}
	if u, err := url.Parse(f.authURL); err == nil {
		s.LogDetails("authorization request ready; press o to open it", tui.ParamLines("query", u.Query()))
	}
	f.phase = phaseAuthorizing
	return f, f.waitForCallback()
}

func (f *Flow) waitForCallback() tea.Cmd {
	if f.waiting {
		return nil
	}
	f.waiting = true
	ch := f.opts.Server.Callbacks()
	return func() tea.Msg { return callbackMsg{query: <-ch} }
}

// Update implements tui.Flow.
func (f Flow) Update(s *tui.Session, msg tea.Msg) (tui.Flow, tea.Cmd) {
	switch msg := msg.(type) {
	case readyMsg:
		if msg.gen != s.Gen || f.phase != phasePreparing {
			return f, nil
		}
		if msg.err != nil {
			s.Fail("client metadata document", msg.err)
			return f, nil
		}
		s.Client.ClientID = msg.clientID
		f.redirectURI = msg.redirectURI
		f.ready = true
		s.Logf("client metadata document reachable at %s (%s)", msg.clientID, msg.elapsed.Round(100*time.Millisecond))
		return f.authorize(s)

	case callbackMsg:
		f.waiting = false
		return f.handleCallback(s, msg.query)

	case tokenMsg:
		if msg.gen != s.Gen || f.phase != phaseExchanging {
			return f, nil
		}
		s.LogExchange(msg.exchange)
		if msg.err != nil {
			s.Fail("token request", msg.err)
			return f, nil
		}
		s.Finish(msg.token)
		return f, nil
	}
	return f, nil
}

func (f Flow) handleCallback(s *tui.Session, q url.Values) (tui.Flow, tea.Cmd) {
	if f.phase != phaseAuthorizing || q.Get("state") != f.state {
		s.LogDetails("ignored a redirect for an earlier or unknown request", tui.ParamLines("query", q))
		if f.phase == phaseAuthorizing {
			return f, f.waitForCallback()
		}
		return f, nil
	}
	s.LogDetails("redirect received at "+f.redirectURI, tui.ParamLines("query", q))
	md := s.Client.Metadata
	code, err := authcode.ParseCallback(q, f.state, md.Issuer, md.AuthorizationResponseIssParameterSupported)
	if err != nil {
		var oe *oauth.OAuthError
		if errors.As(err, &oe) && !f.opts.PKCE && oe.Code == "invalid_request" {
			err = fmt.Errorf("%w (PKCE is off; the server may require it)", err)
		}
		s.Fail("authorization", err)
		return f, nil
	}
	f.phase = phaseExchanging
	verifier := ""
	if f.pkce != nil {
		verifier = f.pkce.Verifier
	}
	return f, exchange(s, code, f.redirectURI, verifier)
}

// HandleKey implements tui.Flow.
func (f Flow) HandleKey(_ *tui.Session, key string) (tui.Flow, tea.Cmd, bool) {
	if key == "o" && f.phase == phaseAuthorizing {
		return f, tui.OpenBrowser(f.authURL), true
	}
	return f, nil, false
}

// Keys implements tui.Flow.
func (f Flow) Keys() string {
	if f.phase == phaseAuthorizing {
		return "o open browser"
	}
	return ""
}

// View implements tui.Flow.
func (f Flow) View(_ *tui.Session, width int, spinner string) string {
	switch f.phase {
	case phasePreparing:
		return spinner + " Starting the tunnel and serving the client metadata document…\n" +
			tui.LabelStyle.Render("A new tunnel hostname can take several seconds to resolve.")
	case phaseExchanging:
		return tui.OKStyle.Render("✓ Redirect received.") + " " + spinner + " Exchanging the code…"
	}
	var b strings.Builder
	b.WriteString("Press o to open this URL, then sign in and approve:\n\n")
	b.WriteString(tui.AccentStyle.Render(tui.Indent(f.authURL, 2, width)) + "\n\n")
	b.WriteString(spinner + " Waiting for the redirect to " + f.redirectURI)
	return b.String()
}

// prepare starts the tunnel, serves the metadata document, and waits until
// the document resolves publicly.
func prepare(srv *clienthost.Server, clientName string, gen int) tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), prepareTimeout)
		defer cancel()
		start := time.Now()
		msg := readyMsg{gen: gen}
		base, err := srv.StartTunnel(ctx)
		if err != nil {
			msg.err = err
			return msg
		}
		msg.clientID = base + clienthost.MetadataPath
		msg.redirectURI = base + clienthost.CallbackPath
		if err := srv.SetDocument(cimd.PublicClient(msg.clientID, clientName, msg.redirectURI)); err != nil {
			msg.err = err
			return msg
		}
		msg.err = clienthost.WaitReachable(ctx, msg.clientID)
		msg.elapsed = time.Since(start)
		return msg
	}
}

func exchange(s *tui.Session, code, redirectURI, verifier string) tea.Cmd {
	var ex oauth.Exchange
	client, gen := s.Traced(&ex), s.Gen
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), tui.RequestTimeout)
		defer cancel()
		tok, err := authcode.Exchange(ctx, client, code, redirectURI, verifier)
		return tokenMsg{gen: gen, token: tok, exchange: ex, err: err}
	}
}
