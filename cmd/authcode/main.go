// Command authcode is a terminal UI for testing the OAuth 2.0 Authorization
// Code Grant with PKCE against an OpenID Connect provider.
//
// By default the client is a public client whose client_id is the URL of a
// client ID metadata document (CIMD). The command serves the document and the
// redirect endpoint locally and exposes them through a cloudflared quick
// tunnel.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/thiskevinwang/oauth_harness/internal/clienthost"
	"github.com/thiskevinwang/oauth_harness/internal/config"
	"github.com/thiskevinwang/oauth_harness/internal/tui"
	"github.com/thiskevinwang/oauth_harness/internal/tui/authcodeui"
)

// defaultClientName is the CIMD document's client_name, shown on consent
// screens.
const defaultClientName = "OAuth Harness"

func main() {
	envFile := flag.String("env", ".env", "path to a .env file (optional)")
	scopes := flag.String("scopes", "", "space-separated scopes; overrides SCOPES")
	var resources config.StringList
	flag.Var(&resources, "resource", "RFC 8707 resource indicator; repeatable; overrides RESOURCE")
	noPKCE := flag.Bool("no-pkce", false, "send the authorization request without a PKCE code challenge")
	clientName := flag.String("client-name", defaultClientName, "client_name in the client ID metadata document")
	clientID := flag.String("client-id", "", "use this registered public client instead of a client ID metadata document; requires -redirect-uri")
	redirectURI := flag.String("redirect-uri", "", "loopback redirect URI registered for -client-id, such as http://127.0.0.1:8976"+clienthost.CallbackPath)
	flag.Parse()

	opts := authcodeui.Options{PKCE: !*noPKCE, ClientName: *clientName}
	if err := run(*envFile, *scopes, resources, *clientID, *redirectURI, opts); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(envFile, scopes string, resources []string, clientID, redirectURI string, opts authcodeui.Options) error {
	listenAddr := "127.0.0.1:0"
	switch {
	case clientID != "" && redirectURI == "":
		return errors.New("-client-id requires -redirect-uri")
	case clientID == "" && redirectURI != "":
		return errors.New("-redirect-uri requires -client-id")
	case clientID != "":
		addr, err := loopbackAddr(redirectURI)
		if err != nil {
			return err
		}
		listenAddr = addr
		opts.RedirectURI = redirectURI
	}

	cfg, fileLoaded, err := config.Load(envFile)
	if err != nil {
		return err
	}
	// CLIENT_ID and CLIENT_SECRET in the env file belong to the device flow
	// tester's client.
	cfg.ClientID, cfg.ClientSecret = clientID, ""
	if scopes != "" {
		cfg.Scopes = strings.Fields(scopes)
	}
	if len(resources) > 0 {
		cfg.Resources = resources
	}

	srv, err := clienthost.Listen(listenAddr)
	if err != nil {
		return err
	}
	defer srv.Close()
	opts.Server = srv

	final, err := tea.NewProgram(tui.New(authcodeui.New(opts), cfg, envFile, fileLoaded), tea.WithAltScreen()).Run()
	if err != nil {
		return err
	}
	if tok := final.(tui.Model).Token(); tok != nil {
		out, err := json.MarshalIndent(tok.Raw, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(out))
	}
	return nil
}

// loopbackAddr returns the address to listen on for a loopback redirect URI.
func loopbackAddr(redirectURI string) (string, error) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return "", fmt.Errorf("parse -redirect-uri: %w", err)
	}
	switch u.Hostname() {
	case "127.0.0.1", "localhost", "::1":
	default:
		return "", errors.New("-redirect-uri must use a loopback host: 127.0.0.1, localhost, or [::1]")
	}
	if u.Scheme != "http" || u.Port() == "" || u.Path != clienthost.CallbackPath {
		return "", fmt.Errorf("-redirect-uri must look like http://127.0.0.1:PORT%s", clienthost.CallbackPath)
	}
	return u.Host, nil
}
