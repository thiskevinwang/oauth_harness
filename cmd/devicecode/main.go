// Command devicecode is a terminal UI for testing the OAuth 2.0 Device
// Authorization Grant (RFC 8628) against an OpenID Connect provider.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/thiskevinwang/oauth_harness/internal/config"
	"github.com/thiskevinwang/oauth_harness/internal/tui"
	"github.com/thiskevinwang/oauth_harness/internal/tui/devicecodeui"
)

func main() {
	envFile := flag.String("env", ".env", "path to a .env file (optional)")
	scopes := flag.String("scopes", "", "space-separated scopes; overrides SCOPES")
	var resources config.StringList
	flag.Var(&resources, "resource", "RFC 8707 resource indicator; repeatable; overrides RESOURCE")
	flag.Parse()

	if err := run(*envFile, *scopes, resources); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(envFile, scopes string, resources []string) error {
	cfg, fileLoaded, err := config.Load(envFile)
	if err != nil {
		return err
	}
	if scopes != "" {
		cfg.Scopes = strings.Fields(scopes)
	}
	if len(resources) > 0 {
		cfg.Resources = resources
	}

	final, err := tea.NewProgram(tui.New(devicecodeui.New(), cfg, envFile, fileLoaded), tea.WithAltScreen()).Run()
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
