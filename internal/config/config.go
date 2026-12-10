// Package config loads the tester's settings from a .env file and the
// process environment.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/joho/godotenv"
)

// Environment variable names.
const (
	EnvClientID           = "CLIENT_ID"
	EnvClientSecret       = "CLIENT_SECRET"
	EnvOpenIDDiscoveryURL = "OPENID_DISCOVERY_URL"
	EnvScopes             = "SCOPES"
	EnvResource           = "RESOURCE"
)

// DefaultScopes is used when SCOPES is unset.
const DefaultScopes = "openid profile email"

// Config holds the client settings for one run.
type Config struct {
	ClientID     string
	ClientSecret string
	DiscoveryURL string
	Scopes       []string
	// Resources are RFC 8707 resource indicators. Empty sends none.
	Resources []string
}

// Load reads envPath if it exists, then the process environment. Variables
// already set in the environment take precedence over the file. A missing
// file is not an error.
func Load(envPath string) (Config, bool, error) {
	fileLoaded := false
	if envPath != "" {
		err := godotenv.Load(envPath)
		switch {
		case err == nil:
			fileLoaded = true
		case errors.Is(err, fs.ErrNotExist):
		default:
			return Config{}, false, fmt.Errorf("load %s: %w", envPath, err)
		}
	}

	scopes := DefaultScopes
	if v := os.Getenv(EnvScopes); strings.TrimSpace(v) != "" {
		scopes = v
	}
	return Config{
		ClientID:     strings.TrimSpace(os.Getenv(EnvClientID)),
		ClientSecret: strings.TrimSpace(os.Getenv(EnvClientSecret)),
		DiscoveryURL: strings.TrimSpace(os.Getenv(EnvOpenIDDiscoveryURL)),
		Scopes:       strings.Fields(scopes),
		Resources:    strings.Fields(os.Getenv(EnvResource)),
	}, fileLoaded, nil
}

// NormalizeDiscoveryURL accepts an issuer URL or a full discovery URL and
// returns the discovery URL.
func NormalizeDiscoveryURL(raw string) string {
	u := strings.TrimSpace(raw)
	if u == "" || strings.Contains(u, "/.well-known/") {
		return u
	}
	return strings.TrimRight(u, "/") + "/.well-known/openid-configuration"
}

// StringList is a repeatable string flag.
type StringList []string

func (l *StringList) String() string { return strings.Join(*l, " ") }

// Set implements flag.Value.
func (l *StringList) Set(v string) error {
	*l = append(*l, v)
	return nil
}
