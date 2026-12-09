package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
)

// Token type hints for Introspect (RFC 7009 §2.1, reused by RFC 7662).
const (
	HintAccessToken  = "access_token"
	HintRefreshToken = "refresh_token"
)

// Introspection is an introspection endpoint response (RFC 7662 §2.2). Raw
// keeps every field the server returned.
type Introspection struct {
	Active bool `json:"active"`

	Raw map[string]any `json:"-"`
}

// Introspect asks the introspection endpoint (RFC 7662) about token, which is
// how a resource server checks an opaque token. tokenTypeHint may be empty.
//
// The request carries the client's authentication but no resource
// indicators. Providers usually require a confidential client here: Clerk,
// for example, accepts only HTTP Basic client credentials or a Bearer token.
func (c *Client) Introspect(ctx context.Context, token, tokenTypeHint string) (Introspection, error) {
	var in Introspection
	if c.Metadata.IntrospectionEndpoint == "" {
		return in, errors.New("discovery document has no introspection_endpoint")
	}
	form := url.Values{"token": {token}}
	if tokenTypeHint != "" {
		form.Set("token_type_hint", tokenTypeHint)
	}
	body, err := c.post(ctx, c.Metadata.IntrospectionEndpoint, form)
	if err != nil {
		return in, err
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return in, fmt.Errorf("decode introspection response: %w", err)
	}
	if err := json.Unmarshal(body, &in.Raw); err != nil {
		return in, fmt.Errorf("decode introspection response: %w", err)
	}
	if _, ok := in.Raw["active"]; !ok {
		return in, fmt.Errorf("introspection response has no active field: %s", truncate(string(body), 200))
	}
	return in, nil
}
