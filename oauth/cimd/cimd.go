// Package cimd builds OAuth Client ID Metadata Documents
// (draft-ietf-oauth-client-id-metadata-document): JSON documents served at
// an HTTPS URL that is itself the client_id.
package cimd

import "github.com/thiskevinwang/oauth_harness/oauth/authcode"

// Document is a client ID metadata document. Its fields are OAuth Dynamic
// Client Registration metadata (RFC 7591 §2).
type Document struct {
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
}

// PublicClient returns the document for a public authorization code client:
// no client secret, token_endpoint_auth_method none, and refresh tokens
// allowed.
func PublicClient(clientID, clientName string, redirectURIs ...string) Document {
	return Document{
		ClientID:                clientID,
		ClientName:              clientName,
		RedirectURIs:            redirectURIs,
		GrantTypes:              []string{authcode.GrantType, "refresh_token"},
		ResponseTypes:           []string{"code"},
		TokenEndpointAuthMethod: "none",
	}
}
