# OAuth Testers

Terminal UIs for testing OAuth 2.0 flows against an OpenID Connect provider:

- `devicecode`: the Device Authorization Grant ([RFC 8628](https://www.rfc-editor.org/rfc/rfc8628)). It requests a device code, shows the user code and verification URL, and polls the token endpoint (handling `authorization_pending` and `slow_down`).
- `authcode`: the Authorization Code Grant with PKCE ([RFC 7636](https://www.rfc-editor.org/rfc/rfc7636)). By default the client is a public client identified by a client ID metadata document. See [Authorization code tester](#authorization-code-tester).

Both read the provider's discovery document, then show the token response, decoded JWT claims, and the userinfo response.

## Setup

```sh
cp .env.template .env   # optional; fill in what you have
task run                # device flow; or: go run ./cmd/devicecode
task authcode           # authorization code; or: go run ./cmd/authcode
```

For other environments, put settings in `.env.staging` or `.env.production` (same keys as `.env.template`) and run `task run:staging`, `task run:production`, `task authcode:staging`, or `task authcode:production`. The header shows which env file was loaded. All `.env*` files except the template are gitignored.

Other targets: `task test`, `task check` (gofmt, vet, test), `task build`. Pass flags with `task run -- -resource https://api.example.com`.

Settings come from `.env`, then the process environment (environment wins). Any of these left empty is prompted for at startup:

| Variable | Notes |
| --- | --- |
| `CLIENT_ID` | Required. |
| `CLIENT_SECRET` | Leave blank at the prompt for a public client. |
| `OPENID_DISCOVERY_URL` | Discovery URL or issuer URL; `/.well-known/openid-configuration` is appended when missing. |
| `SCOPES` | Optional, space-separated. Defaults to `openid profile email`. |
| `RESOURCE` | Optional, space-separated [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707) resource indicators, sent as `resource` on the device authorization and token requests. |

Flags: `-env PATH` reads a different env file; `-scopes "openid email"` overrides `SCOPES`; `-resource URI` (repeatable) overrides `RESOURCE`.

## Client authentication

With a secret, the client uses `client_secret_basic` unless the provider only advertises `client_secret_post`. Without one, it sends only `client_id`.

## Keys

| Screen | Keys |
| --- | --- |
| Prompt | `tab`/`↑↓` move, `enter` next/submit, `esc` quit |
| Waiting | `o` open the verification URL in a browser, `c` copy, `W` toggle verbose log, `q` quit |
| Result | `↑↓`/`pgup`/`pgdn` scroll, `i` introspect the access token, `r` run again, `c` copy, `W` toggle verbose log, `q` quit |
| Error | `r` retry, `c` copy, `W` toggle verbose log, `q` quit |

`c` copies the screen to the clipboard as plain text: the header, the results or status, and the whole log, without the key help. Values cut to the terminal width stay cut, so copy tokens from the stdout output instead.

The verbose log wraps long lines and lists each request's query and form parameters and its `Authorization` scheme. `client_secret` and credentials are redacted; `device_code` is shown.

On exit after a successful run, the full token response is printed to stdout as JSON, so `go run ./cmd/devicecode > tokens.json` captures it.

JWT claims are decoded without verifying signatures; this is a testing tool.

## Token introspection

When the discovery document lists an `introspection_endpoint`, `i` on the result screen sends the access token there ([RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)) with `token_type_hint=access_token` and shows the response. This is how a resource server checks an opaque token, such as a Clerk OAuth access token. Press `i` again to recheck, for example after revoking the token. Resource indicators are not sent.

Clerk's endpoint (`/oauth/token_info`) accepts only HTTP Basic client credentials, so introspection needs `CLIENT_SECRET`. A public client gets `401 request_unauthorized`.


## Authorization code tester

`task authcode` runs the authorization code flow with a client whose `client_id` is the URL of a [client ID metadata document](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/) (CIMD). It needs [`cloudflared`](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/) (`brew install cloudflared`).

1. It serves the document and a redirect endpoint on a local port and starts a cloudflared quick tunnel to it.
2. The `client_id` becomes `https://<random>.trycloudflare.com/oauth-client.json` and the `redirect_uri` becomes `https://<random>.trycloudflare.com/callback`. The document lists that redirect URI, the `authorization_code` and `refresh_token` grants, and `token_endpoint_auth_method: none`: a public client with no secret.
3. It waits until the document resolves in public DNS, then builds the authorization request with an S256 code challenge. Press `o` to open it, then sign in and approve.
4. It checks the redirect's `state` (and `iss`, per [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)), redeems the code with the `code_verifier`, and shows the result screen.

It uses `OPENID_DISCOVERY_URL`, `SCOPES`, and `RESOURCE` from the env file. `CLIENT_ID` and `CLIENT_SECRET` are ignored, because they belong to the device flow's client. `r` starts a new authorization request on the same tunnel; quitting stops the tunnel.

| Flag | Notes |
| --- | --- |
| `-no-pkce` | Sends the request without a code challenge. Clerk requires PKCE for CIMD clients, so expect `invalid_request`. |
| `-client-name NAME` | The document's `client_name`, shown on the consent screen. Defaults to `OAuth Harness`. |
| `-client-id ID -redirect-uri http://127.0.0.1:PORT/callback` | Uses a registered public client instead of a CIMD document, with no tunnel. The redirect URI must be registered for the client. |
| `-env`, `-scopes`, `-resource` | As for the device flow. |

On Clerk, CIMD clients can use only the authorization code and refresh token grants, which is why the device flow tester has no CIMD option.
