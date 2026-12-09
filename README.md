# OAuth Device Flow Tester

A terminal UI for testing the OAuth 2.0 Device Authorization Grant ([RFC 8628](https://www.rfc-editor.org/rfc/rfc8628)) against an OpenID Connect provider.

It reads the provider's discovery document, requests a device code, shows the user code and verification URL, polls the token endpoint (handling `authorization_pending` and `slow_down`), then shows the token response, decoded JWT claims, and the userinfo response.

## Setup

```sh
cp .env.template .env   # optional; fill in what you have
task run                # or: go run ./cmd/devicecode
```

For other environments, put settings in `.env.staging` or `.env.production` (same keys as `.env.template`) and run `task run:staging` or `task run:production`. The header shows which env file was loaded. All `.env*` files except the template are gitignored.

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
