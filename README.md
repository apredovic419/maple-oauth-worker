# maple-oauthd-worker

`maple-oauthd-worker` is a Cloudflare-native OAuth confidential client and
short-lived login-ticket issuer for game servers.

It completes OAuth authorization-code flows without exposing provider client
secrets to the game client, then converts the authenticated provider identity
into a 60-second Ed25519-signed ticket. The game server only holds the public
key and never needs an OAuth SDK, provider access token, or outbound HTTP
client.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/apredovic419/maple-oauth-worker)

## Quick start

```bash
npm ci
node scripts/keygen.mjs new          # prints the two secrets and the public key
npx wrangler deploy
npx wrangler secret put TICKET_SEED_B64
npx wrangler secret put STATE_KEY_B64
```

Or connect this repository in the Cloudflare dashboard (**Workers & Pages →
Create → Import a repository**) and let Workers Builds deploy every push.

Deploy first, configure second: a Worker with no secrets deploys and runs,
answering `503 {"error":"not_configured"}` on the endpoints that need key
material while `/healthz` stays `ok` and the logs name the missing value. Then
add a provider:

```jsonc
// PROVIDERS var — key order is the order a login screen renders
{ "github": { "kind": "github", "display_name": "GitHub", "client_id": "Iv1.abc123" } }
```

```bash
npx wrangler secret put GITHUB_CLIENT_SECRET
```

[docs/deployment.md](docs/deployment.md) walks the whole thing, including
generic OAuth2 providers and the values to pin before real players arrive.

## Why this service exists

OAuth and the game login protocol have different trust boundaries:

- OAuth providers require a confidential backend that can protect a
  `client_secret`.
- Native and browser game clients cannot safely hold that secret.
- The game server should not need provider-specific SDKs or direct internet
  access.
- The browser that completes consent may be on a different network from the
  game client that started the login.

This service acts as a small broker between those systems. It proves the OAuth
identity once, signs a narrowly scoped login assertion, and does not persist
provider access tokens or short-lived authorization state beyond the flow.

It deliberately does **not** connect to the game database. Resolving or
creating a game account remains the game server's responsibility.

## Architecture

```text
Game client                     Browser
    |                              |
    | 1. POST /oauth/session       | 2. OAuth consent
    | 5. POST /oauth/ticket        | 3. Provider callback
    |                              |
    +---------------+--------------+
                    |
             Cloudflare Worker
              |             |
              |             +--- OAuth provider APIs via fetch()
              |
              +----------------- OAuthSession Durable Object
                                  one object per authorization
```

The public Worker handles routing, validation, provider requests, ticket
signing, CORS, and rate limiting. Each authorization is backed by its own
Durable Object, which serializes state transitions and persists them across
Worker restarts or object eviction.

The implementation uses Cloudflare platform primitives directly:

- **Workers** for the HTTP API;
- **Durable Objects** for strongly consistent, single-use OAuth sessions;
- **Web Crypto** for SHA-256, HMAC-SHA-256, AES-256-GCM, and Ed25519;
- **Worker Secrets** for private keys and provider credentials;
- **Worker vars** for versioned, non-secret configuration;
- **Workers Rate Limiting** as an abuse-damping layer;
- **Workers Observability** for structured logs and traces.

Workers KV is intentionally not part of the initial session design. KV is
eventually consistent and is not suitable for consuming an OAuth state or login
ticket exactly once. It may be added later for non-sensitive, read-heavy runtime
configuration.

## OAuth flow

### 1. Start an authorization

The game client generates a random verifier and sends only its SHA-256
challenge:

```http
POST /oauth/session
Content-Type: application/json

{
  "provider": "github",
  "challenge": "<base64url-no-pad SHA-256 digest>",
  "client_kind": "native"
}
```

The service creates a Durable Object session and returns:

```json
{
  "session_id": "...",
  "authorize_url": "https://github.com/login/oauth/authorize?...",
  "poll_interval_ms": 1500,
  "expires_in": 300
}
```

The client opens `authorize_url` in the user's browser. The `state` parameter is
a sealed locator for the Durable Object plus a one-time nonce — AES-GCM
encrypted, so it is opaque to the provider and to anything that logs the
redirect. It contains no login ticket and no verifier.

### 2. Complete consent in the browser

The OAuth provider redirects to:

```http
GET /oauth/callback/{provider}?code=...&state=...
```

The Worker authenticates `state`, atomically consumes its nonce, exchanges the
authorization code for provider identity data, and signs a login ticket. The
browser receives only a small success or failure page. The ticket is never
placed in callback HTML, a redirect URL, browser storage, or a screenshotable
page.

### 3. Claim the ticket from the game client

The game client polls with the verifier that never left the client before this
point:

```http
POST /oauth/ticket
Content-Type: application/json

{
  "session_id": "...",
  "verifier": "<original verifier>"
}
```

Possible results:

| Status | Meaning                                       |
| ------ | --------------------------------------------- |
| `200`  | Ticket returned and session consumed          |
| `202`  | Authorization is still pending                |
| `409`  | The user denied authorization                 |
| `410`  | Unknown, expired, consumed, or wrong verifier |
| `429`  | Rate limited                                  |

Unknown sessions, expired sessions, consumed sessions, and verifier mismatches
share the same `410` response so the endpoint cannot be used as a session
oracle. A wrong verifier does not consume the legitimate session.

## HTTP API

| Method   | Path                         | Purpose                                          |
| -------- | ---------------------------- | ------------------------------------------------ |
| `POST`   | `/oauth/session`             | Start an OAuth authorization                     |
| `GET`    | `/oauth/callback/{provider}` | Receive the provider redirect                    |
| `POST`   | `/oauth/ticket`              | Poll and claim a completed ticket                |
| `DELETE` | `/oauth/session/{id}`        | Best-effort cancellation; always `204`           |
| `GET`    | `/oauth/providers`           | List enabled providers in display order          |
| `POST`   | `/jwt/exchange`              | Exchange a trusted web JWT for an account ticket |
| `GET`    | `/healthz`                   | Stateless liveness check                         |

All API errors use a small machine-readable JSON object:

```json
{ "error": "error_code" }
```

## Login ticket format

The wire format is intentionally small and independent of JOSE:

```text
ticket  = base64url_no_pad(payload_json_bytes)
          "."
          base64url_no_pad(ed25519_signature)

signature = Ed25519(private_key, payload_json_bytes)
```

An OAuth ticket payload has the following fields in this exact order:

```json
{
  "v": 1,
  "iss": "maple-oauthd",
  "aud": "gameserver",
  "typ": "oauth",
  "prv": "github",
  "sub": "1234567",
  "nam": "octocat",
  "jti": "random-one-time-id",
  "iat": 1754500000,
  "exp": 1754500060
}
```

`nam` is optional and is never used as an identity key. The stable identity is
only `(prv, sub)`. Email is never requested or used for matching.

The service can also exchange a short-lived HS256 JWT issued by a trusted web
backend. That produces an account ticket:

```json
{
  "v": 1,
  "iss": "maple-oauthd",
  "aud": "gameserver",
  "typ": "acct",
  "acc": "existing-account-name",
  "jti": "random-one-time-id",
  "iat": 1754500000,
  "exp": 1754500060
}
```

An account ticket names an existing account. It must not implicitly create a
new account.

## Game server implementation

The game server only needs an Ed25519 public key and a small ticket verifier. It
must not call OAuth providers and must not share the Worker's private key.

Process a login ticket in this order:

1. Enforce a conservative maximum ticket length and split on exactly one `.`.
2. Decode the payload and signature using strict, unpadded base64url rules.
3. Verify the Ed25519 signature over the **raw payload JSON bytes**.
4. Parse JSON only after the signature is valid.
5. Require the supported schema version, issuer, configured audience, ticket
   type, timestamps, and type-specific fields.
6. Reject expired tickets, implausible issue times, and lifetimes over 60
   seconds. Apply only a small, configured clock-skew allowance.
7. Atomically insert `jti` into a replay store with a TTL. Reject the ticket if
   the key already exists.
8. Resolve the asserted identity and continue through the server's normal login
   success path.

For `typ: "oauth"`, resolve the account by the unique pair `(prv, sub)`. A
server may create an account on first login, but identity lookup and account
creation must happen in one database transaction with an appropriate unique
constraint. Never merge accounts by email or display name.

For `typ: "acct"`, look up the existing account named by `acc`. Reject the
ticket if it does not exist; do not create an account and do not modify OAuth
identity bindings.

The replay store is part of the game server, not this Worker. A single login
server can use a bounded in-memory TTL set. Multiple login-server replicas must
use a shared store such as Redis with an atomic set-if-absent operation and
expiry.

[docs/protocol.md](docs/protocol.md) states these rules normatively.

The game client should submit the ticket over the existing game login
connection using a dedicated login opcode. It may decode the payload for local
display or stable client metadata, but it must not treat that unverified payload
as authoritative; only the game server's signature verification establishes
identity.

## Configuration model

Configuration is divided by sensitivity and consistency requirements:

- **Worker vars:** public base URL, ticket audience and TTL, session TTL, poll
  interval, exact CORS allowlist, provider endpoints, provider client IDs, and
  enabled flags.
- **Worker Secrets:** the raw Ed25519 seed, the AES-GCM key that seals OAuth
  `state`, OAuth provider client secrets, and the optional web-JWT HMAC secret.
- **Workers KV, optional:** future non-sensitive settings that must change
  without deploying a new Worker version.

Secrets must never appear in `wrangler.jsonc`, source code, logs, fixtures, or
release artifacts. Development, staging, and production must use separate
Worker environments, credentials, OAuth applications, and ticket audiences.

## Security properties

- Provider client secrets and the Ed25519 private key never reach a client.
- OAuth `state` is encrypted and authenticated, bound to one Durable Object,
  and consumed once. It is opaque to the provider and to the browser: nothing
  readable, including the session id, can be recovered from it.
- Ticket possession is protected by a PKCE-style verifier challenge.
- Tickets have a maximum 60-second lifetime and a one-time `jti`.
- Tickets are audience-bound so staging assertions cannot be replayed in
  production.
- OAuth identity matching uses only the provider's stable subject identifier.
- Callback pages use a restrictive CSP and contain no external assets or
  credentials.
- CORS origins are matched exactly rather than by prefix or suffix.
- Rate limiting is abuse mitigation, not authentication or accounting.
- Logs exclude authorization codes, access tokens, JWTs, tickets, verifiers,
  state values, raw user profiles, and secrets.

## Development

```bash
npm ci
cp .dev.vars.example .dev.vars      # fill in the keys from `keygen new`
npm run dev                          # http://localhost:8787
npm run check                        # format, lint, typecheck, test, dry-run deploy
```

Local development needs no OAuth application and no network: the built-in mock
provider completes an entire authorization inside the Worker. It is refused
outside `ENVIRONMENT=development`, because an instance running it would mint a
ticket for anyone who reached the callback.

The toolchain is TypeScript in strict mode, Hono for routing, Wrangler with
generated binding types, and Cloudflare's Vitest Workers integration — so tests
run inside workerd against real Durable Objects rather than against a simulation.

The suite is in three parts: unit tests for the primitives, integration tests
that walk whole authorizations through the router, and byte-for-byte
interoperability vectors produced by the reference implementation in another
language. That last one is a tripwire: if it fails, the wire format changed.

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Documentation

|                                                  |                                                                     |
| ------------------------------------------------ | ------------------------------------------------------------------- |
| [docs/protocol.md](docs/protocol.md)             | The frozen HTTP contract, the ticket format, and how to verify one  |
| [docs/deployment.md](docs/deployment.md)         | Deploying, configuring providers, and what to pin before production |
| [docs/security-model.md](docs/security-model.md) | What is trusted with what, and why the design is shaped this way    |
| [SECURITY.md](SECURITY.md)                       | Reporting a vulnerability, and what is in scope                     |

## License

Dual-licensed under **Apache-2.0 OR MIT**, matching the Halcyon workspace this
service was extracted from. The interoperability fixtures and any documentation
carried over from that project are covered by the same terms.
