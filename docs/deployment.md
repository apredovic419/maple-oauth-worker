# Deployment

Two paths. Both end with the same Worker; pick whichever matches how you like to
operate.

- **Connect a Git repository** — Cloudflare builds and deploys on every push.
- **Deploy from your machine** — `npx wrangler deploy`.

Either way the sequence is the same: deploy first, then set secrets, then
configure providers. A Worker with no secrets deploys and runs; every endpoint
that needs key material answers `503 {"error":"not_configured"}` and logs exactly
which value is missing, while `/healthz` keeps answering `ok`. That ordering is
deliberate — it means the first deploy cannot fail for a reason you have not had
a chance to fix yet.

## 1. Generate key material

```bash
node scripts/keygen.mjs new
```

This prints three values and stores nothing:

| Value                    | Kind   | Purpose                                                |
| ------------------------ | ------ | ------------------------------------------------------ |
| `TICKET_SEED_B64`        | secret | Ed25519 private key, as base64 of the raw 32-byte seed |
| `STATE_KEY_B64`          | secret | AES-256-GCM key that seals the OAuth `state` parameter |
| `TICKET_PUBLIC_SPKI_B64` | var    | The public key a game server pins; safe to commit      |

Keep the seed somewhere you can get it back from. Losing it is survivable — mint
a new one and update the game server's public key — but it is a coordinated
change, not a quiet one.

Already have a seed from elsewhere? Derive its public half with
`node scripts/keygen.mjs pub <seed>` rather than re-deriving it by hand.

## 2. Deploy

### Connect a Git repository

In the Cloudflare dashboard: **Workers & Pages → Create → Workers → Import a
repository**, pick this repository, and accept the defaults. Cloudflare reads
`wrangler.jsonc`, so the build command is `npm ci` and the deploy command is
`npx wrangler deploy`; the Durable Object namespace and its migration are created
on the first deploy.

Every push to the production branch redeploys. Wrangler's version history keeps
the previous deployment one click away.

### Deploy from your machine

```bash
npm ci
npx wrangler deploy
```

Either way, confirm the Worker is up before going further:

```bash
curl https://<your-worker>.workers.dev/healthz          # -> ok
curl https://<your-worker>.workers.dev/oauth/providers  # -> 503 not_configured, for now
```

## 3. Describe your deployment

Everything specific to _your_ deployment lives in one gitignored file, applied
with one command. Nothing about it is in the repository — not the secrets, and
not the hostnames, client ids or audience either. A fork of this repository
deploys with generic defaults and nothing of yours baked in.

```bash
cp deployment.example.json deployment.json
```

Fill it in:

| Key                                      | What it is                                                                                                                                                                                             |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `TICKET_SEED_B64`                        | Ed25519 private key, from step 1. **Secret.**                                                                                                                                                          |
| `STATE_KEY_B64`                          | AES-256-GCM key that seals OAuth `state`, from step 1. **Secret.**                                                                                                                                     |
| `PUBLIC_BASE_URL`                        | Exact public origin, no trailing slash and no path. The redirect URI handed to providers is `{PUBLIC_BASE_URL}/oauth/callback/{provider}`, which must match the provider's registration byte for byte. |
| `TICKET_AUDIENCE`                        | Must equal the game server's expected audience. Give each environment its own value — this is what stops a staging ticket working against production.                                                  |
| `TICKET_PUBLIC_SPKI_B64`                 | The public key from step 1. Optional; when set, the Worker refuses to serve unless its private key derives to exactly this.                                                                            |
| `ALLOWED_ORIGINS`                        | JSON array of exact browser origins, as a string. Empty grants no browser access; native clients send no `Origin` and are unaffected.                                                                  |
| `PROVIDERS`                              | JSON object of enabled providers, as a string. Key order is display order. See step 4.                                                                                                                 |
| `<ID>_CLIENT_SECRET`                     | One per enabled provider. **Secret.**                                                                                                                                                                  |
| `WEB_JWT_ISSUER`, `WEB_JWT_HS256_SECRET` | Optional; see below.                                                                                                                                                                                   |

Then apply it:

```bash
npm run config:push       # wrangler secret bulk deployment.json
```

Everything is stored as a Worker Secret. That is what makes this robust: **a
deploy never overwrites a secret**, so pushing code cannot wipe your
configuration. (Plain-text variables do not have that property — `wrangler
deploy` replaces the whole variable set with what the config file declares,
which is why nothing deployment-specific is declared there.) Only
`wrangler secret delete` removes one; a key set to `null` in the file deletes it,
and keys absent from the file are left alone.

Keep `deployment.json` wherever you keep credentials. It is gitignored, and it is
the whole configuration of your deployment in one place — worth being able to
restore.

`/oauth/providers` should now answer instead of `503`.

## 4. Configure a provider

Provider structure goes in the `PROVIDERS` value of `deployment.json`, as a JSON
object keyed by provider id. **Key order is display order.**

### GitHub

Register an OAuth App with the callback URL
`{PUBLIC_BASE_URL}/oauth/callback/github`, exactly. GitHub matches the redirect
URI it is given against that registration, so it has to agree character for
character.

```json
{ "github": { "kind": "github", "display_name": "GitHub", "client_id": "Iv1.abc123" } }
```

with `GITHUB_CLIENT_SECRET` alongside it in the same file.

No scope is requested — not even `user:email`. The token-bearing `GET /user` call
still returns `id` and `login`, which is everything a ticket needs.

### Any other OAuth2 provider

```json
{
  "community": {
    "kind": "oauth2",
    "display_name": "Community",
    "client_id": "abc123",
    "authorize_endpoint": "https://example.org/oauth2/authorize",
    "token_endpoint": "https://example.org/oauth2/token",
    "userinfo_endpoint": "https://example.org/api/user",
    "scope": "",
    "subject_field": "id",
    "name_field": "username",
    "client_auth": "basic_and_body",
    "secret_binding": "COMMUNITY_CLIENT_SECRET"
  }
}
```

`subject_field` must name something **immutable and non-reassignable** — a
numeric id, never an email and never a renameable handle. It is read as either a
JSON string or a number, and the profile is unwrapped one level if the server
answers `{"user": {...}}`.

`client_auth` defaults to `basic_and_body`, which sends the client secret both as
HTTP Basic and in the form body. That is not sloppiness: RFC 6749 §2.3.1 prefers
Basic and most servers read the body, so sending both is accepted far more widely
than either. Narrow it to `basic` or `body` only if a provider objects.

`secret_binding` defaults to `<ID>_CLIENT_SECRET`.

## 5. What stays in the repository

`wrangler.jsonc` carries only values that are the same for everyone who runs
this — ticket and session TTLs, the provider deadline and timeout, the poll
interval, the body limit — plus the bindings and the Durable Object migration.
Change those through a pull request; they deploy with the code and roll back with
it.

`ALLOWED_ORIGINS` deserves particular care, wherever you set it, because getting
it wrong fails quietly: the browser reports a CORS error in its console while the
Worker logs a perfectly ordinary `200`. Enumerate every origin that actually
calls this service, including development origins with their port numbers, before
switching a browser client over.

## 6. Verify

```bash
curl https://<your-worker>/oauth/providers
```

Then complete one real login and check the Worker logs (**Workers → your Worker →
Logs**). A healthy flow logs `session.created`, `callback.completed` and
`ticket.claimed`. None of those lines contain a code, token, ticket, verifier,
whole session id, or profile body — if you see one, that is a bug worth
reporting.

## Environments

`wrangler.jsonc` ships a `staging` environment alongside the default:

```bash
npx wrangler deploy --env staging
npx wrangler secret bulk deployment.staging.json --env staging
```

Give staging its own OAuth application, its own keys and its own
`TICKET_AUDIENCE`. Sharing an OAuth application between environments means
sharing one registered callback URL, which forces the two to share a hostname.

## Optional: JWT exchange

If a web backend already authenticates players and you want them to land in the
game without a second login, set:

`WEB_JWT_HS256_SECRET` (base64, at least 32 bytes) and `WEB_JWT_ISSUER` in
`deployment.json`. Both are required together — a secret without an issuer is
refused at startup.

Understand what this hands out: the secret is symmetric, so **anyone holding it
can mint a login for any account**. Keep it between the web backend and this
Worker, rotate it like a password, and leave it unset if you do not need the
feature. Unset, the endpoint answers 404 rather than 401, so a probe cannot tell
"switched off" from "wrong token".

## Optional: enforce that secrets exist at deploy time

Once the deployment is settled, you can make a missing secret fail the deploy
rather than the first request, by adding to `wrangler.jsonc`:

```jsonc
"secrets": { "required": ["TICKET_SEED_B64", "STATE_KEY_B64"] }
```

This is off by default on purpose: it would break the very first deploy of a
freshly connected repository, which is the moment the secrets do not exist yet.

## Rate limiting and the edge

Three rate-limit bindings damp abuse: 30/min for session creation, 120/min for
polling (the loud endpoint by design), 30/min for JWT exchange.

These counters are **per Cloudflare location and eventually consistent**. A
client able to reach several locations gets several times the nominal budget.
They are a damper, not an authorization or accounting mechanism, and nothing in
the login flow depends on them. For real attack traffic, put WAF rules in front
of the hostname.

## Local development

```bash
cp .dev.vars.example .dev.vars   # then fill in the keys from `keygen new`
npm run dev
```

`.dev.vars` sets `ENVIRONMENT=development`, which is the only environment where
the mock provider is allowed. The mock completes an entire flow inside the Worker
with a fixed code and a fixed identity, so local development needs no OAuth
application and no network — and any deployment that tried to enable it outside
development refuses to start, because it would mint a ticket for anyone who
reached the callback.
