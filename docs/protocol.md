# Protocol

This is the frozen contract. Clients branch on these status codes and error
strings today, so this document is a compatibility statement rather than a
description of current behaviour: `test/integration/contract.test.ts` asserts
every row, and changing one is a breaking change.

## Vocabulary

| Term          | Meaning                                                                     |
| ------------- | --------------------------------------------------------------------------- |
| **verifier**  | 32 random bytes the game client generates and keeps. Proof of possession.   |
| **challenge** | `base64url_nopad(sha256(ascii(verifier)))`. Sent at session start.          |
| **state**     | Opaque sealed locator carried through the provider redirect. Consumed once. |
| **ticket**    | 60-second, single-use, Ed25519-signed assertion of an identity.             |
| **session**   | One authorization attempt, addressed by an opaque `session_id`.             |

Nothing in this protocol is bound to an IP: the browser that completes consent
may be on a different network from the game client that started the login.

## Endpoints

### `POST /oauth/session`

Request:

```json
{ "provider": "github", "challenge": "<base64url-no-pad SHA-256 digest>", "client_kind": "native" }
```

`client_kind` is optional and recorded for diagnostics only — behaviour must
never depend on it. **Unknown fields are ignored**, so the request shape can be
extended without breaking older deployments.

| Status | Body                                                        | When                                                            |
| ------ | ----------------------------------------------------------- | --------------------------------------------------------------- |
| `200`  | `{session_id, authorize_url, poll_interval_ms, expires_in}` | Session created                                                 |
| `400`  | `{"error":"unknown_provider"}`                              | Unknown **or disabled** provider — one indistinguishable answer |
| `400`  | `{"error":"bad_challenge"}`                                 | Not base64url-no-pad of exactly 32 bytes                        |
| `400`  | `{"error":"bad_request"}`                                   | Unparsable body, wrong types, or over the size limit            |
| `429`  | `{"error":"rate_limited"}`                                  | Rate limited                                                    |
| `503`  | `{"error":"not_configured"}`                                | Deployment has no usable key material                           |

`poll_interval_ms` is server-driven on purpose: a client must not hard-code a
cadence, so this can be raised without shipping a new client.

### `GET /oauth/callback/{provider}?code=…&state=…`

Reached by the **browser**, never by the game client. Always answers with a
self-contained HTML page — no JSON, no external assets, and **never the ticket**.

| Status | When                                                              |
| ------ | ----------------------------------------------------------------- |
| `200`  | Signed in, or the player refused (two different pages)            |
| `400`  | No `state`, no `code`, provider mismatch, or provider unavailable |
| `410`  | `state` is unknown, expired, forged, or already used              |
| `502`  | The provider back channel failed                                  |
| `500`  | Ticket minting failed                                             |

Every page carries `Content-Security-Policy: default-src 'none'`,
`Referrer-Policy: no-referrer`, and `Cache-Control: no-store`.

### `POST /oauth/ticket`

Request: `{ "session_id": "...", "verifier": "..." }`

| Status | Body                                  | Session state afterwards                                |
| ------ | ------------------------------------- | ------------------------------------------------------- |
| `200`  | `{ticket, expires_in, display_name?}` | **Consumed**                                            |
| `202`  | `{"status":"pending"}`                | Unchanged                                               |
| `409`  | `{"error":"denied"}`                  | **Unchanged** — polling again keeps answering 409       |
| `410`  | `{"error":"gone"}`                    | Consumed if the ticket had expired; otherwise unchanged |
| `400`  | `{"error":"bad_request"}`             | Unchanged                                               |
| `429`  | `{"error":"rate_limited"}`            | Unchanged                                               |

Four situations collapse into that single `410`: unknown session, expired
session, already-consumed session, and **wrong verifier**. Distinguishing them
would turn this endpoint into a session-id oracle. A wrong verifier does not
consume the legitimate session, so guessing an id cannot deny service to its
owner.

`expires_in` is the ticket's remaining lifetime in seconds, not the configured
TTL. `display_name` is omitted entirely when absent — never `null`.

Two cases are easy to get wrong when reimplementing this:

- a `ready` session whose ticket has already expired answers `410` **and is
  consumed**; handing over a dead ticket only produces a confusing rejection at
  the game server;
- `denied` is **not** consumed, because a client showing "you cancelled" needs to
  keep reading 409 rather than falling into the generic 410 path.

### `DELETE /oauth/session/{id}`

Always `204`, with no body, for any id — real, already-cancelled, or malformed.
It never confirms whether an id exists.

### `GET /oauth/providers`

```json
{ "providers": [{ "id": "github", "display_name": "GitHub" }] }
```

In configuration order, which is the order a login screen should render. An
instance with nothing enabled answers `200` with an empty array — **not** 404,
because "no providers" and "no such endpoint" mean different things to a client
deciding whether to draw the entry at all. Unauthenticated and unrated.

### `POST /jwt/exchange`

Request: `{ "jwt": "<compact HS256 JWS>" }`

| Status                | Body                      | When                                                           |
| --------------------- | ------------------------- | -------------------------------------------------------------- |
| `200`                 | `{ticket, expires_in}`    | Valid token; `expires_in` is the configured ticket TTL         |
| `401`                 | `{"error":"invalid_jwt"}` | Any verification failure                                       |
| `404`                 | `{"error":"not_found"}`   | **No shared secret configured** — checked before rate limiting |
| `400` / `429` / `500` | as above                  |                                                                |

The JWT must be compact HS256 with `iss` matching configuration, `aud` exactly
`maple-oauthd`, a non-empty `sub`, and an `exp` in the future. The algorithm is
never selected from the header: `alg` must be the literal string `HS256`, which
makes `none` and an RS256/HS256 confusion unrepresentable.

### `GET /healthz`

`200` with the plain text body `ok`. Liveness only — it answers even when the
deployment has no key material yet, because "running but unconfigured" and "not
running" are different problems.

## CORS

Exact origin matching, no wildcards and no prefixes. An allowed origin is
reflected in `Access-Control-Allow-Origin`; an unlisted one gets no grant at all.
Every response carries `Vary: Origin`.

Preflight is offered on `/oauth/session`, `/oauth/session/:id`, `/oauth/ticket`,
`/oauth/providers` and `/jwt/exchange`, answering `204` with
`Access-Control-Allow-Methods: GET, POST, DELETE, OPTIONS`,
`Access-Control-Allow-Headers: content-type` and `Access-Control-Max-Age: 600`.

`/oauth/callback/{provider}` deliberately has **no** preflight: it is a browser
navigation target, not an XHR target.

## Ticket format

```text
ticket    = base64url_nopad(payload_json_bytes) "." base64url_nopad(ed25519_signature)
signature = Ed25519(private_key, payload_json_bytes)
```

The signature covers the **raw payload JSON bytes**, not their base64 text.
Fields appear in exactly this order, and omitted optionals are absent rather than
null:

```text
v, iss, aud, typ, prv?, sub?, nam?, acc?, jti, iat, exp
```

- `v` is `1`; `iss` is `maple-oauthd`
- `typ` is `oauth` or `acct`
- an `oauth` ticket has `prv` and `sub`; an `acct` ticket has `acc`
- `jti` is 16 random bytes as base64url-no-pad
- lifetime is 1..=60 seconds

`nam` is cosmetic and may be absent even when the provider supplied a name: a
handle containing control characters, an unpaired surrogate, or more than 64 code
points is dropped rather than signed, because those are the inputs on which two
languages' JSON encoders disagree.

The field order is enforced by byte-equality tests against
`test/fixtures/interop_vectors.json`, which was produced by the reference
implementation. Reordering a field breaks those tests, which is the point.

## Verifying a ticket

The game server holds only the Ed25519 public key. Process a ticket in this
order — the order matters more than any individual check:

1. Enforce a conservative maximum length and split on exactly one `.`.
2. Decode both halves with strict, unpadded base64url.
3. **Verify the signature over the raw payload bytes.**
4. Only now parse the JSON. Never hand attacker-controlled bytes to a parser
   before authenticating them.
5. Require the supported `v`, the expected `iss`, the configured `aud`, a known
   `typ`, sane `iat`/`exp`, a lifetime no longer than 60 seconds, and only a
   small clock-skew allowance.
6. Atomically insert `jti` into a replay store with a TTL, and reject if it is
   already there. One login server can use a bounded in-memory TTL set; multiple
   replicas need a shared store with an atomic set-if-absent.
7. Resolve the identity and continue through the normal login path.

For `typ: "oauth"`, resolve the account by the unique pair `(prv, sub)`. A server
may create an account on first login, but the lookup and the creation must happen
in one transaction under an appropriate unique constraint. **Never** merge
accounts by email or display name.

For `typ: "acct"`, look up the existing account named by `acc`, and reject the
ticket if it does not exist. An account ticket names an account; it never creates
one and never modifies an OAuth identity binding.

The replay store belongs to the game server. This Worker does not have one and
cannot make a ticket single-use on its own — it only guarantees that each ticket
is _issued_ once.
