# Security model

## What this service is trusted with

Only the Worker holds:

- OAuth provider client secrets;
- the Ed25519 ticket signing key;
- the AES-256-GCM key that seals OAuth `state`;
- the optional HS256 secret shared with a web backend.

The game server holds only the Ed25519 **public** key.

A compromised Worker can assert any identity to the game server. It cannot read
or modify player data directly, because it has no database access and no
credentials for one. That containment is the reason this service refuses to grow
a database connection: the blast radius of "can mint logins" is much smaller than
"can mint logins and edit accounts", and the two are only separable while the
separation is architectural.

## What holds the flow together

Three requests make up one login, and they can arrive from three different
networks — a player may authorize on a phone while the game runs on a desktop.
Nothing is bound to an IP, so the binding is cryptographic instead:

**The state nonce** binds the provider's redirect to the session that started it,
and is consumed on first use. Without it, a third party could drive a victim's
session to completion.

**The verifier** (PKCE S256 in spirit) is proof of possession. The client keeps 32
secret bytes and sends only `sha256(verifier)` up front; the ticket is released
only to a caller that can produce the pre-image. Guessing a session id gets
nothing.

**The ticket** is narrow on every axis it can be: 60 seconds, one `jti`,
audience-bound, and carrying only `(provider, subject)` plus a cosmetic name.

## Why `state` is encrypted, not signed

`state` has to carry the Durable Object id through a redirect this service does
not control. A signed-but-readable locator would publish that id to the
provider's logs, the browser's history, any referrer, and any extension watching
the address bar.

The ticket would still be safe — that is what the verifier is for — but
`DELETE /oauth/session/{id}` is unauthenticated and answers `204`
unconditionally, so a readable session id hands anyone who can see the redirect a
way to cancel that specific player's login. AES-GCM closes that without adding a
key: it authenticates as well as it conceals, replacing the HMAC rather than
supplementing it.

The version prefix sits outside the ciphertext so a future format is recognisable
before any key is consulted, and is bound into the AAD so it cannot be swapped.

## Why a Durable Object rather than KV

Every state change in a session is a read-check-write that must happen exactly
once: consuming a nonce, releasing a ticket, refusing a replay. Workers KV is
eventually consistent and cannot express that — two concurrent callbacks could
both observe an unused nonce.

A Durable Object is a single-threaded writer, which is why none of the session
methods need locking. It is also why the provider round-trip happens in the
Worker and never inside the object: parking the writer on an external network
call would block every other operation on that session for the duration.

KV may later hold non-sensitive, read-heavy configuration. Sessions and secrets
never belong there.

## Uniform failure

Unknown session, expired session, already-consumed session and wrong verifier all
answer `410 {"error":"gone"}`. Distinguishing them would turn polling into a
session-id oracle.

For the same reason, an unknown provider and a _disabled_ provider are one
answer, `/jwt/exchange` without a configured secret is 404 rather than 401, and
`DELETE /oauth/session/{id}` is 204 for every id including malformed ones.

A wrong verifier does **not** consume the session. If it did, anyone who could
guess an id could deny service to its legitimate owner.

## Identity

The only stable identity is `(provider, subject)`, where `subject` is the
provider's immutable primary key.

Email is never requested — no scope is asked for at all where the provider allows
that — and is never used for matching. Matching identities by email is a
well-known account-takeover route: an attacker who controls an email address at
one provider inherits the account created through another.

Display names are cosmetic and may be dropped without failing a login. A name is
refused if it contains control characters, an unpaired surrogate, or more than 64
code points — the cases where two languages' JSON encoders disagree about what
bytes were signed.

## What never reaches a log

Authorization codes, access tokens, JWTs, tickets, verifiers, challenges, whole
state or session ids, private keys, shared secrets, client secrets, and raw
provider profile bodies.

Where correlation is needed, an eight-hex-character digest of the value is logged
instead — enough to follow one flow through a query, far too little to reverse.
Route names are logged as registered patterns (`/oauth/session/:id`), never as
concrete paths, so a live session id cannot arrive in the log store by accident.

## Callback pages

The pages the browser sees fetch nothing — no stylesheet, script, font or image —
so the `default-src 'none'` CSP is honest rather than aspirational, and they
render identically inside an in-app browser with no network left.

They never carry the ticket. The game client fetches that over its own polling
channel, proving possession with the verifier. A player who screenshots the page,
shares their screen, or leaves it in browser history leaks nothing.

## What this service does not do

- It does not connect to a game database, and must not learn how.
- It does not issue long-lived sessions or refresh tokens.
- It does not persist provider access tokens; they are dropped after the exchange.
- It does not maintain the ticket replay store. A ticket is issued once here; it
  is _used_ once because the game server records its `jti`. Without that store on
  the game server side, a captured ticket is replayable for its full 60 seconds.

## Reporting

See [SECURITY.md](../SECURITY.md).
