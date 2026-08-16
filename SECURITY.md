# Security policy

## Reporting a vulnerability

Please report security issues privately through GitHub's
[private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
on this repository, rather than opening a public issue.

Useful in a report: what an attacker gains, the smallest sequence of requests
that demonstrates it, and which configuration it needs. A proof of concept
against a local `wrangler dev` is ideal and costs nobody a production incident.

You should get an acknowledgement within a few days. Please give a fix a
reasonable window before disclosing publicly.

## What counts

This service is a broker between an OAuth provider and a game server. The things
worth reporting are the ones that break that boundary:

- minting, obtaining or replaying a ticket without completing an authorization;
- claiming a ticket that belongs to another session, or without its verifier;
- recovering a session id, verifier, client secret or private key from anything
  the service emits — a response, a page, a redirect or a log line;
- driving someone else's session to completion, or cancelling it;
- an identity confusion: two provider accounts resolving to one game identity, or
  a ticket that names an account it should not;
- a signature, base64 or JSON-encoding disagreement that lets a verifier accept
  bytes the issuer did not sign.

Known and accepted, so not vulnerabilities on their own:

- **Rate limits are per Cloudflare location and eventually consistent.** They damp
  abuse; they are not an authorization or accounting mechanism, and nothing in
  the login flow depends on them.
- **Tickets are bearer credentials for their 60-second lifetime.** Single use is
  enforced by the game server's `jti` replay store, which lives outside this
  Worker. A deployment without one is misconfigured, not exploited.
- **The web-JWT secret is symmetric.** Whoever holds it can mint a login for any
  account. That is inherent to the feature, which is why it is off unless
  configured.
- **Nothing is bound to an IP,** by design: the browser completing consent and the
  game client polling may be on different networks.

## Deployment hygiene

The mock provider completes a flow with a fixed code and a fixed identity. It is
refused outside `ENVIRONMENT=development`, and a deployment that manages to run
it anywhere reachable will mint a ticket for anyone who finds the callback.

Secrets belong in Worker Secrets — never in `wrangler.jsonc`, source, fixtures,
logs or release artifacts. `TICKET_PUBLIC_SPKI_B64` is a public key and is safe
to commit; setting it makes a key mismatch a startup failure instead of a silent
total login outage.
