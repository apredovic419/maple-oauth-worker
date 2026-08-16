# Contributing

## Getting set up

```bash
npm ci
cp .dev.vars.example .dev.vars
node scripts/keygen.mjs new      # paste the two secrets into .dev.vars
npm run dev
```

The mock provider completes an entire login inside the Worker, so local
development needs no OAuth application and no network.

## Before opening a pull request

```bash
npm run check
```

That runs formatting, lint, typecheck, the full test suite, and
`wrangler deploy --dry-run`. CI runs the same thing, so a green local `check` is
a green CI.

## What the tests are for

- `test/unit/` — the primitives. base64 strictness, ticket bytes, state sealing,
  JWT verification, configuration validation.
- `test/integration/` — the router inside workerd, with real Durable Objects.
  `contract.test.ts` asserts the frozen HTTP contract line by line;
  `flow.test.ts` walks whole authorizations; `providers.test.ts` drives the
  provider back channel through an intercepted `fetch`.

Two categories of change deserve extra care.

**Anything touching the wire format.** `test/fixtures/interop_vectors.json` was
produced by the reference implementation in another language, and the tests
reproduce its tickets byte for byte. If a change breaks those, the change is a
protocol change — treat it as one, and do not "fix" the fixture to match.

**Anything touching the status codes in `docs/protocol.md`.** Clients branch on
them today. `contract.test.ts` exists to make an accidental change loud.

## Style

TypeScript in strict mode, no `any`, no double assertions to get past a binding
type. Prettier and ESLint decide formatting and the mechanical rules, so don't
argue with them in review.

Comments should explain _why_ — particularly for the parts that look like quirks
and are load-bearing (the dual credential presentation, the number-or-string
subject, the uniform 410). If you remove one of those, the comment above it tells
you what will break.

Never log a code, token, ticket, verifier, whole session id, secret, or raw
provider profile. `logEvent` documents the full list; `shortTag()` exists for
when you need to correlate without disclosing.

## Commits and releases

Conventional Commits (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`),
SemVer tags. A change to the ticket format or to a documented status code is a
breaking change no matter how small the diff.
