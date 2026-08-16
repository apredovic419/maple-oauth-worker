/**
 * Login-ticket mint (Ed25519).
 *
 * **What a ticket is**: a 60-second, single-use assertion that *this service*
 * verified an identity — either a provider identity it completed an OAuth
 * authorization-code flow for (`typ:"oauth"`), or a game account name attested
 * by a trusted web backend's HS256 JWT (`typ:"acct"`). The game server holds
 * only the public key and treats a valid signature as proof of that assertion.
 *
 * **What a ticket is not**: it is not a session, not a capability on the
 * account, and not bound to an IP. The proof-of-possession that stops a
 * bystander from stealing one mid-flight lives one layer up, in the session's
 * verifier check — not here.
 *
 * **Wire format (FROZEN — verifiers parse this byte-for-byte):**
 * `b64url_nopad(payload_json_bytes) + "." + b64url_nopad(ed25519_sig)`.
 * The signature covers the **raw payload JSON bytes**, not their base64 text.
 *
 * Payload field order is the `PAYLOAD_KEY_ORDER` below and is part of the
 * contract: the cross-language interop vectors are byte-equality assertions, so
 * reordering a field breaks them — by design, that is the tripwire.
 */
import { b64urlEncode } from "./base64url";
import { randomB64url } from "./primitives";

export const TICKET_VERSION = 1;
export const TICKET_ISSUER = "maple-oauthd";
export const TICKET_TYPE_OAUTH = "oauth";
export const TICKET_TYPE_ACCT = "acct";
/** Contract ceiling on ticket lifetime. */
export const MAX_TICKET_TTL_SECS = 60;
/** Entropy in a ticket `jti`; the game server keeps these in a TTL set. */
const JTI_BYTES = 16;
/** A display name longer than this is dropped rather than truncated. */
const MAX_DISPLAY_NAME_CHARS = 64;

/**
 * The wire order. Written out so the one thing that must never drift is stated
 * once, in one place, next to the builder that honours it.
 */
export const PAYLOAD_KEY_ORDER = [
  "v",
  "iss",
  "aud",
  "typ",
  "prv",
  "sub",
  "nam",
  "acc",
  "jti",
  "iat",
  "exp",
] as const;

export interface TicketPayload {
  v: number;
  iss: string;
  aud: string;
  typ: string;
  prv?: string;
  sub?: string;
  nam?: string;
  acc?: string;
  jti: string;
  iat: number;
  exp: number;
}

export interface MintedTicket {
  ticket: string;
  jti: string;
  expiresAt: number;
}

/** Fresh one-time ticket id. */
export function newJti(): string {
  return randomB64url(JTI_BYTES);
}

/**
 * Serialise a payload in the frozen field order.
 *
 * Building the object literal in order and letting `JSON.stringify` drop the
 * `undefined` values is what keeps the two ticket shapes byte-identical to the
 * reference implementation: property insertion order is preserved for string
 * keys, and an omitted optional never becomes `null`.
 */
export function serializePayload(payload: TicketPayload): Uint8Array {
  const ordered = {
    v: payload.v,
    iss: payload.iss,
    aud: payload.aud,
    typ: payload.typ,
    prv: payload.prv,
    sub: payload.sub,
    nam: payload.nam,
    acc: payload.acc,
    jti: payload.jti,
    iat: payload.iat,
    exp: payload.exp,
  };
  return new TextEncoder().encode(JSON.stringify(ordered));
}

/**
 * Structural check that the `typ`-dependent fields are the ones `typ` requires.
 * A ticket claiming `typ:"acct"` while carrying only `prv`/`sub` is malformed,
 * not "an oauth ticket".
 */
function checkShape(payload: TicketPayload): void {
  if (payload.typ === TICKET_TYPE_OAUTH) {
    if (!payload.prv || !payload.sub) throw new Error("oauth ticket needs prv and sub");
  } else if (payload.typ === TICKET_TYPE_ACCT) {
    if (!payload.acc) throw new Error("acct ticket needs acc");
  } else {
    throw new Error(`unknown ticket type ${payload.typ}`);
  }
  if (payload.jti.length === 0 || payload.jti.length > 64) throw new Error("bad jti");
}

/**
 * The lifetime ceiling is enforced where the lifetime is *chosen*, not where a
 * payload is signed. `signPayload` has to stay a faithful signer: the interop
 * vectors include payloads with far-future expiries precisely so a verifier can
 * be tested without racing the clock, and a signer that refused them could not
 * reproduce the contract it is supposed to prove.
 */
function checkTtl(ttlSecs: number): void {
  if (!Number.isInteger(ttlSecs) || ttlSecs < 1 || ttlSecs > MAX_TICKET_TTL_SECS) {
    throw new Error(`ticket ttl must be 1..=${MAX_TICKET_TTL_SECS}`);
  }
}

/** Sign an already-built payload. Exported so the interop test can reproduce a fixture verbatim. */
export async function signPayload(key: CryptoKey, payload: TicketPayload): Promise<string> {
  checkShape(payload);
  const bytes = serializePayload(payload);
  const signature = await crypto.subtle.sign({ name: "Ed25519" }, key, bytes);
  return `${b64urlEncode(bytes)}.${b64urlEncode(signature)}`;
}

export interface OauthMintInput {
  key: CryptoKey;
  audience: string;
  provider: string;
  subject: string;
  displayName?: string;
  issuedAt: number;
  ttlSecs: number;
}

export async function mintOauthTicket(input: OauthMintInput): Promise<MintedTicket> {
  checkTtl(input.ttlSecs);
  const jti = newJti();
  const exp = input.issuedAt + input.ttlSecs;
  const ticket = await signPayload(input.key, {
    v: TICKET_VERSION,
    iss: TICKET_ISSUER,
    aud: input.audience,
    typ: TICKET_TYPE_OAUTH,
    prv: input.provider,
    sub: input.subject,
    nam: sanitizeDisplayName(input.displayName),
    jti,
    iat: input.issuedAt,
    exp,
  });
  return { ticket, jti, expiresAt: exp };
}

export interface AcctMintInput {
  key: CryptoKey;
  audience: string;
  account: string;
  issuedAt: number;
  ttlSecs: number;
}

export async function mintAcctTicket(input: AcctMintInput): Promise<MintedTicket> {
  checkTtl(input.ttlSecs);
  const jti = newJti();
  const exp = input.issuedAt + input.ttlSecs;
  const ticket = await signPayload(input.key, {
    v: TICKET_VERSION,
    iss: TICKET_ISSUER,
    aud: input.audience,
    typ: TICKET_TYPE_ACCT,
    acc: input.account,
    jti,
    iat: input.issuedAt,
    exp,
  });
  return { ticket, jti, expiresAt: exp };
}

/**
 * Decide whether a provider-supplied display name may be signed.
 *
 * `nam` is cosmetic — identity is only ever `(prv, sub)` — so anything
 * questionable is **dropped rather than repaired**: failing a login over a
 * strange handle would be worse than showing no handle at all.
 *
 * The load-bearing case is the lone surrogate. `JSON.stringify` emits `\udXXX`
 * for one, while the reference implementation's string type cannot hold one at
 * all, so a handle containing one would serialise to different bytes in the two
 * languages and break byte-equality exactly where it matters least. Control
 * characters and absurd lengths are refused for the same reason: the wire format
 * is a contract, and cosmetic data must not be able to bend it.
 */
export function sanitizeDisplayName(raw: string | undefined | null): string | undefined {
  if (typeof raw !== "string") return undefined;
  if (raw.length === 0) return undefined;

  let codePoints = 0;
  for (const char of raw) {
    codePoints++;
    if (codePoints > MAX_DISPLAY_NAME_CHARS) return undefined;
    const code = char.codePointAt(0) ?? 0;
    // Lone surrogate: iterating by code point yields a paired surrogate as one
    // character above 0xFFFF, so anything left in this range is unpaired.
    if (code >= 0xd800 && code <= 0xdfff) return undefined;
    // C0 controls, DEL, and the C1 range.
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) return undefined;
  }
  return raw;
}
