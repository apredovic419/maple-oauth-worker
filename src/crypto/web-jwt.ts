/**
 * HS256 verification for a trusted web backend's login JWT.
 *
 * **Trust boundary**: a valid JWT here means "the web system, which shares a
 * symmetric secret with us, asserts that the bearer already authenticated as
 * game account `sub`". This service does not re-check a password, does not touch
 * the game database, and does not verify that the account exists — the game
 * server does that when it resolves the `typ:"acct"` ticket minted from this.
 *
 * Because the secret is **symmetric**, anyone holding it can mint a login for
 * any account. That is why an absent secret disables the endpoint entirely (404,
 * not 401), and why the game server still only ever verifies one thing: this
 * service's Ed25519 signature. The JOSE surface stops here.
 *
 * Hand-rolled rather than pulling a JOSE library: one algorithm, one audience,
 * four claims. The classic JWT vulnerabilities are avoided by construction — the
 * tag is verified **before** any claim is parsed, `alg` must be the literal
 * `HS256`, and the algorithm is never selected from the header.
 */
import { b64urlDecode } from "./base64url";

/** The only audience this service accepts. Frozen contract. */
export const WEB_JWT_AUDIENCE = "maple-oauthd";
const REQUIRED_ALG = "HS256";
/** Refuse absurd inputs before doing any crypto. */
const MAX_JWT_BYTES = 8 * 1024;

export type JwtFailure =
  | "malformed"
  | "bad_signature"
  | "unsupported_alg"
  | "wrong_issuer"
  | "wrong_audience"
  | "expired"
  | "missing_claim";

export type JwtResult = { ok: true; subject: string } | { ok: false; reason: JwtFailure };

export interface VerifyJwtInput {
  jwt: string;
  key: CryptoKey;
  issuer: string;
  nowUnix: number;
}

export async function verifyWebJwt(input: VerifyJwtInput): Promise<JwtResult> {
  const { jwt, key, issuer, nowUnix } = input;
  if (jwt.length > MAX_JWT_BYTES) return fail("malformed");

  const parts = jwt.split(".");
  if (parts.length !== 3) return fail("malformed");
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];
  if (headerB64.length === 0 || payloadB64.length === 0) return fail("malformed");

  const signature = b64urlDecode(sigB64);
  if (!signature) return fail("malformed");

  // Authenticate before parsing. The signing input is the ASCII text
  // `header.payload` exactly as received — re-encoding it would let a
  // non-canonical encoding verify under different bytes than the ones parsed.
  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const valid = await crypto.subtle.verify("HMAC", key, signature, signingInput);
  if (!valid) return fail("bad_signature");

  const header = decodeJson(headerB64);
  if (!header) return fail("malformed");
  if (header["alg"] !== REQUIRED_ALG) return fail("unsupported_alg");

  const claims = decodeJson(payloadB64);
  if (!claims) return fail("malformed");
  if (claims["iss"] !== issuer) return fail("wrong_issuer");
  if (claims["aud"] !== WEB_JWT_AUDIENCE) return fail("wrong_audience");

  const exp = claims["exp"];
  if (typeof exp !== "number" || !Number.isFinite(exp)) return fail("missing_claim");
  if (nowUnix >= exp) return fail("expired");

  const sub = claims["sub"];
  if (typeof sub !== "string" || sub.length === 0) return fail("missing_claim");

  return { ok: true, subject: sub };
}

function decodeJson(segment: string): Record<string, unknown> | null {
  const raw = b64urlDecode(segment);
  if (!raw) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(raw));
  } catch {
    return null;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return null;
  return parsed as Record<string, unknown>;
}

function fail(reason: JwtFailure): JwtResult {
  return { ok: false, reason };
}
