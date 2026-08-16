/**
 * The OAuth `state` locator.
 *
 * `state` has to carry two things through a provider redirect this service does
 * not control: which Durable Object owns the authorization, and a one-time nonce
 * that proves the redirect belongs to it. There is no server-side index — no KV,
 * no table — so the parameter is self-contained.
 *
 * It is **encrypted**, not merely signed. A signed-but-readable locator would
 * publish the session id to the provider's logs, the browser's history, any
 * referrer, and any extension watching the address bar. The verifier still
 * protects the ticket, but `DELETE /oauth/session/{id}` is unauthenticated and
 * answers 204 unconditionally, so a readable session id hands anyone who sees
 * the redirect a way to cancel that one player's login. AES-GCM closes that
 * without adding a second key: it authenticates as well as it conceals.
 *
 * The version prefix sits *outside* the ciphertext so a future format can be
 * recognised before any key is consulted, and is bound into the AAD so it cannot
 * be swapped.
 */
import { b64urlDecode, b64urlEncode } from "./base64url";
import { randomBytes } from "./primitives";

const STATE_VERSION = "1";
const IV_LEN = 12;
const AAD = new TextEncoder().encode("state.v1");
/** Refuse absurd input before touching the key. */
const MAX_STATE_CHARS = 1024;

export interface StatePayload {
  /** Durable Object id of the session this redirect belongs to. */
  sid: string;
  /** One-time nonce; the DO holds only its digest. */
  n: string;
  /** Absolute expiry, unix seconds. */
  exp: number;
}

export async function sealState(key: CryptoKey, payload: StatePayload): Promise<string> {
  const iv = randomBytes(IV_LEN);
  const plaintext = new TextEncoder().encode(JSON.stringify(payload));
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv, additionalData: AAD }, key, plaintext),
  );
  const packed = new Uint8Array(iv.length + sealed.length);
  packed.set(iv, 0);
  packed.set(sealed, iv.length);
  return `${STATE_VERSION}.${b64urlEncode(packed)}`;
}

/**
 * Open a locator. Returns `null` for anything that is not a currently-valid
 * state — unparsable, wrong version, forged, or expired all look the same to the
 * caller, which is what the callback page's uniform failure needs.
 */
export async function openState(
  key: CryptoKey,
  state: string,
  nowUnix: number,
): Promise<StatePayload | null> {
  if (state.length === 0 || state.length > MAX_STATE_CHARS) return null;
  const dot = state.indexOf(".");
  if (dot < 0) return null;
  if (state.slice(0, dot) !== STATE_VERSION) return null;

  const packed = b64urlDecode(state.slice(dot + 1));
  if (!packed || packed.length <= IV_LEN) return null;

  let plaintext: ArrayBuffer;
  try {
    plaintext = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: packed.subarray(0, IV_LEN),
        additionalData: AAD,
      },
      key,
      packed.subarray(IV_LEN),
    );
  } catch {
    return null;
  }

  // Only now is there anything worth parsing: the bytes are authenticated.
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(plaintext));
  } catch {
    return null;
  }
  if (typeof parsed !== "object" || parsed === null) return null;

  const { sid, n, exp } = parsed as Record<string, unknown>;
  if (typeof sid !== "string" || sid.length === 0) return null;
  if (typeof n !== "string" || n.length === 0) return null;
  if (typeof exp !== "number" || !Number.isFinite(exp)) return null;
  if (nowUnix >= exp) return null;

  return { sid, n, exp };
}
