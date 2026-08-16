/**
 * Randomness, digests and constant-time comparison.
 *
 * Every secret value this service hands out is drawn here, and every comparison
 * against a secret-derived value goes through {@link timingSafeEqualBytes}.
 * `Math.random()` appears nowhere in this codebase.
 */
import { b64urlEncode } from "./base64url";

/** `n` bytes from the platform CSPRNG. */
export function randomBytes(n: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(n));
}

/** `n` random bytes rendered as base64url — the shape of every opaque id here. */
export function randomB64url(n: number): string {
  return b64urlEncode(randomBytes(n));
}

/** SHA-256 over raw bytes. */
export async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

/** `base64url_nopad(sha256(ascii(text)))` — the PKCE S256 transform. */
export async function sha256B64url(text: string): Promise<string> {
  return b64urlEncode(await sha256(new TextEncoder().encode(text)));
}

/**
 * Constant-time equality.
 *
 * A length mismatch is answered without consulting the contents — lengths are
 * public here (both sides are fixed-size digests or fixed-size nonces), and
 * `crypto.subtle.timingSafeEqual` throws rather than returning false when they
 * differ.
 */
export function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  return crypto.subtle.timingSafeEqual(a, b);
}

/** Constant-time equality for two ASCII/UTF-8 strings. */
export function timingSafeEqualText(a: string, b: string): boolean {
  const encoder = new TextEncoder();
  return timingSafeEqualBytes(encoder.encode(a), encoder.encode(b));
}

/**
 * A short, irreversible tag for correlating log lines about the same id without
 * writing the id itself. Eight hex characters is enough to follow one request
 * through a log query and far too little to reverse.
 */
export async function shortTag(value: string): Promise<string> {
  const digest = await sha256(new TextEncoder().encode(value));
  let hex = "";
  for (const byte of digest.subarray(0, 4)) hex += byte.toString(16).padStart(2, "0");
  return hex;
}
