/**
 * Base64 codecs.
 *
 * Everything that crosses a language boundary funnels through here. A ticket
 * minted by this Worker is verified by a game server in another language, so a
 * single disagreement about the alphabet or about padding produces a signature
 * that never verifies and an error that points nowhere. One definition per
 * codec, used by ticket / state / JWT alike, removes that class of bug.
 */

const B64URL_ALPHABET = /^[A-Za-z0-9_-]*$/;

/** base64url without padding — the ticket/JWT/state wire alphabet. */
export function b64urlEncode(bytes: Uint8Array | ArrayBuffer): string {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  for (const byte of view) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Decode base64url, strictly.
 *
 * Padding is rejected, so is any character outside the alphabet, and so is a
 * non-canonical encoding whose trailing bits are not zero — `atob` would accept
 * the last of those silently, which would let two distinct strings decode to the
 * same bytes on one side of an interop boundary and not the other. The canonical
 * check is a re-encode comparison, which is both exact and cheap at these sizes.
 */
export function b64urlDecode(text: string): Uint8Array | null {
  if (!B64URL_ALPHABET.test(text)) return null;
  if (text.length % 4 === 1) return null;
  const padded =
    text.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (text.length % 4)) % 4);
  let binary: string;
  try {
    binary = atob(padded);
  } catch {
    return null;
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return b64urlEncode(out) === text ? out : null;
}

/**
 * Decode key material: standard base64 (padded), falling back to base64url.
 *
 * Operators paste key material by hand and `openssl base64` prints the standard
 * alphabet; accepting the other common spelling costs nothing because every
 * caller length-checks the result.
 */
export function b64StdDecode(text: string): Uint8Array | null {
  const trimmed = text.trim();
  if (!/^[A-Za-z0-9+/=]*$/.test(trimmed)) return b64urlDecode(trimmed);
  let binary: string;
  try {
    binary = atob(trimmed);
  } catch {
    return b64urlDecode(trimmed);
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

/** Standard base64 with padding — how key material is written down. */
export function b64StdEncode(bytes: Uint8Array | ArrayBuffer): string {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  for (const byte of view) binary += String.fromCharCode(byte);
  return btoa(binary);
}
