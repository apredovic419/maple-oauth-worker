/**
 * Key material: import once per isolate, never export, never log.
 *
 * The ticket signing key is configured as **standard base64 of the raw 32-byte
 * Ed25519 seed** — the same one-line value an operator already has, and what
 * `openssl rand 32 | base64` prints. Web Crypto will not import a raw private
 * key, so the seed is wrapped into PKCS#8 here: for Ed25519 that wrapper is a
 * fixed 16-byte prefix, not a computation, which is why this needs no external
 * tooling and no second copy of the secret in another format.
 *
 * The imported keys are cached per isolate. The cache is keyed by the secret
 * text itself, so rotating a secret naturally misses the cache rather than
 * serving a stale key, and it holds nothing request-scoped.
 */

const PKCS8_ED25519_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

/** `SEQUENCE { SEQUENCE { OID 1.3.101.112 }, BIT STRING }` — 12 bytes, then the key. */
const SPKI_ED25519_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

export const ED25519_SEED_LEN = 32;
export const ED25519_SPKI_LEN = SPKI_ED25519_PREFIX.length + 32;
export const STATE_KEY_LEN = 32;
/** A short symmetric secret here is a full account-impersonation key. */
export const MIN_WEB_JWT_SECRET_LEN = 32;

export class KeyError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "KeyError";
  }
}

/**
 * Per-isolate key cache. Bounded so a pathological config (or a test that
 * rotates keys in a loop) cannot grow it without limit.
 */
const KEY_CACHE = new Map<string, Promise<CryptoKey>>();
const KEY_CACHE_MAX = 16;

function cached(cacheKey: string, build: () => Promise<CryptoKey>): Promise<CryptoKey> {
  const hit = KEY_CACHE.get(cacheKey);
  if (hit) return hit;
  const promise = build().catch((error: unknown) => {
    // Never cache a failure: a transient import error must not poison the
    // isolate for the rest of its life.
    KEY_CACHE.delete(cacheKey);
    throw error;
  });
  if (KEY_CACHE.size >= KEY_CACHE_MAX) {
    const oldest = KEY_CACHE.keys().next();
    if (!oldest.done) KEY_CACHE.delete(oldest.value);
  }
  KEY_CACHE.set(cacheKey, promise);
  return promise;
}

/** Wrap a raw Ed25519 seed into PKCS#8 and import it as a non-extractable signing key. */
export function importTicketSigningKey(seed: Uint8Array): Promise<CryptoKey> {
  if (seed.length !== ED25519_SEED_LEN) {
    throw new KeyError("bad_seed", `ticket seed must be ${ED25519_SEED_LEN} bytes`);
  }
  return cached(`ed25519-priv:${bytesKey(seed)}`, async () => {
    const pkcs8 = new Uint8Array(PKCS8_ED25519_PREFIX.length + seed.length);
    pkcs8.set(PKCS8_ED25519_PREFIX, 0);
    pkcs8.set(seed, PKCS8_ED25519_PREFIX.length);
    return crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, false, ["sign"]);
  });
}

/** Import the 44-byte SPKI a game server pins, for the startup key-match check. */
export function importTicketVerifyingKey(spki: Uint8Array): Promise<CryptoKey> {
  if (spki.length !== ED25519_SPKI_LEN) {
    throw new KeyError(
      "bad_public_key",
      `ticket public key must be a ${ED25519_SPKI_LEN}-byte SPKI`,
    );
  }
  for (let i = 0; i < SPKI_ED25519_PREFIX.length; i++) {
    if (spki[i] !== SPKI_ED25519_PREFIX[i]) {
      throw new KeyError("bad_public_key", "ticket public key is not an Ed25519 SPKI");
    }
  }
  return cached(`ed25519-pub:${bytesKey(spki)}`, () =>
    crypto.subtle.importKey("spki", spki, { name: "Ed25519" }, false, ["verify"]),
  );
}

export function importStateKey(raw: Uint8Array): Promise<CryptoKey> {
  if (raw.length !== STATE_KEY_LEN) {
    throw new KeyError("bad_state_key", `state key must be ${STATE_KEY_LEN} bytes`);
  }
  return cached(`aes-gcm:${bytesKey(raw)}`, () =>
    crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]),
  );
}

export function importWebJwtKey(raw: Uint8Array): Promise<CryptoKey> {
  if (raw.length < MIN_WEB_JWT_SECRET_LEN) {
    throw new KeyError(
      "web_jwt_secret_too_short",
      `web JWT secret must be at least ${MIN_WEB_JWT_SECRET_LEN} bytes`,
    );
  }
  return cached(`hmac:${bytesKey(raw)}`, () =>
    crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, [
      "sign",
      "verify",
    ]),
  );
}

/**
 * Prove the configured public key belongs to the configured private key.
 *
 * Web Crypto cannot derive a public key from an Ed25519 private key, so the
 * check is done the only way it can be: sign a fixed probe and verify it with
 * the key a game server would use. A mismatch here means every ticket this
 * deployment mints would be rejected downstream, so it is a startup failure
 * rather than a runtime surprise.
 */
export async function assertKeyPairMatches(
  privateKey: CryptoKey,
  publicKey: CryptoKey,
): Promise<boolean> {
  const probe = new TextEncoder().encode("maple-oauthd key-pair probe");
  const signature = await crypto.subtle.sign({ name: "Ed25519" }, privateKey, probe);
  return crypto.subtle.verify({ name: "Ed25519" }, publicKey, signature, probe);
}

/** Cache key for raw bytes. Never logged, never leaves this module. */
function bytesKey(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}
