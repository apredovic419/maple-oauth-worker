/**
 * Turning validated configuration into imported keys, once per isolate.
 *
 * The caches are keyed by the `AppConfig` object, which is itself memoised per
 * isolate, so a rotated secret produces a new config and therefore new keys —
 * nothing here can serve a stale key, and nothing here holds request state.
 */
import type { AppConfig } from "../config";
import {
  KeyError,
  assertKeyPairMatches,
  importStateKey,
  importTicketSigningKey,
  importTicketVerifyingKey,
  importWebJwtKey,
} from "./keys";

const TICKET_KEYS = new WeakMap<AppConfig, Promise<CryptoKey>>();
const STATE_KEYS = new WeakMap<AppConfig, Promise<CryptoKey>>();
const WEB_JWT_KEYS = new WeakMap<AppConfig, Promise<CryptoKey | null>>();

/**
 * The ticket signing key, checked against the public key a game server pins.
 *
 * When `TICKET_PUBLIC_SPKI_B64` is configured, a mismatch means every ticket
 * this deployment mints would be rejected downstream — a silent, total login
 * outage that would otherwise only show up as "the game says invalid ticket".
 * Refusing to serve is the louder and much shorter failure.
 */
export function ticketSigningKey(config: AppConfig): Promise<CryptoKey> {
  const cached = TICKET_KEYS.get(config);
  if (cached) return cached;

  const promise = (async () => {
    const key = await importTicketSigningKey(config.ticketSeed);
    if (config.ticketPublicSpki) {
      const publicKey = await importTicketVerifyingKey(config.ticketPublicSpki);
      if (!(await assertKeyPairMatches(key, publicKey))) {
        throw new KeyError(
          "public_key_mismatch",
          "TICKET_SEED_B64 does not correspond to TICKET_PUBLIC_SPKI_B64",
        );
      }
    }
    return key;
  })().catch((error: unknown) => {
    TICKET_KEYS.delete(config);
    throw error;
  });

  TICKET_KEYS.set(config, promise);
  return promise;
}

export function stateSealingKey(config: AppConfig): Promise<CryptoKey> {
  const cached = STATE_KEYS.get(config);
  if (cached) return cached;
  const promise = importStateKey(config.stateKey).catch((error: unknown) => {
    STATE_KEYS.delete(config);
    throw error;
  });
  STATE_KEYS.set(config, promise);
  return promise;
}

export function webJwtKey(config: AppConfig): Promise<CryptoKey | null> {
  const cached = WEB_JWT_KEYS.get(config);
  if (cached) return cached;
  const webJwt = config.webJwt;
  const promise: Promise<CryptoKey | null> = webJwt
    ? importWebJwtKey(webJwt.secret).catch((error: unknown) => {
        WEB_JWT_KEYS.delete(config);
        throw error;
      })
    : Promise.resolve(null);
  WEB_JWT_KEYS.set(config, promise);
  return promise;
}
