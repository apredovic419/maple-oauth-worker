/**
 * The Worker's bindings and configuration surface.
 *
 * Bindings are taken from the generated `Env` (`wrangler types`) rather than
 * hand-written, with one deliberate narrowing: the Durable Object namespace is
 * parameterised with the class so its RPC methods are type-checked at the call
 * site. That strengthens the generated type, it does not bypass it.
 *
 * Vars are declared by hand because `wrangler types` infers them as *literal*
 * types from the defaults in `wrangler.jsonc` (`PUBLIC_BASE_URL: ""`), which is
 * unusable for values an operator overrides. They are also all optional and
 * loosely typed on purpose: a var set through the dashboard arrives as a string
 * even when `wrangler.jsonc` declares a number or an object, so `config.ts` is
 * the single place that coerces and validates.
 */
import type { OAuthSession } from "./durable-objects/oauth-session";

type GeneratedBindings = Pick<Env, "RL_SESSION" | "RL_TICKET" | "RL_JWT">;

export interface AppEnv extends GeneratedBindings {
  readonly OAUTH_SESSIONS: DurableObjectNamespace<OAuthSession>;

  // ---- vars (non-secret, versioned with the deployment) -------------------
  readonly ENVIRONMENT?: unknown;
  readonly PUBLIC_BASE_URL?: unknown;
  readonly TICKET_AUDIENCE?: unknown;
  readonly TICKET_TTL_SECS?: unknown;
  readonly TICKET_PUBLIC_SPKI_B64?: unknown;
  readonly SESSION_TTL_SECS?: unknown;
  readonly PROVIDER_DEADLINE_SECS?: unknown;
  readonly PROVIDER_TIMEOUT_SECS?: unknown;
  readonly POLL_INTERVAL_MS?: unknown;
  readonly MAX_BODY_BYTES?: unknown;
  readonly ALLOWED_ORIGINS?: unknown;
  readonly PROVIDERS?: unknown;
  readonly WEB_JWT_ISSUER?: unknown;

  // ---- secrets ------------------------------------------------------------
  /** base64 of the raw 32-byte Ed25519 seed. Required. */
  readonly TICKET_SEED_B64?: unknown;
  /** base64 of the 32-byte AES-256-GCM key that seals OAuth `state`. Required. */
  readonly STATE_KEY_B64?: unknown;
  /** base64 HS256 key shared with the web backend. Absent disables /jwt/exchange. */
  readonly WEB_JWT_HS256_SECRET?: unknown;

  /**
   * Provider client secrets live under operator-chosen names
   * (`GITHUB_CLIENT_SECRET` by default), so they can only be read dynamically.
   */
  readonly [binding: string]: unknown;
}

/** Read a secret by binding name, treating blank values as absent. */
export function readSecret(env: AppEnv, name: string): string | undefined {
  const raw = env[name];
  if (typeof raw !== "string") return undefined;
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

/**
 * What the runtime actually has under this name, phrased for a failure message.
 *
 * "Missing" and "present but not a string" send an operator looking in opposite
 * directions — one is a value that was never added, the other is a binding of
 * the wrong kind — and a message that cannot tell them apart costs a round trip
 * every time. The Secrets Store case is called out by name because its binding
 * hands back an object with an async `get()`, so a correctly-stored secret bound
 * the wrong way is indistinguishable from an absent one at a glance.
 */
export function describeBinding(env: AppEnv, name: string): string {
  const raw = env[name];
  if (raw === undefined || raw === null) return "not set";
  if (typeof raw === "string") {
    return raw.trim().length === 0 ? "set to an empty value" : "set";
  }
  if (typeof raw === "object" && typeof (raw as { get?: unknown }).get === "function") {
    return (
      "bound from Secrets Store, which this Worker does not read; " +
      "remove that binding and add the value as a plain Secret instead"
    );
  }
  return `bound as a ${typeof raw}, not as a Secret`;
}
