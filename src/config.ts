/**
 * Configuration: vars for structure, secrets for key material.
 *
 * Two rules shape this module.
 *
 * **Tolerant input, strict result.** A var declared as a number or an object in
 * `wrangler.jsonc` arrives as a *string* when an operator sets it from the
 * dashboard, which is the normal path for a Worker deployed straight from a Git
 * repository. Every reader here therefore accepts both spellings, and every
 * value is validated once, here, so no other module has to wonder.
 *
 * **Fail closed.** Anything that would leave the service unable to do its job —
 * missing key material, a TTL outside the contract, a provider enabled without a
 * secret — makes the whole configuration invalid. The request layer answers 503
 * `not_configured` and logs the reason; it never half-starts.
 */
import { b64StdDecode } from "./crypto/base64url";
import {
  ED25519_SEED_LEN,
  ED25519_SPKI_LEN,
  MIN_WEB_JWT_SECRET_LEN,
  STATE_KEY_LEN,
} from "./crypto/keys";
import { MAX_TICKET_TTL_SECS } from "./crypto/ticket";
import type { AppEnv } from "./env";
import { describeBinding, readSecret } from "./env";

export const MOCK_PROVIDER_KIND = "mock";

export type ProviderKind = "github" | "oauth2" | "mock";
/**
 * How a generic OAuth2 token request presents its credentials. `basic_and_body`
 * is the default because it is accepted far more widely than either half alone:
 * RFC 6749 §2.3.1 prefers Basic, while most servers in the wild read the body.
 */
export type ClientAuthMode = "basic_and_body" | "basic" | "body";

export interface ProviderConfig {
  readonly id: string;
  readonly kind: ProviderKind;
  readonly displayName: string;
  readonly clientId: string;
  readonly clientSecret: string;
  readonly authorizeEndpoint: string;
  readonly tokenEndpoint: string;
  readonly userinfoEndpoint: string;
  readonly scope: string;
  readonly subjectField: string;
  readonly nameField: string;
  readonly clientAuth: ClientAuthMode;
}

export interface AppConfig {
  readonly environment: string;
  /** Empty means "derive from the request origin"; see {@link resolveBaseUrl}. */
  readonly publicBaseUrl: string;
  readonly ticketAudience: string;
  readonly ticketTtlSecs: number;
  readonly ticketSeed: Uint8Array;
  readonly ticketPublicSpki: Uint8Array | null;
  readonly stateKey: Uint8Array;
  readonly sessionTtlSecs: number;
  readonly providerDeadlineSecs: number;
  readonly providerTimeoutSecs: number;
  readonly pollIntervalMs: number;
  readonly maxBodyBytes: number;
  readonly allowedOrigins: ReadonlySet<string>;
  /** Registration order — this is the order a login screen renders. */
  readonly providers: readonly ProviderConfig[];
  readonly webJwt: { readonly issuer: string; readonly secret: Uint8Array } | null;
}

export class ConfigError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "ConfigError";
  }
}

export type ConfigResult = { ok: true; config: AppConfig } | { ok: false; error: ConfigError };

const CONFIG_CACHE = new WeakMap<object, ConfigResult>();

/** Load and validate configuration, memoised per isolate. */
export function loadConfig(env: AppEnv): ConfigResult {
  const cached = CONFIG_CACHE.get(env);
  if (cached) return cached;
  let result: ConfigResult;
  try {
    result = { ok: true, config: build(env) };
  } catch (error) {
    const message = error instanceof Error ? error.message : "unrecognised configuration error";
    result =
      error instanceof ConfigError
        ? { ok: false, error }
        : { ok: false, error: new ConfigError("invalid_config", message) };
  }
  CONFIG_CACHE.set(env, result);
  return result;
}

function build(env: AppEnv): AppConfig {
  // The two names are similar enough to be confused for each other, and one is
  // a secret while the other is public, so the failure says which is which.
  const ticketSeed = requireKeyMaterial(
    env,
    "TICKET_SEED_B64",
    ED25519_SEED_LEN,
    "base64 of the raw 32-byte Ed25519 seed - the private key, stored as a Secret, " +
      "not the public TICKET_PUBLIC_SPKI_B64. Generate one with: node scripts/keygen.mjs new",
  );
  const stateKey = requireKeyMaterial(
    env,
    "STATE_KEY_B64",
    STATE_KEY_LEN,
    "base64 of a 32-byte AES-256-GCM key, stored as a Secret. " +
      "Generate one with: node scripts/keygen.mjs new",
  );

  const publicBaseUrl = readString(env.PUBLIC_BASE_URL, "").trim().replace(/\/+$/, "");
  if (publicBaseUrl.length > 0 && !/^https?:\/\/[^/\s]+$/.test(publicBaseUrl)) {
    throw new ConfigError(
      "bad_public_base_url",
      "PUBLIC_BASE_URL must be an origin such as https://auth.example.org, with no path",
    );
  }

  const ticketAudience = readString(env.TICKET_AUDIENCE, "gameserver").trim();
  if (ticketAudience.length === 0) {
    throw new ConfigError("no_audience", "TICKET_AUDIENCE must not be empty");
  }

  const ticketTtlSecs = readInt(env.TICKET_TTL_SECS, MAX_TICKET_TTL_SECS, "TICKET_TTL_SECS");
  if (ticketTtlSecs < 1 || ticketTtlSecs > MAX_TICKET_TTL_SECS) {
    throw new ConfigError(
      "bad_ticket_ttl",
      `TICKET_TTL_SECS must be 1..=${MAX_TICKET_TTL_SECS}, got ${ticketTtlSecs}`,
    );
  }

  const spkiText = readString(env.TICKET_PUBLIC_SPKI_B64, "").trim();
  let ticketPublicSpki: Uint8Array | null = null;
  if (spkiText.length > 0) {
    const decoded = b64StdDecode(spkiText);
    if (!decoded || decoded.length !== ED25519_SPKI_LEN) {
      throw new ConfigError(
        "bad_ticket_public_key",
        `TICKET_PUBLIC_SPKI_B64 must be base64 of a ${ED25519_SPKI_LEN}-byte Ed25519 SPKI`,
      );
    }
    ticketPublicSpki = decoded;
  }

  const sessionTtlSecs = readInt(env.SESSION_TTL_SECS, 300, "SESSION_TTL_SECS");
  if (sessionTtlSecs < 30 || sessionTtlSecs > 3600) {
    throw new ConfigError("bad_session_ttl", "SESSION_TTL_SECS must be 30..=3600");
  }
  const providerTimeoutSecs = readInt(env.PROVIDER_TIMEOUT_SECS, 15, "PROVIDER_TIMEOUT_SECS");
  if (providerTimeoutSecs < 1 || providerTimeoutSecs > 60) {
    throw new ConfigError("bad_provider_timeout", "PROVIDER_TIMEOUT_SECS must be 1..=60");
  }
  const providerDeadlineSecs = readInt(env.PROVIDER_DEADLINE_SECS, 20, "PROVIDER_DEADLINE_SECS");
  if (providerDeadlineSecs <= providerTimeoutSecs || providerDeadlineSecs > sessionTtlSecs) {
    throw new ConfigError(
      "bad_provider_deadline",
      "PROVIDER_DEADLINE_SECS must be greater than PROVIDER_TIMEOUT_SECS and at most SESSION_TTL_SECS",
    );
  }

  const pollIntervalMs = readInt(env.POLL_INTERVAL_MS, 1500, "POLL_INTERVAL_MS");
  if (pollIntervalMs < 250 || pollIntervalMs > 60_000) {
    throw new ConfigError("bad_poll_interval", "POLL_INTERVAL_MS must be 250..=60000");
  }
  const maxBodyBytes = readInt(env.MAX_BODY_BYTES, 16 * 1024, "MAX_BODY_BYTES");
  if (maxBodyBytes < 512 || maxBodyBytes > 1024 * 1024) {
    throw new ConfigError("bad_max_body", "MAX_BODY_BYTES must be 512..=1048576");
  }

  const environment = readString(env.ENVIRONMENT, "production").trim() || "production";
  const allowedOrigins = readAllowedOrigins(env.ALLOWED_ORIGINS);
  const providers = readProviders(env, environment);

  const webJwtSecretText = readSecret(env, "WEB_JWT_HS256_SECRET");
  let webJwt: AppConfig["webJwt"] = null;
  if (webJwtSecretText) {
    const secret = b64StdDecode(webJwtSecretText);
    if (!secret) {
      throw new ConfigError("bad_web_jwt_secret", "WEB_JWT_HS256_SECRET must be base64");
    }
    if (secret.length < MIN_WEB_JWT_SECRET_LEN) {
      throw new ConfigError(
        "web_jwt_secret_too_short",
        `WEB_JWT_HS256_SECRET must be at least ${MIN_WEB_JWT_SECRET_LEN} bytes`,
      );
    }
    const issuer = readString(env.WEB_JWT_ISSUER, "").trim();
    if (issuer.length === 0) {
      throw new ConfigError(
        "no_web_jwt_issuer",
        "WEB_JWT_ISSUER must be set when WEB_JWT_HS256_SECRET is configured",
      );
    }
    webJwt = { issuer, secret };
  }

  return {
    environment,
    publicBaseUrl,
    ticketAudience,
    ticketTtlSecs,
    ticketSeed,
    ticketPublicSpki,
    stateKey,
    sessionTtlSecs,
    providerDeadlineSecs,
    providerTimeoutSecs,
    pollIntervalMs,
    maxBodyBytes,
    allowedOrigins,
    providers,
    webJwt,
  };
}

/**
 * The exact redirect URI for `provider`: the same string in the authorize URL,
 * in the token exchange, and in the provider's registered callback list. All
 * three must match byte-for-byte or the provider refuses.
 *
 * With `PUBLIC_BASE_URL` unset the origin is taken from the request. That is
 * enough to try the service out on a `workers.dev` hostname without configuring
 * anything, and it is not a redirect risk — the provider only ever redirects to
 * the URI registered with it — but it does make the value depend on which
 * hostname the caller used, so a real deployment pins it.
 */
export function resolveBaseUrl(config: AppConfig, request: Request): string {
  if (config.publicBaseUrl.length > 0) return config.publicBaseUrl;
  const url = new URL(request.url);
  return `${url.protocol}//${url.host}`;
}

export function redirectUri(config: AppConfig, request: Request, providerId: string): string {
  return `${resolveBaseUrl(config, request)}/oauth/callback/${encodeURIComponent(providerId)}`;
}

export function findProvider(config: AppConfig, id: unknown): ProviderConfig | undefined {
  if (typeof id !== "string" || id.length === 0) return undefined;
  return config.providers.find((provider) => provider.id === id);
}

// ---------------------------------------------------------------------------
// Readers
// ---------------------------------------------------------------------------

function readString(raw: unknown, fallback: string): string {
  if (typeof raw === "string") return raw;
  if (typeof raw === "number" || typeof raw === "boolean") return String(raw);
  return fallback;
}

function readInt(raw: unknown, fallback: number, name: string): number {
  if (raw === undefined || raw === null || raw === "") return fallback;
  if (typeof raw !== "number" && typeof raw !== "string") {
    throw new ConfigError("bad_number", `${name} must be an integer, got ${typeof raw}`);
  }
  const text = typeof raw === "number" ? String(raw) : raw.trim();
  const value = Number(text);
  if (!Number.isFinite(value) || !Number.isInteger(value)) {
    throw new ConfigError("bad_number", `${name} must be an integer, got ${text}`);
  }
  return value;
}

/** Accept a real JSON value or a JSON document in a string (the dashboard case). */
function readJsonish(raw: unknown, name: string): unknown {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== "string") return raw;
  const text = raw.trim();
  if (text.length === 0) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    throw new ConfigError("bad_json", `${name} must be valid JSON`);
  }
}

function requireKeyMaterial(
  env: AppEnv,
  name: string,
  length: number,
  expected: string,
): Uint8Array {
  const text = readSecret(env, name);
  if (!text) {
    throw new ConfigError(
      "missing_secret",
      `${name} is ${describeBinding(env, name)}. Expected ${expected}`,
    );
  }
  const decoded = b64StdDecode(text);
  if (!decoded || decoded.length !== length) {
    throw new ConfigError("bad_secret", `${name} must be ${expected}`);
  }
  return decoded;
}

function readAllowedOrigins(raw: unknown): ReadonlySet<string> {
  const parsed = readJsonish(raw, "ALLOWED_ORIGINS");
  if (parsed === undefined) return new Set();
  if (!Array.isArray(parsed)) {
    throw new ConfigError("bad_allowed_origins", "ALLOWED_ORIGINS must be a JSON array of origins");
  }
  const origins = new Set<string>();
  for (const entry of parsed) {
    if (typeof entry !== "string") {
      throw new ConfigError("bad_allowed_origins", "ALLOWED_ORIGINS entries must be strings");
    }
    const origin = entry.trim();
    if (origin.length === 0) continue;
    // A wildcard would silently undo the exact-match policy, and an entry with a
    // path can never match an Origin header, so both are configuration errors
    // rather than entries that quietly never fire.
    if (origin === "*" || origin.includes("*")) {
      throw new ConfigError(
        "wildcard_origin",
        "ALLOWED_ORIGINS does not support wildcards; list each origin exactly",
      );
    }
    let parsedOrigin: URL;
    try {
      parsedOrigin = new URL(origin);
    } catch {
      throw new ConfigError("bad_allowed_origins", `ALLOWED_ORIGINS entry is not a URL: ${origin}`);
    }
    if (parsedOrigin.origin !== origin) {
      throw new ConfigError(
        "bad_allowed_origins",
        `ALLOWED_ORIGINS entry must be a bare origin such as https://play.example, got ${origin}`,
      );
    }
    origins.add(origin);
  }
  return origins;
}

const DEFAULT_ENDPOINTS: Record<string, { authorize: string; token: string; userinfo: string }> = {
  github: {
    authorize: "https://github.com/login/oauth/authorize",
    token: "https://github.com/login/oauth/access_token",
    userinfo: "https://api.github.com/user",
  },
};

function readProviders(env: AppEnv, environment: string): readonly ProviderConfig[] {
  const parsed = readJsonish(env.PROVIDERS, "PROVIDERS");
  if (parsed === undefined) return [];
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new ConfigError("bad_providers", "PROVIDERS must be a JSON object keyed by provider id");
  }

  const providers: ProviderConfig[] = [];
  for (const [id, rawEntry] of Object.entries(parsed as Record<string, unknown>)) {
    if (typeof rawEntry !== "object" || rawEntry === null || Array.isArray(rawEntry)) {
      throw new ConfigError("bad_providers", `PROVIDERS.${id} must be an object`);
    }
    const entry = rawEntry as Record<string, unknown>;
    if (entry["enabled"] === false) continue;
    if (!/^[a-z0-9][a-z0-9_-]{0,31}$/.test(id)) {
      throw new ConfigError(
        "bad_provider_id",
        `PROVIDERS key "${id}" must be lowercase alphanumeric with - or _`,
      );
    }

    const kind = readString(entry["kind"], id === "github" ? "github" : "oauth2");
    if (kind !== "github" && kind !== "oauth2" && kind !== MOCK_PROVIDER_KIND) {
      throw new ConfigError("bad_provider_kind", `PROVIDERS.${id}.kind must be github|oauth2|mock`);
    }

    if (kind === MOCK_PROVIDER_KIND) {
      // The mock completes a whole flow without leaving the Worker, so an
      // instance running it would mint a ticket for anyone who reaches the
      // callback. It exists for tests and local development and nowhere else.
      if (environment !== "development") {
        throw new ConfigError(
          "mock_provider_outside_development",
          `PROVIDERS.${id} is the mock provider, which is only allowed when ENVIRONMENT=development`,
        );
      }
      providers.push({
        id,
        kind,
        displayName: readString(entry["display_name"], id),
        clientId: "",
        clientSecret: "",
        authorizeEndpoint: "",
        tokenEndpoint: "",
        userinfoEndpoint: "",
        scope: "",
        subjectField: "id",
        nameField: "",
        clientAuth: "basic_and_body",
      });
      continue;
    }

    const clientId = readString(entry["client_id"], "").trim();
    if (clientId.length === 0) {
      throw new ConfigError("incomplete_provider", `PROVIDERS.${id}.client_id is missing`);
    }

    const secretBinding = readString(
      entry["secret_binding"],
      `${id.toUpperCase().replace(/-/g, "_")}_CLIENT_SECRET`,
    );
    const clientSecret = readSecret(env, secretBinding);
    if (!clientSecret) {
      throw new ConfigError(
        "missing_provider_secret",
        `PROVIDERS.${id} is enabled but its secret ${secretBinding} is ${describeBinding(env, secretBinding)}`,
      );
    }

    const defaults = DEFAULT_ENDPOINTS[kind === "github" ? "github" : id];
    const authorizeEndpoint = requireUrl(
      readString(entry["authorize_endpoint"], defaults?.authorize ?? ""),
      `PROVIDERS.${id}.authorize_endpoint`,
    );
    const tokenEndpoint = requireUrl(
      readString(entry["token_endpoint"], defaults?.token ?? ""),
      `PROVIDERS.${id}.token_endpoint`,
    );
    const userinfoEndpoint = requireUrl(
      readString(entry["userinfo_endpoint"], defaults?.userinfo ?? ""),
      `PROVIDERS.${id}.userinfo_endpoint`,
    );

    const clientAuth = readString(entry["client_auth"], "basic_and_body");
    if (clientAuth !== "basic_and_body" && clientAuth !== "basic" && clientAuth !== "body") {
      throw new ConfigError(
        "bad_client_auth",
        `PROVIDERS.${id}.client_auth must be basic_and_body|basic|body`,
      );
    }

    const subjectField = readString(entry["subject_field"], "id").trim();
    if (subjectField.length === 0) {
      throw new ConfigError(
        "incomplete_provider",
        `PROVIDERS.${id}.subject_field must not be empty`,
      );
    }

    providers.push({
      id,
      kind,
      displayName: readString(entry["display_name"], kind === "github" ? "GitHub" : id),
      clientId,
      clientSecret,
      authorizeEndpoint,
      tokenEndpoint,
      userinfoEndpoint,
      scope: readString(entry["scope"], "").trim(),
      subjectField,
      nameField: readString(entry["name_field"], kind === "github" ? "login" : "").trim(),
      clientAuth,
    });
  }
  return providers;
}

function requireUrl(value: string, name: string): string {
  const text = value.trim();
  if (text.length === 0) throw new ConfigError("incomplete_provider", `${name} is missing`);
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    throw new ConfigError("bad_endpoint", `${name} is not a URL`);
  }
  if (url.protocol !== "https:" && url.hostname !== "localhost" && url.hostname !== "127.0.0.1") {
    throw new ConfigError("bad_endpoint", `${name} must be https`);
  }
  return text;
}
