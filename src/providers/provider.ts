/**
 * OAuth providers.
 *
 * **Trust boundary**: this is the only place that holds a `client_secret` and
 * the only place that talks to a provider's back channel. Nothing it learns
 * leaves except an {@link Identity} — a stable subject key plus an optional
 * display name. Provider access tokens are deliberately dropped on the floor:
 * they are never minted into a ticket, never logged, and never travel to the
 * game server.
 *
 * **Only `(provider, subject)` is load-bearing.** Display names are cosmetic and
 * email is not requested at all, so no code path may require either. Matching
 * identities on email is a well-known account-takeover route.
 */
import type { ProviderConfig } from "../config";

/** Everything this service is willing to learn about a player. */
export interface Identity {
  /** The provider's stable primary key for this user. Never an email. */
  subject: string;
  /** Optional, cosmetic, for client-local display only. */
  displayName?: string;
}

export interface AuthorizeInput {
  state: string;
  redirectUri: string;
}

export interface ExchangeInput {
  code: string;
  redirectUri: string;
  signal: AbortSignal;
}

export interface OAuthProvider {
  readonly id: string;
  readonly displayName: string;
  /**
   * Build the URL the player's browser is sent to. `redirectUri` is the exact
   * registered string — never a prefix, never a wildcard, because prefix
   * matching is how open redirects happen.
   */
  authorizeUrl(input: AuthorizeInput): URL;
  /** Trade an authorization code for an identity over the back channel. */
  exchange(input: ExchangeInput): Promise<Identity>;
}

export type ProviderFailure = "denied" | "bad_code" | "token_exchange" | "userinfo" | "transport";

export class ProviderError extends Error {
  constructor(
    readonly kind: ProviderFailure,
    /** Safe for logs: never contains a token, a code or a profile body. */
    readonly detail: string,
    readonly providerStatus?: number,
  ) {
    super(`${kind}: ${detail}`);
    this.name = "ProviderError";
  }
}

/** Identifies this service to providers; GitHub rejects API calls without one. */
export const USER_AGENT = "maple-oauthd-worker";
/** Provider responses are small JSON documents; anything larger is a fault. */
export const MAX_PROVIDER_BODY_BYTES = 256 * 1024;

/** Read a subject from a profile field that may be a JSON string or number. */
export function readSubject(value: unknown): string | null {
  if (typeof value === "string" && value.length > 0) return value;
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  return null;
}

export function readDisplayName(
  source: Record<string, unknown>,
  field: string,
): string | undefined {
  if (field.length === 0) return undefined;
  const value = source[field];
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

export interface ProviderDeps {
  config: ProviderConfig;
}
