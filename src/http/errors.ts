/**
 * Every failure body on this service has one shape: `{"error": "..."}`.
 *
 * The codes are a contract — clients branch on them — so they live here as a
 * union rather than as string literals scattered through the routes.
 */
import type { Context, Env } from "hono";
import type { ContentfulStatusCode } from "hono/utils/http-status";

export type ErrorCode =
  | "bad_request"
  | "bad_challenge"
  | "unknown_provider"
  | "denied"
  | "gone"
  | "invalid_jwt"
  | "mint_failed"
  | "not_found"
  | "not_configured"
  | "rate_limited";

export interface ErrorBody {
  error: ErrorCode;
}

export function jsonError<E extends Env>(
  c: Context<E>,
  status: ContentfulStatusCode,
  code: ErrorCode,
): Response {
  return c.json<ErrorBody>({ error: code }, status, { "cache-control": "no-store" });
}
