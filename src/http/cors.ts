/**
 * CORS: one exact allow-list, no wildcards, no prefixes.
 *
 * Prefix or suffix matching is how `https://play.example.evil` gets read as
 * `https://play.example`, so an origin is granted access only if it is listed
 * character-for-character. An unlisted origin gets no grant at all rather than a
 * denial it could distinguish, and every response that could vary by origin
 * carries `Vary: Origin` so a cache never reuses one origin's answer for
 * another.
 *
 * Native game clients send no `Origin` at all and are unaffected by any of this.
 */
import type { MiddlewareHandler } from "hono";
import type { AppConfig } from "../config";
import type { AppEnv } from "../env";
import type { RequestVariables } from "./context";

const ALLOWED_METHODS = "GET, POST, DELETE, OPTIONS";
const ALLOWED_HEADERS = "content-type";
const MAX_AGE = "600";

export function corsMiddleware(): MiddlewareHandler<{
  Bindings: AppEnv;
  Variables: RequestVariables;
}> {
  return async (c, next) => {
    await next();
    applyCors(c.res.headers, c.get("config"), c.req.header("origin"));
  };
}

export function applyCors(
  headers: Headers,
  config: AppConfig | undefined,
  origin: string | undefined,
): void {
  headers.append("Vary", "Origin");
  if (!config || !origin) return;
  if (!config.allowedOrigins.has(origin)) return;

  headers.set("Access-Control-Allow-Origin", origin);
  headers.set("Access-Control-Allow-Methods", ALLOWED_METHODS);
  headers.set("Access-Control-Allow-Headers", ALLOWED_HEADERS);
  headers.set("Access-Control-Max-Age", MAX_AGE);
}
