import type { Context, Env } from "hono";
import { routePath } from "hono/route";
import type { AppConfig } from "../config";

/** Values the middleware chain puts on the request context. */
export interface RequestVariables {
  config: AppConfig;
  requestId: string;
}

/**
 * The registered pattern for the matched route — `/oauth/session/:id`, never a
 * URL carrying a live session id. Logging the concrete path would put session
 * ids in the log store, which the security model forbids.
 */
export function matchedRoute<E extends Env>(c: Context<E>): string {
  return routePath(c, -1);
}
