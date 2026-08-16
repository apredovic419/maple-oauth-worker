/**
 * The HTTP surface: seven endpoints, one router.
 *
 * **Trust boundary**: every request here is anonymous and hostile until proven
 * otherwise. Nothing on this surface authenticates a *player*.
 *
 * Two rules shape the error handling. **Uniform 410**: unknown, expired,
 * consumed and wrong-verifier sessions are one answer, so polling cannot be used
 * to enumerate sessions. **Deny by default**: a provider that is not configured
 * is indistinguishable from one that does not exist, and `/jwt/exchange` without
 * a configured secret does not exist at all.
 *
 * Middleware order is load-bearing. Configuration is resolved first, because
 * every later layer — including the CORS allow-list — is described by it; a
 * deployment whose secrets are not set yet answers 503 here and reaches no
 * handler at all.
 */
import { Hono } from "hono";
import { loadConfig } from "./config";
import { ticketSigningKey } from "./crypto/material";
import type { AppEnv } from "./env";
import { matchedRoute, type RequestVariables } from "./http/context";
import { applyCors, corsMiddleware } from "./http/cors";
import { jsonError } from "./http/errors";
import { logError, logEvent } from "./log";
import { registerCallbackRoute } from "./routes/callback";
import { registerJwtExchangeRoute } from "./routes/jwt-exchange";
import { registerProvidersRoute } from "./routes/providers";
import { registerSessionRoutes } from "./routes/session";
import { registerTicketRoute } from "./routes/ticket";
import type { App } from "./routes/types";

/** Routes that a browser may call cross-origin, and therefore may preflight. */
const PREFLIGHTABLE = [
  "/oauth/session",
  "/oauth/session/:id",
  "/oauth/ticket",
  "/oauth/providers",
  "/jwt/exchange",
];

export function createApp(): App {
  const app = new Hono<{ Bindings: AppEnv; Variables: RequestVariables }>();

  // Liveness only, and deliberately ahead of configuration: a deployment that is
  // not configured yet is still *running*, and an operator needs to see that
  // difference. No state is disclosed either way.
  app.get("/healthz", (c) => c.text("ok", 200, { "cache-control": "no-store" }));

  app.use("*", async (c, next) => {
    const started = Date.now();
    const requestId = crypto.randomUUID();
    c.set("requestId", requestId);

    const loaded = loadConfig(c.env);
    if (!loaded.ok) {
      // Fail closed, and say exactly what is missing — this is the first thing
      // an operator hits after deploying from a Git repository, and "503" on its
      // own would send them looking in the wrong place.
      logError({
        event: "config.invalid",
        requestId,
        route: matchedRoute(c),
        reason: loaded.error.code,
        detail: loaded.error.message,
      });
      const response = jsonError(c, 503, "not_configured");
      applyCors(response.headers, undefined, c.req.header("origin"));
      return response;
    }
    c.set("config", loaded.config);

    try {
      // Importing the signing key also checks it against the public key a game
      // server pins, once per isolate. A mismatch is a configuration fault, not
      // a per-request one.
      await ticketSigningKey(loaded.config);
    } catch (error) {
      logError({
        event: "config.key_unusable",
        requestId,
        route: matchedRoute(c),
        reason: error instanceof Error ? error.message : "unknown",
      });
      const response = jsonError(c, 503, "not_configured");
      applyCors(response.headers, loaded.config, c.req.header("origin"));
      return response;
    }

    await next();

    logEvent({
      event: "request",
      requestId,
      method: c.req.method,
      route: matchedRoute(c),
      status: c.res.status,
      durationMs: Date.now() - started,
      cfRay: c.req.header("cf-ray"),
    });
  });

  app.use("*", corsMiddleware());

  for (const path of PREFLIGHTABLE) {
    app.options(path, (c) => c.body(null, 204));
  }

  registerSessionRoutes(app);
  registerCallbackRoute(app);
  registerTicketRoute(app);
  registerProvidersRoute(app);
  registerJwtExchangeRoute(app);

  app.notFound((c) => jsonError(c, 404, "not_found"));

  app.onError((error, c) => {
    logError({
      event: "unhandled_error",
      requestId: c.get("requestId"),
      route: matchedRoute(c),
      reason: error instanceof Error ? error.name : "unknown",
      detail: error instanceof Error ? error.message : String(error),
    });
    return jsonError(c, 500, "mint_failed");
  });

  return app;
}
