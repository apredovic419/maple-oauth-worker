/**
 * `POST /jwt/exchange` — trade a trusted web backend's HS256 JWT for a ticket.
 *
 * With no shared secret configured the endpoint **does not exist**: 404 rather
 * than 401, so a probe cannot distinguish "switched off" from "wrong token".
 * That check runs before rate limiting, because an endpoint that is off should
 * not consume anyone's budget.
 *
 * The resulting `typ:"acct"` ticket *names* an existing account. This service
 * never checks whether the account exists and must never be read as creating
 * one; the game server resolves the name and rejects what it cannot find.
 */
import { webJwtKey } from "../crypto/material";
import { mintAcctTicket } from "../crypto/ticket";
import { verifyWebJwt } from "../crypto/web-jwt";
import { readJsonLimited } from "../http/body";
import { jsonError } from "../http/errors";
import { clientIp, rateLimitKey, withinRateLimit } from "../http/ratelimit";
import { logEvent, logError } from "../log";
import { ticketSigningKey } from "../crypto/material";
import { type App, nowUnix } from "./types";

export function registerJwtExchangeRoute(app: App): void {
  app.post("/jwt/exchange", async (c) => {
    const config = c.get("config");
    const webJwt = config.webJwt;
    if (!webJwt) return jsonError(c, 404, "not_found");

    const ip = clientIp(c.req.raw);
    if (!(await withinRateLimit(c.env.RL_JWT, rateLimitKey("jwt", ip)))) {
      return jsonError(c, 429, "rate_limited");
    }

    const body = await readJsonLimited(c.req.raw, config.maxBodyBytes);
    if (!body.ok) return jsonError(c, 400, "bad_request");
    const jwt = body.value["jwt"];
    if (typeof jwt !== "string" || jwt.length === 0) return jsonError(c, 400, "bad_request");

    const key = await webJwtKey(config);
    if (!key) return jsonError(c, 404, "not_found");

    const now = nowUnix();
    const verified = await verifyWebJwt({ jwt, key, issuer: webJwt.issuer, nowUnix: now });
    if (!verified.ok) {
      logEvent({
        event: "jwt.rejected",
        requestId: c.get("requestId"),
        outcome: verified.reason,
      });
      return jsonError(c, 401, "invalid_jwt");
    }

    try {
      const minted = await mintAcctTicket({
        key: await ticketSigningKey(config),
        audience: config.ticketAudience,
        account: verified.subject,
        issuedAt: now,
        ttlSecs: config.ticketTtlSecs,
      });
      logEvent({ event: "jwt.exchanged", requestId: c.get("requestId"), outcome: "ok" });
      return c.json({ ticket: minted.ticket, expires_in: config.ticketTtlSecs }, 200, {
        "cache-control": "no-store",
      });
    } catch (error) {
      logError({
        event: "jwt.mint_failed",
        requestId: c.get("requestId"),
        reason: error instanceof Error ? error.name : "unknown",
      });
      return jsonError(c, 500, "mint_failed");
    }
  });
}
