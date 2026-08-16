/**
 * `POST /oauth/ticket` — poll, and claim exactly once.
 *
 * This is the only endpoint that emits key material, and the only one with a
 * real proof behind it: the PKCE-style verifier. Unknown, expired, consumed and
 * wrong-verifier sessions all answer `410`, so polling cannot be used to
 * enumerate sessions — and a wrong verifier does not consume the legitimate
 * session, or anyone who guessed an id could deny service to its owner.
 */
import { readJsonLimited } from "../http/body";
import { jsonError } from "../http/errors";
import { clientIp, rateLimitKey, withinRateLimit } from "../http/ratelimit";
import { logEvent } from "../log";
import { shortTag } from "../crypto/primitives";
import { type App, nowUnix } from "./types";

export function registerTicketRoute(app: App): void {
  app.post("/oauth/ticket", async (c) => {
    const config = c.get("config");
    const ip = clientIp(c.req.raw);
    if (!(await withinRateLimit(c.env.RL_TICKET, rateLimitKey("ticket", ip)))) {
      return jsonError(c, 429, "rate_limited");
    }

    const body = await readJsonLimited(c.req.raw, config.maxBodyBytes);
    if (!body.ok) return jsonError(c, 400, "bad_request");

    const sessionId = body.value["session_id"];
    const verifier = body.value["verifier"];
    if (typeof sessionId !== "string" || typeof verifier !== "string") {
      return jsonError(c, 400, "bad_request");
    }

    let stub;
    try {
      stub = c.env.OAUTH_SESSIONS.get(c.env.OAUTH_SESSIONS.idFromString(sessionId));
    } catch {
      // A malformed id cannot name a session. Answering `gone` keeps it
      // indistinguishable from one that expired a moment ago.
      return jsonError(c, 410, "gone");
    }

    const result = await stub.poll({
      verifier,
      nowUnix: nowUnix(),
      providerDeadlineSecs: config.providerDeadlineSecs,
    });

    switch (result.kind) {
      case "pending":
        return c.json({ status: "pending" }, 202, { "cache-control": "no-store" });

      case "denied":
        return jsonError(c, 409, "denied");

      case "gone":
        return jsonError(c, 410, "gone");

      case "ready": {
        logEvent({
          event: "ticket.claimed",
          requestId: c.get("requestId"),
          sessionTag: await shortTag(sessionId),
          outcome: "ready",
        });
        const payload: Record<string, unknown> = {
          ticket: result.ticket,
          expires_in: result.expiresIn,
        };
        // Omitted entirely when absent — never serialised as null.
        if (result.displayName !== undefined) payload["display_name"] = result.displayName;
        return c.json(payload, 200, { "cache-control": "no-store" });
      }
    }
  });
}
