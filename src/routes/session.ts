/**
 * `POST /oauth/session` — start an authorization.
 * `DELETE /oauth/session/:id` — silent, best-effort cancellation.
 *
 * Starting a session is free for anyone to call: the game client is not an OAuth
 * participant and holds no credential this service could check. What it hands
 * back is an opaque id and a provider URL, neither of which is worth anything
 * without the verifier the caller kept.
 */
import { findProvider, redirectUri } from "../config";
import { b64urlDecode } from "../crypto/base64url";
import { stateSealingKey } from "../crypto/material";
import { randomB64url, shortTag } from "../crypto/primitives";
import { sealState } from "../crypto/state";
import { readJsonLimited } from "../http/body";
import { jsonError } from "../http/errors";
import { clientIp, rateLimitKey, withinRateLimit } from "../http/ratelimit";
import { logEvent } from "../log";
import { buildProvider } from "../providers/registry";
import { type App, nowUnix } from "./types";

/** A challenge must decode to exactly one SHA-256 digest. */
const CHALLENGE_DIGEST_LEN = 32;
/** Entropy in a state nonce. */
const STATE_NONCE_BYTES = 32;

export function registerSessionRoutes(app: App): void {
  app.post("/oauth/session", async (c) => {
    const config = c.get("config");
    const ip = clientIp(c.req.raw);
    if (!(await withinRateLimit(c.env.RL_SESSION, rateLimitKey("session", ip)))) {
      return jsonError(c, 429, "rate_limited");
    }

    const body = await readJsonLimited(c.req.raw, config.maxBodyBytes);
    if (!body.ok) return jsonError(c, 400, "bad_request");

    // Unknown and disabled are the same answer: the response must not reveal
    // which providers exist but are switched off.
    const providerConfig = findProvider(config, body.value["provider"]);
    if (!providerConfig) return jsonError(c, 400, "unknown_provider");

    const challenge = body.value["challenge"];
    if (typeof challenge !== "string" || !isValidChallenge(challenge)) {
      // Rejected here rather than silently making the verifier check
      // unsatisfiable later, when it would read as an expiry.
      return jsonError(c, 400, "bad_challenge");
    }

    const now = nowUnix();
    const id = c.env.OAUTH_SESSIONS.newUniqueId();
    const sessionId = id.toString();
    const nonce = randomB64url(STATE_NONCE_BYTES);

    await c.env.OAUTH_SESSIONS.get(id).init({
      provider: providerConfig.id,
      challenge,
      nonce,
      nowUnix: now,
      ttlSecs: config.sessionTtlSecs,
    });

    const state = await sealState(await stateSealingKey(config), {
      sid: sessionId,
      n: nonce,
      exp: now + config.sessionTtlSecs,
    });

    const authorizeUrl = buildProvider(providerConfig).authorizeUrl({
      state,
      redirectUri: redirectUri(config, c.req.raw, providerConfig.id),
    });

    logEvent({
      event: "session.created",
      requestId: c.get("requestId"),
      provider: providerConfig.id,
      sessionTag: await shortTag(sessionId),
      // Recorded for diagnostics only. Behaviour must never depend on it, or a
      // client could ask for the other shell's treatment.
      clientKind: typeof body.value["client_kind"] === "string" ? body.value["client_kind"] : null,
    });

    return c.json(
      {
        session_id: sessionId,
        authorize_url: authorizeUrl.toString(),
        poll_interval_ms: config.pollIntervalMs,
        expires_in: config.sessionTtlSecs,
      },
      200,
      { "cache-control": "no-store" },
    );
  });

  app.delete("/oauth/session/:id", async (c) => {
    // Idempotent and unconditional: a cancelling client must not learn whether
    // the id was real, and cancelling is best-effort anyway.
    const id = c.req.param("id");
    try {
      const objectId = c.env.OAUTH_SESSIONS.idFromString(id);
      await c.env.OAUTH_SESSIONS.get(objectId).cancel();
    } catch {
      // A malformed id cannot name a session, so there is nothing to cancel and
      // nothing to report.
    }
    return c.body(null, 204);
  });
}

export function isValidChallenge(challenge: string): boolean {
  const digest = b64urlDecode(challenge);
  return digest !== null && digest.length === CHALLENGE_DIGEST_LEN;
}
