/**
 * `GET /oauth/callback/:provider` — the provider redirect.
 *
 * This endpoint is reached by the *browser*, not the game, and is trusted only
 * through the one-time nonce sealed into `state`. It answers with a page, never
 * with JSON, and the page never carries the ticket.
 *
 * The provider round-trip happens here rather than inside the Durable Object:
 * the object is a single-threaded writer, and parking it on an external network
 * call would block every other operation on that session for the duration.
 */
import { redirectUri, resolveBaseUrl } from "../config";
import { ticketSigningKey, stateSealingKey } from "../crypto/material";
import { shortTag } from "../crypto/primitives";
import { openState } from "../crypto/state";
import { mintOauthTicket } from "../crypto/ticket";
import { logEvent, logError } from "../log";
import { deniedPage, failurePage, pageResponse, successPage } from "../pages/callback";
import { ProviderError } from "../providers/provider";
import { resolveProvider } from "../providers/registry";
import { type App, nowUnix } from "./types";

export function registerCallbackRoute(app: App): void {
  app.get("/oauth/callback/:provider", async (c) => {
    const config = c.get("config");
    const requestId = c.get("requestId");
    const providerId = c.req.param("provider");
    const now = nowUnix();

    const state = c.req.query("state");
    if (!state) {
      return pageResponse(400, failurePage("The callback was incomplete. "));
    }

    const claim = await openState(await stateSealingKey(config), state, now);
    if (!claim) {
      logEvent({
        event: "callback.state_rejected",
        requestId,
        provider: providerId,
        outcome: "gone",
      });
      return pageResponse(410, failurePage("This authorization is no longer valid. "));
    }

    let stub;
    try {
      stub = c.env.OAUTH_SESSIONS.get(c.env.OAUTH_SESSIONS.idFromString(claim.sid));
    } catch {
      return pageResponse(410, failurePage("This authorization is no longer valid. "));
    }

    const sessionTag = await shortTag(claim.sid);
    const begun = await stub.beginCallback(claim.n, now);
    if (!begun.ok) {
      logEvent({
        event: "callback.rejected",
        requestId,
        provider: providerId,
        sessionTag,
        outcome: begun.reason,
      });
      return pageResponse(410, failurePage("This authorization is no longer valid. "));
    }

    if (begun.provider !== providerId) {
      // The nonce is already spent, so this redirect cannot be retried and the
      // session is left to its alarm rather than deleted — matching the
      // behaviour a mismatched callback has always had.
      logEvent({
        event: "callback.provider_mismatch",
        requestId,
        provider: providerId,
        sessionTag,
        outcome: "mismatch",
      });
      return pageResponse(400, failurePage("The callback did not match this session. "));
    }

    // Providers report refusal here, not through the token endpoint.
    if (c.req.query("error")) {
      await stub.deny(now);
      logEvent({ event: "callback.denied", requestId, provider: providerId, sessionTag });
      return pageResponse(200, deniedPage());
    }

    const code = c.req.query("code");
    if (!code) {
      await stub.fail();
      return pageResponse(400, failurePage("The callback carried no authorization code. "));
    }

    const provider = resolveProvider(config, providerId);
    if (!provider) {
      await stub.fail();
      return pageResponse(400, failurePage("That sign-in method is unavailable. "));
    }

    let identity;
    try {
      identity = await provider.exchange({
        code,
        redirectUri: redirectUri(config, c.req.raw, providerId),
        // One deadline for the whole back-channel round-trip, so a wedged
        // provider cannot pin a session open for its full TTL.
        signal: AbortSignal.timeout(config.providerTimeoutSecs * 1000),
      });
    } catch (error) {
      if (error instanceof ProviderError && error.kind === "denied") {
        await stub.deny(now);
        logEvent({ event: "callback.denied", requestId, provider: providerId, sessionTag });
        return pageResponse(200, deniedPage());
      }
      // Drop the session so the client's next poll is an immediate 410 rather
      // than a five-minute wait for the TTL.
      await stub.fail();
      logError({
        event: "callback.exchange_failed",
        requestId,
        provider: providerId,
        sessionTag,
        stage: error instanceof ProviderError ? error.kind : "unknown",
        reason: error instanceof ProviderError ? error.detail : "unexpected error",
        providerStatus: error instanceof ProviderError ? error.providerStatus : undefined,
      });
      return pageResponse(502, failurePage("The authorization could not be completed. "));
    }

    let minted;
    try {
      minted = await mintOauthTicket({
        key: await ticketSigningKey(config),
        audience: config.ticketAudience,
        provider: providerId,
        subject: identity.subject,
        displayName: identity.displayName,
        issuedAt: now,
        ttlSecs: config.ticketTtlSecs,
      });
    } catch (error) {
      await stub.fail();
      logError({
        event: "callback.mint_failed",
        requestId,
        provider: providerId,
        sessionTag,
        reason: error instanceof Error ? error.name : "unknown",
      });
      return pageResponse(500, failurePage("The service hit an internal error. "));
    }

    const attached = await stub.complete({
      ticket: minted.ticket,
      displayName: identity.displayName,
      ticketExpiresAt: minted.expiresAt,
      nowUnix: now,
    });
    if (!attached) {
      // The session timed out while the provider was being called.
      return pageResponse(410, failurePage("This authorization timed out. "));
    }

    logEvent({
      event: "callback.completed",
      requestId,
      provider: providerId,
      sessionTag,
      outcome: "ready",
      baseUrlSource: config.publicBaseUrl.length > 0 ? "configured" : "derived",
      baseUrl: resolveBaseUrl(config, c.req.raw),
    });
    return pageResponse(200, successPage());
  });
}
