import { evictDurableObject, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { fetchWith, get, jsonRequest, poll, sessions, startMockSession } from "../helpers";
import type { OAuthSession } from "../../src/durable-objects/oauth-session";

/** Walk the browser leg of the flow by fetching the provider's redirect target. */
function visit(authorizeUrl: string): Promise<Response> {
  return fetchWith(new Request(authorizeUrl, { method: "GET" }));
}

describe("the whole flow", () => {
  it("walks create → callback → poll", async () => {
    const session = await startMockSession();

    const pending = await poll(session.sessionId, session.verifier);
    expect(pending.status).toBe(202);
    await expect(pending.json()).resolves.toEqual({ status: "pending" });

    const page = await visit(session.authorizeUrl);
    expect(page.status).toBe(200);
    const html = await page.text();
    expect(html).toContain("Signed in");
    // The page is informational: it must never carry the ticket.
    expect(html).not.toContain("eyJ2Ijox");

    const claimed = await poll(session.sessionId, session.verifier);
    expect(claimed.status).toBe(200);
    const body = await claimed.json<{
      ticket: string;
      expires_in: number;
      display_name?: string;
    }>();
    expect(body.ticket.split(".")).toHaveLength(2);
    expect(body.expires_in).toBeGreaterThan(0);
    expect(body.expires_in).toBeLessThanOrEqual(60);
    expect(body.display_name).toBe("MockUser");
  });

  it("hands the ticket out exactly once", async () => {
    const session = await startMockSession();
    await visit(session.authorizeUrl);
    expect((await poll(session.sessionId, session.verifier)).status).toBe(200);
    expect((await poll(session.sessionId, session.verifier)).status).toBe(410);
  });

  it("makes a replayed redirect inert", async () => {
    const session = await startMockSession();
    expect((await visit(session.authorizeUrl)).status).toBe(200);
    // The nonce is spent; a second redirect carrying the same state resolves to
    // nothing, which is the whole point of consuming it.
    expect((await visit(session.authorizeUrl)).status).toBe(410);
  });

  it("answers a wrong verifier exactly like an unknown session, without consuming it", async () => {
    const session = await startMockSession();
    await visit(session.authorizeUrl);

    const wrong = await poll(session.sessionId, "not-the-verifier");
    expect(wrong.status).toBe(410);
    await expect(wrong.json()).resolves.toEqual({ error: "gone" });

    const unknown = await poll(sessions().newUniqueId().toString(), session.verifier);
    expect(unknown.status).toBe(410);

    // A failed proof must not burn the session, or anyone who can guess an id
    // could deny service to the legitimate poller.
    expect((await poll(session.sessionId, session.verifier)).status).toBe(200);
  });

  it("reports a refusal as 409 and keeps reporting it", async () => {
    const session = await startMockSession();
    const url = new URL(session.authorizeUrl);
    url.searchParams.delete("code");
    url.searchParams.set("error", "access_denied");

    const page = await fetchWith(new Request(url.toString()));
    expect(page.status).toBe(200);
    expect(await page.text()).toContain("cancelled");

    for (let attempt = 0; attempt < 2; attempt++) {
      const denied = await poll(session.sessionId, session.verifier);
      expect(denied.status).toBe(409);
      await expect(denied.json()).resolves.toEqual({ error: "denied" });
    }
  });

  it("cancels silently and idempotently", async () => {
    const session = await startMockSession();
    for (let attempt = 0; attempt < 2; attempt++) {
      const response = await fetchWith(
        new Request(`https://auth.test/oauth/session/${session.sessionId}`, { method: "DELETE" }),
      );
      expect(response.status).toBe(204);
    }
    expect((await poll(session.sessionId, session.verifier)).status).toBe(410);
  });

  it("does not hand over a ticket that expired before it was claimed", async () => {
    const session = await startMockSession();
    await visit(session.authorizeUrl);

    const id = sessions().idFromString(session.sessionId);
    await runInDurableObject(sessions().get(id), async (instance: OAuthSession) => {
      const now = Math.floor(Date.now() / 1000);
      await instance.complete({
        ticket: "stale.ticket",
        ticketExpiresAt: now - 1,
        nowUnix: now,
      });
    });

    // Handing it over would only produce a confusing rejection downstream.
    expect((await poll(session.sessionId, session.verifier)).status).toBe(410);
    expect((await poll(session.sessionId, session.verifier)).status).toBe(410);
  });

  it("gives up on a callback that died mid-exchange once the deadline passes", async () => {
    const session = await startMockSession();
    const id = sessions().idFromString(session.sessionId);

    // Spend the nonce and leave the session in `processing`, exactly as an
    // invocation that was killed between the redirect and the token exchange.
    await runInDurableObject(sessions().get(id), async (instance: OAuthSession) => {
      const stale = Math.floor(Date.now() / 1000) - 60;
      await instance.beginCallback(await nonceOf(session.authorizeUrl), stale);
    });

    const stuck = await poll(session.sessionId, session.verifier);
    expect(stuck.status).toBe(410);
  });

  it("survives eviction of its in-memory instance", async () => {
    const session = await startMockSession();
    await visit(session.authorizeUrl);

    // The property that matters when a deployment rolls or an object idles out:
    // the state lives in storage, not in instance fields.
    const id = sessions().idFromString(session.sessionId);
    await evictDurableObject(sessions().get(id));

    expect((await poll(session.sessionId, session.verifier)).status).toBe(200);
  });

  it("reclaims a session when its alarm fires", async () => {
    const session = await startMockSession();
    const id = sessions().idFromString(session.sessionId);
    // The alarm the session armed at creation, run for real.
    await expect(runDurableObjectAlarm(sessions().get(id))).resolves.toBe(true);
    expect((await poll(session.sessionId, session.verifier)).status).toBe(410);

    await runInDurableObject(sessions().get(id), async (instance: OAuthSession) => {
      // Idempotent: an alarm can run after the object was already emptied.
      await instance.alarm();
    });
    expect((await poll(session.sessionId, session.verifier)).status).toBe(410);
  });

  it("refuses a session that outlived its TTL", async () => {
    const shortLived = { ...env, SESSION_TTL_SECS: 30 } as never;
    const session = await startMockSession(shortLived);
    const id = sessions().idFromString(session.sessionId);
    await runInDurableObject(sessions().get(id), async (instance: OAuthSession) => {
      const future = Math.floor(Date.now() / 1000) + 31;
      await expect(
        instance.poll({ verifier: session.verifier, nowUnix: future, providerDeadlineSecs: 20 }),
      ).resolves.toEqual({ kind: "gone" });
    });
  });

  it("advertises only what it can complete", async () => {
    const response = await fetchWith(get("/oauth/providers"));
    expect(response.status).toBe(200);
    const body = await response.json<{ providers: { id: string; display_name: string }[] }>();
    // Configuration order is the login screen's row order.
    expect(body.providers.map((provider) => provider.id)).toEqual(["github", "community", "mock"]);
    expect(body.providers[0]!.display_name).toBe("GitHub");
  });

  it("starts a session for every advertised provider", async () => {
    const listed = await (
      await fetchWith(get("/oauth/providers"))
    ).json<{ providers: { id: string }[] }>();
    for (const provider of listed.providers) {
      const response = await fetchWith(
        jsonRequest("/oauth/session", {
          provider: provider.id,
          challenge: "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0",
        }),
      );
      // Every advertised id must resolve, or a client would offer a row that
      // fails at the first click — the exact failure the list exists to prevent.
      expect(response.status, provider.id).toBe(200);
    }
  });
});

/** The state parameter the mock provider echoed back into its redirect. */
async function nonceOf(authorizeUrl: string): Promise<string> {
  const state = new URL(authorizeUrl).searchParams.get("state")!;
  const { openState } = await import("../../src/crypto/state");
  const { importStateKey } = await import("../../src/crypto/keys");
  const { b64StdDecode } = await import("../../src/crypto/base64url");
  const key = await importStateKey(b64StdDecode(env.STATE_KEY_B64)!);
  const payload = await openState(key, state, Math.floor(Date.now() / 1000));
  return payload!.n;
}
