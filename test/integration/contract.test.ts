/**
 * The frozen HTTP contract from docs/protocol.md, asserted line by line.
 *
 * These are compatibility assertions, not behaviour this implementation is free
 * to improve on: clients branch on these codes today.
 */
import { env, exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { envWith, fetchWith, get, jsonRequest } from "../helpers";

const CHALLENGE = "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0";

describe("POST /oauth/session", () => {
  it("answers unknown and disabled providers identically", async () => {
    for (const provider of ["nope", "linuxdo", ""]) {
      const response = await fetchWith(
        jsonRequest("/oauth/session", { provider, challenge: CHALLENGE }),
      );
      expect(response.status).toBe(400);
      await expect(response.json()).resolves.toEqual({ error: "unknown_provider" });
    }
  });

  it("rejects a challenge that is not one SHA-256 digest", async () => {
    for (const challenge of ["not-base64!!", "QUJD", `${CHALLENGE}=`, 42]) {
      const response = await fetchWith(
        jsonRequest("/oauth/session", { provider: "mock", challenge }),
      );
      expect(response.status).toBe(400);
      await expect(response.json()).resolves.toEqual({ error: "bad_challenge" });
    }
  });

  it("accepts and ignores unknown request fields", async () => {
    // Request bodies must stay forward-compatible; only *configuration* refuses
    // unknown keys.
    const response = await fetchWith(
      jsonRequest("/oauth/session", {
        provider: "mock",
        challenge: CHALLENGE,
        client_kind: "native",
        something_new: { nested: true },
      }),
    );
    expect(response.status).toBe(200);
    const body = await response.json<Record<string, unknown>>();
    expect(Object.keys(body).sort()).toEqual([
      "authorize_url",
      "expires_in",
      "poll_interval_ms",
      "session_id",
    ]);
    expect(body["poll_interval_ms"]).toBe(1500);
    expect(body["expires_in"]).toBe(300);
  });

  it("rejects a malformed body", async () => {
    const response = await fetchWith(
      new Request("https://auth.test/oauth/session", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{not json",
      }),
    );
    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toEqual({ error: "bad_request" });
  });

  it("refuses an oversized body as a bad request", async () => {
    const response = await fetchWith(
      new Request("https://auth.test/oauth/session", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ provider: "mock", challenge: CHALLENGE, pad: "x".repeat(20000) }),
      }),
    );
    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toEqual({ error: "bad_request" });
  });
});

describe("POST /oauth/ticket", () => {
  it("answers a malformed session id like any other gone session", async () => {
    const response = await fetchWith(
      jsonRequest("/oauth/ticket", { session_id: "not-an-id", verifier: "v" }),
    );
    expect(response.status).toBe(410);
    await expect(response.json()).resolves.toEqual({ error: "gone" });
  });

  it("rejects a body with the wrong field types", async () => {
    const response = await fetchWith(jsonRequest("/oauth/ticket", { session_id: 1, verifier: [] }));
    expect(response.status).toBe(400);
  });
});

describe("DELETE /oauth/session/:id", () => {
  it("is 204 for a malformed id, so it never confirms one", async () => {
    const response = await fetchWith(
      new Request("https://auth.test/oauth/session/whatever", { method: "DELETE" }),
    );
    expect(response.status).toBe(204);
    expect(await response.text()).toBe("");
  });
});

describe("POST /jwt/exchange", () => {
  it("does not exist when no secret is configured", async () => {
    const response = await fetchWith(
      jsonRequest("/jwt/exchange", { jwt: "x.y.z" }),
      envWith({ WEB_JWT_HS256_SECRET: "" }),
    );
    // 404 rather than 401, so a probe cannot tell "off" from "wrong token".
    expect(response.status).toBe(404);
    await expect(response.json()).resolves.toEqual({ error: "not_found" });
  });

  it("rejects an invalid token with 401", async () => {
    const response = await fetchWith(jsonRequest("/jwt/exchange", { jwt: "x.y.z" }));
    expect(response.status).toBe(401);
    await expect(response.json()).resolves.toEqual({ error: "invalid_jwt" });
  });

  it("mints an account ticket for a valid token", async () => {
    const jwt = await makeJwt(
      '{"alg":"HS256","typ":"JWT"}',
      JSON.stringify({
        iss: "web-backend",
        aud: "maple-oauthd",
        sub: "existing-account",
        exp: Math.floor(Date.now() / 1000) + 60,
      }),
    );
    const response = await fetchWith(jsonRequest("/jwt/exchange", { jwt }));
    expect(response.status).toBe(200);
    const body = await response.json<{ ticket: string; expires_in: number }>();
    expect(body.expires_in).toBe(60);

    const payload = JSON.parse(
      new TextDecoder().decode(decodeB64url(body.ticket.split(".")[0] ?? "")),
    ) as Record<string, unknown>;
    expect(payload["typ"]).toBe("acct");
    expect(payload["acc"]).toBe("existing-account");
    expect(payload["aud"]).toBe("gameserver");
    expect(payload["prv"]).toBeUndefined();
  });
});

describe("the rest of the surface", () => {
  it("serves a plain-text liveness check", async () => {
    // Through the deployed entrypoint, not the router directly.
    const response = await exports.default.fetch(new Request("https://auth.test/healthz"));
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("ok");
  });

  it("stays live when the deployment is not configured yet", async () => {
    // The first thing an operator sees after connecting a repository: the Worker
    // is up, and every endpoint that needs key material says so instead of 500ing.
    const unconfigured = envWith({ TICKET_SEED_B64: "", STATE_KEY_B64: "" });
    expect((await fetchWith(get("/healthz"), unconfigured)).status).toBe(200);

    const response = await fetchWith(get("/oauth/providers"), unconfigured);
    expect(response.status).toBe(503);
    await expect(response.json()).resolves.toEqual({ error: "not_configured" });
  });

  it("refuses to serve when the signing key does not match the pinned public key", async () => {
    const mismatched = envWith({
      TICKET_SEED_B64: "YTWo048K2Q2MvQgu8O5RP/1ijNlSag3vVhreKwQzevk=",
    });
    const response = await fetchWith(get("/oauth/providers"), mismatched);
    expect(response.status).toBe(503);
  });

  it("answers an unknown route with the same error shape as everything else", async () => {
    const response = await fetchWith(get("/nope"));
    expect(response.status).toBe(404);
    await expect(response.json()).resolves.toEqual({ error: "not_found" });
  });

  it("answers an empty provider list with 200, not 404", async () => {
    const response = await fetchWith(get("/oauth/providers"), envWith({ PROVIDERS: "{}" }));
    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toEqual({ providers: [] });
  });

  it("never caches a response that carries key material", async () => {
    const response = await fetchWith(
      jsonRequest("/oauth/session", { provider: "mock", challenge: CHALLENGE }),
    );
    expect(response.headers.get("cache-control")).toBe("no-store");
  });
});

async function makeJwt(header: string, claims: string): Promise<string> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    decodeB64Std(env.WEB_JWT_HS256_SECRET),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const input = `${encodeB64url(encoder.encode(header))}.${encodeB64url(encoder.encode(claims))}`;
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(input));
  return `${input}.${encodeB64url(new Uint8Array(signature))}`;
}

function encodeB64url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function decodeB64url(text: string): Uint8Array {
  const padded =
    text.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (text.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function decodeB64Std(text: string): Uint8Array {
  const binary = atob(text);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}
