/**
 * The real providers, driven against an intercepted back channel.
 *
 * These tests exist for the accommodations that look like quirks: GitHub's
 * `Accept` and `User-Agent` requirements, and the generic client's dual
 * credential presentation, number-or-string subject, and wrapped profile. Each
 * of those is the reason a real deployment works, so each gets an assertion.
 */
import { afterEach, describe, expect, it } from "vitest";
import {
  fetchWith,
  jsonRequest,
  pkce,
  poll,
  stubOutbound,
  type OutboundCall,
  type OutboundRoute,
} from "../helpers";

const GITHUB_TOKEN_URL = "https://github.test/login/oauth/access_token";
const GITHUB_USER_URL = "https://api.github.test/user";
const COMMUNITY_TOKEN_URL = "https://connect.test/oauth2/token";
const COMMUNITY_USER_URL = "https://connect.test/api/user";

let outbound: { calls: OutboundCall[]; restore: () => void } | undefined;

function intercept(routes: OutboundRoute[]): OutboundCall[] {
  outbound = stubOutbound(routes);
  return outbound.calls;
}

afterEach(() => {
  outbound?.restore();
  outbound = undefined;
});

interface Started {
  sessionId: string;
  verifier: string;
  state: string;
  authorizeUrl: URL;
}

async function start(provider: string): Promise<Started> {
  const { verifier, challenge } = await pkce();
  const response = await fetchWith(jsonRequest("/oauth/session", { provider, challenge }));
  expect(response.status).toBe(200);
  const body = await response.json<{ session_id: string; authorize_url: string }>();
  const authorizeUrl = new URL(body.authorize_url);
  return {
    sessionId: body.session_id,
    verifier,
    state: authorizeUrl.searchParams.get("state")!,
    authorizeUrl,
  };
}

function callback(provider: string, state: string, code = "the-code"): Promise<Response> {
  const url = new URL(`https://auth.test/oauth/callback/${provider}`);
  url.searchParams.set("code", code);
  url.searchParams.set("state", state);
  return fetchWith(new Request(url.toString()));
}

async function claim(session: Started): Promise<Record<string, unknown>> {
  const response = await poll(session.sessionId, session.verifier);
  expect(response.status).toBe(200);
  const body = await response.json<{ ticket: string }>();
  const encoded = body.ticket.split(".")[0]!.replace(/-/g, "+").replace(/_/g, "/");
  return JSON.parse(atob(encoded + "=".repeat((4 - (encoded.length % 4)) % 4))) as Record<
    string,
    unknown
  >;
}

describe("GitHub", () => {
  it("builds an authorize URL that asks for no scope at all", async () => {
    const session = await start("github");
    expect(session.authorizeUrl.origin + session.authorizeUrl.pathname).toBe(
      "https://github.test/login/oauth/authorize",
    );
    expect(session.authorizeUrl.searchParams.get("client_id")).toBe("test-github-client");
    expect(session.authorizeUrl.searchParams.get("redirect_uri")).toBe(
      "https://auth.test/oauth/callback/github",
    );
    // No email scope is ever requested; a smaller consent screen is also a
    // smaller reason for a player to back out.
    expect(session.authorizeUrl.searchParams.get("scope")).toBeNull();
  });

  it("exchanges a code and mints a ticket keyed on the numeric id", async () => {
    const session = await start("github");
    const calls = intercept([
      { url: GITHUB_TOKEN_URL, method: "POST", json: { access_token: "gho_test" } },
      { url: GITHUB_USER_URL, json: { id: 1234567, login: "octocat" } },
    ]);

    expect((await callback("github", session.state)).status).toBe(200);

    const [tokenCall, userCall] = calls as [OutboundCall, OutboundCall];
    // Without this GitHub answers form-encoded, and the parse fails.
    expect(tokenCall.headers.get("accept")).toBe("application/json");
    expect(tokenCall.headers.get("user-agent")).toBe("maple-oauthd-worker");
    const form = new URLSearchParams(tokenCall.body);
    expect(form.get("client_secret")).toBe("test-github-secret");
    expect(form.get("code")).toBe("the-code");
    expect(form.get("redirect_uri")).toBe("https://auth.test/oauth/callback/github");
    // GitHub rejects API requests without a User-Agent.
    expect(userCall.headers.get("user-agent")).toBe("maple-oauthd-worker");
    expect(userCall.headers.get("authorization")).toBe("Bearer gho_test");

    const payload = await claim(session);
    expect(payload["typ"]).toBe("oauth");
    expect(payload["prv"]).toBe("github");
    // The numeric id is the stable key; `login` is renameable and cosmetic.
    expect(payload["sub"]).toBe("1234567");
    expect(payload["nam"]).toBe("octocat");
  });

  it("reports a refused authorization as denied, not as a fault", async () => {
    const session = await start("github");
    intercept([{ url: GITHUB_TOKEN_URL, method: "POST", json: { error: "access_denied" } }]);

    const page = await callback("github", session.state);
    expect(page.status).toBe(200);
    expect(await page.text()).toContain("cancelled");
    expect((await poll(session.sessionId, session.verifier)).status).toBe(409);
  });

  it("drops the session when the back channel fails, so the next poll is immediate", async () => {
    const session = await start("github");
    intercept([{ url: GITHUB_TOKEN_URL, method: "POST", status: 500, text: "boom" }]);

    const page = await callback("github", session.state);
    expect(page.status).toBe(502);
    // 410 rather than a five-minute wait for the TTL.
    expect((await poll(session.sessionId, session.verifier)).status).toBe(410);
  });

  it("never puts a token or a code in the page it returns", async () => {
    const session = await start("github");
    intercept([
      { url: GITHUB_TOKEN_URL, method: "POST", json: { access_token: "gho_secret_value" } },
      { url: GITHUB_USER_URL, json: { id: 7, login: "octocat" } },
    ]);
    const html = await (await callback("github", session.state)).text();
    expect(html).not.toContain("gho_secret_value");
    expect(html).not.toContain("the-code");
    expect(html).not.toContain("eyJ2Ijox");
  });
});

describe("generic OAuth2", () => {
  it("presents credentials both ways and reads a numeric subject from a wrapped profile", async () => {
    const session = await start("community");
    const calls = intercept([
      { url: COMMUNITY_TOKEN_URL, method: "POST", json: { access_token: "at_test" } },
      { url: COMMUNITY_USER_URL, json: { user: { id: 42, username: "player" } } },
    ]);

    expect((await callback("community", session.state)).status).toBe(200);

    const tokenCall = calls[0]!;
    // RFC 6749 §2.3.1 prefers Basic; most servers read the body. Sending both is
    // what makes one implementation work against real deployments.
    expect(tokenCall.headers.get("authorization")).toBe(
      `Basic ${btoa("test-community-client:test-community-secret")}`,
    );
    const form = new URLSearchParams(tokenCall.body);
    expect(form.get("grant_type")).toBe("authorization_code");
    expect(form.get("client_secret")).toBe("test-community-secret");
    expect(form.get("redirect_uri")).toBe("https://auth.test/oauth/callback/community");
    expect(session.authorizeUrl.searchParams.get("response_type")).toBe("code");

    const payload = await claim(session);
    expect(payload["prv"]).toBe("community");
    // A number that silently failed to parse would look like "the provider
    // returned no identity", which is a miserable thing to debug.
    expect(payload["sub"]).toBe("42");
    expect(payload["nam"]).toBe("player");
  });

  it("reads access_denied out of an RFC 6749 error body even on a 400", async () => {
    const session = await start("community");
    intercept([
      { url: COMMUNITY_TOKEN_URL, method: "POST", status: 400, json: { error: "access_denied" } },
    ]);

    const page = await callback("community", session.state);
    expect(page.status).toBe(200);
    expect(await page.text()).toContain("cancelled");
  });

  it("fails the flow when the profile carries no usable subject", async () => {
    const session = await start("community");
    intercept([
      { url: COMMUNITY_TOKEN_URL, method: "POST", json: { access_token: "at_test" } },
      { url: COMMUNITY_USER_URL, json: { username: "player" } },
    ]);
    expect((await callback("community", session.state)).status).toBe(502);
  });

  it("refuses a callback whose path names a different provider than the session", async () => {
    const session = await start("community");
    const calls = intercept([]);
    const page = await callback("github", session.state);
    expect(page.status).toBe(400);
    expect(await page.text()).toContain("did not match");
    // The mismatch is caught before any credential is spent.
    expect(calls).toHaveLength(0);
  });
});
