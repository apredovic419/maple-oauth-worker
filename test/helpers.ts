import { env } from "cloudflare:workers";
import { createApp } from "../src/app";
import type { OAuthSession } from "../src/durable-objects/oauth-session";
import type { AppEnv } from "../src/env";

/**
 * The session namespace as the Worker sees it: parameterised with the class, so
 * a test that calls an RPC method gets the same type checking the routes do.
 */
export function sessions(): DurableObjectNamespace<OAuthSession> {
  return (env as unknown as AppEnv).OAUTH_SESSIONS;
}

/**
 * Drive the router with a modified environment.
 *
 * Configuration is memoised per environment *object*, so handing the app a fresh
 * object with one var changed is enough to exercise a different deployment shape
 * — no second Worker, no second wrangler config, and the real Durable Object
 * binding throughout.
 */
export function envWith(overrides: Record<string, unknown>): AppEnv {
  return Object.assign({}, env as unknown as AppEnv, overrides);
}

const app = createApp();

export function fetchWith(
  request: Request,
  environment: AppEnv = env as unknown as AppEnv,
): Promise<Response> {
  return Promise.resolve(
    app.fetch(request, environment, {
      waitUntil: () => undefined,
      passThroughOnException: () => undefined,
      props: {},
    }),
  );
}

export function jsonRequest(path: string, body: unknown, init: RequestInit = {}): Request {
  const headers = new Headers(init.headers);
  headers.set("content-type", "application/json");
  return new Request(`https://auth.test${path}`, {
    ...init,
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });
}

export function get(path: string, init: RequestInit = {}): Request {
  return new Request(`https://auth.test${path}`, { method: "GET", ...init });
}

/** PKCE S256 pair, generated the way a game client generates it. */
export async function pkce(): Promise<{ verifier: string; challenge: string }> {
  const secret = crypto.getRandomValues(new Uint8Array(32));
  const verifier = b64url(secret);
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return { verifier, challenge: b64url(new Uint8Array(digest)) };
}

export function b64url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export interface StartedSession {
  sessionId: string;
  authorizeUrl: string;
  verifier: string;
}

/** Start an authorization against the in-Worker mock provider. */
export async function startMockSession(environment?: AppEnv): Promise<StartedSession> {
  const { verifier, challenge } = await pkce();
  const response = await fetchWith(
    jsonRequest("/oauth/session", { provider: "mock", challenge, client_kind: "native" }),
    environment,
  );
  if (response.status !== 200) throw new Error(`session start failed: ${response.status}`);
  const body = await response.json<{ session_id: string; authorize_url: string }>();
  return { sessionId: body.session_id, authorizeUrl: body.authorize_url, verifier };
}

export function poll(sessionId: string, verifier: string, environment?: AppEnv): Promise<Response> {
  return fetchWith(jsonRequest("/oauth/ticket", { session_id: sessionId, verifier }), environment);
}

export interface OutboundCall {
  url: string;
  method: string;
  headers: Headers;
  body: string;
}

export interface OutboundRoute {
  url: string;
  method?: string;
  status?: number;
  json?: unknown;
  text?: string;
}

/**
 * Intercept the provider back channel.
 *
 * The Worker under test runs in this isolate, so replacing the global `fetch` is
 * enough to stand in for a provider — and it keeps the whole exchange
 * inspectable, which is what the tests about credential presentation need.
 */
export function stubOutbound(routes: OutboundRoute[]): {
  calls: OutboundCall[];
  restore: () => void;
} {
  const calls: OutboundCall[] = [];
  const real = globalThis.fetch;

  const stub = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const request = new Request(input, init);
    // Decoded from bytes rather than `.text()`: the runtime warns loudly about
    // reading a form-encoded body as text, and the assertions want the raw form.
    const body =
      request.method === "GET" ? "" : new TextDecoder().decode(await request.arrayBuffer());
    const url = new URL(request.url);
    const target = `${url.origin}${url.pathname}`;
    calls.push({ url: target, method: request.method, headers: request.headers, body });

    const route = routes.find(
      (candidate) =>
        candidate.url === target && (candidate.method ?? "GET").toUpperCase() === request.method,
    );
    if (!route) {
      throw new Error(`unexpected outbound request: ${request.method} ${target}`);
    }
    if (route.text !== undefined) {
      return new Response(route.text, { status: route.status ?? 200 });
    }
    return new Response(JSON.stringify(route.json ?? {}), {
      status: route.status ?? 200,
      headers: { "content-type": "application/json" },
    });
  };

  globalThis.fetch = stub;
  return {
    calls,
    restore: () => {
      globalThis.fetch = real;
    },
  };
}
