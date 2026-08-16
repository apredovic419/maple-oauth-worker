import { describe, expect, it } from "vitest";
import { findProvider, loadConfig, redirectUri, resolveBaseUrl } from "../../src/config";
import type { AppEnv } from "../../src/env";

const SEED = "L9MPLNqsHLPl8s14tFMlNeKLXBZbsD5xfYS8fO+IHcQ=";
const STATE_KEY = "Ci1S/Hrd/B31+jlv4h3gCZbQ9o9Y6lPowi+jywJjoxM=";

/** Configuration reads only vars and secrets, so a plain object is a whole env here. */
function envOf(vars: Record<string, unknown>): AppEnv {
  return { TICKET_SEED_B64: SEED, STATE_KEY_B64: STATE_KEY, ...vars } as unknown as AppEnv;
}

function expectInvalid(vars: Record<string, unknown>, code: string): void {
  const result = loadConfig(envOf(vars));
  expect(result.ok, `expected ${code}`).toBe(false);
  if (!result.ok) expect(result.error.code).toBe(code);
}

describe("configuration", () => {
  it("is valid with nothing but key material, and denies everything", () => {
    const result = loadConfig(envOf({}));
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.config.providers).toEqual([]);
    expect(result.config.webJwt).toBeNull();
    expect(result.config.ticketAudience).toBe("gameserver");
    expect(result.config.ticketTtlSecs).toBe(60);
    expect(result.config.sessionTtlSecs).toBe(300);
    expect(result.config.allowedOrigins.size).toBe(0);
  });

  it("fails closed without key material", () => {
    const missingSeed = loadConfig({ STATE_KEY_B64: STATE_KEY } as unknown as AppEnv);
    expect(missingSeed.ok).toBe(false);
    if (!missingSeed.ok) expect(missingSeed.error.code).toBe("missing_secret");

    const missingState = loadConfig({ TICKET_SEED_B64: SEED } as unknown as AppEnv);
    expect(missingState.ok).toBe(false);
    if (!missingState.ok) expect(missingState.error.code).toBe("missing_secret");
  });

  it("says what a binding actually is, not just that it is missing", () => {
    // "absent" and "present but the wrong kind of binding" need opposite fixes.
    const absent = loadConfig({ STATE_KEY_B64: STATE_KEY } as unknown as AppEnv);
    expect(absent.ok).toBe(false);
    if (!absent.ok) expect(absent.error.message).toContain("TICKET_SEED_B64 is not set");

    const empty = loadConfig(envOf({ TICKET_SEED_B64: "   " }));
    expect(empty.ok).toBe(false);
    if (!empty.ok) expect(empty.error.message).toContain("set to an empty value");

    // A Secrets Store binding hands back an object with an async `get()`, which
    // would otherwise read exactly like a value that was never added.
    const fromStore = loadConfig(envOf({ TICKET_SEED_B64: { get: () => Promise.resolve(SEED) } }));
    expect(fromStore.ok).toBe(false);
    if (!fromStore.ok) expect(fromStore.error.message).toContain("Secrets Store");
  });

  it("rejects key material of the wrong length", () => {
    expectInvalid({ TICKET_SEED_B64: "QUJD" }, "bad_secret");
    expectInvalid({ STATE_KEY_B64: "QUJD" }, "bad_secret");
  });

  /**
   * The path a Git-connected deployment actually takes: everything set from the
   * dashboard arrives as text, including values declared as numbers or objects.
   */
  it("accepts vars as JSON values or as JSON inside a string", () => {
    const asText = loadConfig(
      envOf({
        TICKET_TTL_SECS: "30",
        ALLOWED_ORIGINS: '["https://play.example"]',
        PROVIDERS: '{"mock":{"kind":"mock"}}',
        ENVIRONMENT: "development",
      }),
    );
    const asJson = loadConfig(
      envOf({
        TICKET_TTL_SECS: 30,
        ALLOWED_ORIGINS: ["https://play.example"],
        PROVIDERS: { mock: { kind: "mock" } },
        ENVIRONMENT: "development",
      }),
    );
    expect(asText.ok && asJson.ok).toBe(true);
    if (!asText.ok || !asJson.ok) return;
    expect(asText.config.ticketTtlSecs).toBe(30);
    expect(asJson.config.ticketTtlSecs).toBe(30);
    expect([...asText.config.allowedOrigins]).toEqual(["https://play.example"]);
    expect(asText.config.providers.map((p) => p.id)).toEqual(["mock"]);
  });

  it("caps the ticket lifetime at the contract ceiling", () => {
    expectInvalid({ TICKET_TTL_SECS: 3600 }, "bad_ticket_ttl");
    expectInvalid({ TICKET_TTL_SECS: 0 }, "bad_ticket_ttl");
    expectInvalid({ TICKET_TTL_SECS: "sixty" }, "bad_number");
  });

  it("refuses a wildcard or non-origin in the CORS allow-list", () => {
    // A wildcard would silently undo the exact-match policy, and an entry with a
    // path can never match an Origin header — both are mistakes worth naming.
    expectInvalid({ ALLOWED_ORIGINS: '["*"]' }, "wildcard_origin");
    expectInvalid({ ALLOWED_ORIGINS: '["https://*.example"]' }, "wildcard_origin");
    expectInvalid({ ALLOWED_ORIGINS: '["https://play.example/app"]' }, "bad_allowed_origins");
    expectInvalid({ ALLOWED_ORIGINS: '"not-an-array"' }, "bad_allowed_origins");
    expectInvalid({ ALLOWED_ORIGINS: "{not json" }, "bad_json");
  });

  it("keeps providers in configuration order", () => {
    const result = loadConfig(
      envOf({
        ENVIRONMENT: "development",
        PROVIDERS: JSON.stringify({
          github: { kind: "github", client_id: "a" },
          community: {
            kind: "oauth2",
            client_id: "b",
            authorize_endpoint: "https://c.test/a",
            token_endpoint: "https://c.test/t",
            userinfo_endpoint: "https://c.test/u",
          },
          mock: { kind: "mock" },
        }),
        GITHUB_CLIENT_SECRET: "s",
        COMMUNITY_CLIENT_SECRET: "s",
      }),
    );
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.config.providers.map((p) => p.id)).toEqual(["github", "community", "mock"]);
    expect(result.config.providers[0]!.displayName).toBe("GitHub");
    // GitHub's endpoints are defaulted, so enabling it takes two lines.
    expect(result.config.providers[0]!.authorizeEndpoint).toContain("github.com");
    expect(findProvider(result.config, "community")?.clientAuth).toBe("basic_and_body");
  });

  it("refuses an enabled provider whose secret is not set", () => {
    expectInvalid(
      { PROVIDERS: '{"github":{"kind":"github","client_id":"a"}}' },
      "missing_provider_secret",
    );
  });

  it("skips a provider that is explicitly disabled", () => {
    const result = loadConfig(
      envOf({ PROVIDERS: '{"github":{"kind":"github","client_id":"a","enabled":false}}' }),
    );
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.config.providers).toEqual([]);
  });

  it("refuses the mock provider outside development", () => {
    expectInvalid(
      { ENVIRONMENT: "production", PROVIDERS: '{"mock":{"kind":"mock"}}' },
      "mock_provider_outside_development",
    );
  });

  it("reads a provider secret from a custom binding name", () => {
    const result = loadConfig(
      envOf({
        PROVIDERS:
          '{"github":{"kind":"github","client_id":"a","secret_binding":"ALTERNATE_SECRET"}}',
        ALTERNATE_SECRET: "s",
      }),
    );
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.config.providers[0]!.clientSecret).toBe("s");
  });

  it("requires an issuer when the web JWT secret is set, and a long enough secret", () => {
    expectInvalid(
      { WEB_JWT_HS256_SECRET: "IVHSGeEBioKPUcRpngwTgpXFuBM73GhFNZmDUIgsKyQ=" },
      "no_web_jwt_issuer",
    );
    expectInvalid(
      { WEB_JWT_HS256_SECRET: "QUJD", WEB_JWT_ISSUER: "web" },
      "web_jwt_secret_too_short",
    );
  });

  it("requires the provider deadline to outlast the provider timeout", () => {
    expectInvalid(
      { PROVIDER_TIMEOUT_SECS: 20, PROVIDER_DEADLINE_SECS: 20 },
      "bad_provider_deadline",
    );
  });

  it("rejects a public base URL that is not a bare origin", () => {
    expectInvalid({ PUBLIC_BASE_URL: "auth.example.org" }, "bad_public_base_url");
    expectInvalid({ PUBLIC_BASE_URL: "https://auth.example.org/oauth" }, "bad_public_base_url");
  });

  it("builds one exact redirect URI, configured or derived", () => {
    const configured = loadConfig(envOf({ PUBLIC_BASE_URL: "https://auth.example.org/" }));
    expect(configured.ok).toBe(true);
    if (!configured.ok) return;
    const request = new Request("https://worker.example.workers.dev/oauth/session");
    expect(redirectUri(configured.config, request, "github")).toBe(
      "https://auth.example.org/oauth/callback/github",
    );

    const derived = loadConfig(envOf({}));
    expect(derived.ok).toBe(true);
    if (!derived.ok) return;
    expect(resolveBaseUrl(derived.config, request)).toBe("https://worker.example.workers.dev");
  });

  it("memoises per environment object", () => {
    const env = envOf({});
    expect(loadConfig(env)).toBe(loadConfig(env));
  });
});
