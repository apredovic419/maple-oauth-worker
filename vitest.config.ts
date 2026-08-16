import { cloudflareTest } from "@cloudflare/vitest-pool-workers";
import { defineConfig } from "vitest/config";

/**
 * Tests run inside workerd, against the real `wrangler.jsonc` bindings, so a
 * Durable Object in a test is the same Durable Object that ships.
 *
 * The vars below are the *test* deployment. They are deliberately written the
 * way an operator would set them from the dashboard — JSON inside a string — so
 * the coercion path that a Git-connected deployment actually uses is the one
 * under test, not a tidier one that only exists here.
 *
 * TEST KEYS ONLY. The seed is the published interop fixture seed.
 */
const PROVIDERS = JSON.stringify({
  github: {
    kind: "github",
    display_name: "GitHub",
    client_id: "test-github-client",
    authorize_endpoint: "https://github.test/login/oauth/authorize",
    token_endpoint: "https://github.test/login/oauth/access_token",
    userinfo_endpoint: "https://api.github.test/user",
  },
  community: {
    kind: "oauth2",
    display_name: "Community",
    client_id: "test-community-client",
    authorize_endpoint: "https://connect.test/oauth2/authorize",
    token_endpoint: "https://connect.test/oauth2/token",
    userinfo_endpoint: "https://connect.test/api/user",
    subject_field: "id",
    name_field: "username",
  },
  mock: { kind: "mock", display_name: "Mock" },
});

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc" },
      miniflare: {
        bindings: {
          ENVIRONMENT: "development",
          PUBLIC_BASE_URL: "https://auth.test",
          TICKET_AUDIENCE: "gameserver",
          TICKET_TTL_SECS: 60,
          SESSION_TTL_SECS: 300,
          PROVIDER_DEADLINE_SECS: 20,
          PROVIDER_TIMEOUT_SECS: 15,
          POLL_INTERVAL_MS: 1500,
          MAX_BODY_BYTES: 16384,
          ALLOWED_ORIGINS: '["https://play.example"]',
          PROVIDERS,
          WEB_JWT_ISSUER: "web-backend",
          TICKET_SEED_B64: "L9MPLNqsHLPl8s14tFMlNeKLXBZbsD5xfYS8fO+IHcQ=",
          TICKET_PUBLIC_SPKI_B64: "MCowBQYDK2VwAyEAsRPSqlI1sckys3R3LToc97UgMsYaX/KzwVSSqzuksQo=",
          STATE_KEY_B64: "Ci1S/Hrd/B31+jlv4h3gCZbQ9o9Y6lPowi+jywJjoxM=",
          WEB_JWT_HS256_SECRET: "IVHSGeEBioKPUcRpngwTgpXFuBM73GhFNZmDUIgsKyQ=",
          GITHUB_CLIENT_SECRET: "test-github-secret",
          COMMUNITY_CLIENT_SECRET: "test-community-secret",
        },
      },
    }),
  ],
});
