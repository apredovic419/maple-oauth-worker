// Secrets never appear in `wrangler.jsonc`, so `wrangler types` cannot know
// about them. These are the ones the test environment sets in `vitest.config.ts`
// and the fixtures read back. Vars already covered by the generated `Env` are
// deliberately absent: redeclaring them with a wider type would conflict.
declare namespace Cloudflare {
  interface Env {
    TICKET_SEED_B64: string;
    STATE_KEY_B64: string;
    WEB_JWT_HS256_SECRET: string;
    GITHUB_CLIENT_SECRET: string;
    COMMUNITY_CLIENT_SECRET: string;
  }
}

// `exports.default` is how a test reaches the deployed entrypoint rather than
// the router directly. The runtime declares the binding but not its shape.
declare namespace Cloudflare {
  interface Exports {
    default: { fetch: (request: Request) => Promise<Response> };
  }
}
