/**
 * Worker entrypoint.
 *
 * `maple-oauthd-worker` is an OAuth confidential client and short-lived
 * login-ticket issuer. It completes authorization-code flows without exposing
 * provider client secrets to a game client, then converts the authenticated
 * provider identity into a 60-second Ed25519-signed ticket.
 *
 * It deliberately does not connect to a game database. Resolving or creating an
 * account remains the game server's responsibility.
 */
import { createApp } from "./app";
import type { AppEnv } from "./env";

export { OAuthSession } from "./durable-objects/oauth-session";

const app = createApp();

export default {
  fetch(request: Request, env: AppEnv, ctx: ExecutionContext): Response | Promise<Response> {
    return app.fetch(request, env, ctx);
  },
} satisfies ExportedHandler<AppEnv>;
