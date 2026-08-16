/**
 * `GET /oauth/providers` — what this deployment can actually complete.
 *
 * A client that ships its provider list as a compiled-in constant can offer a
 * row this instance has no OAuth application for: the player clicks, session
 * creation answers 400, and they read "cannot reach the login service" — the
 * client promising something the server cannot do. This endpoint is the
 * authoritative answer, so a login screen renders exactly what will work.
 *
 * Unauthenticated and unrated on purpose: it is a constant-size projection of
 * configuration that a login screen shows to everyone anyway, it mutates
 * nothing, and it releases no key material. An empty list is a legitimate
 * answer — an instance with no provider enabled — and says so rather than
 * 404-ing, because "no providers" and "no such endpoint" must not look the same
 * to a client deciding whether to draw the entry at all.
 */
import type { App } from "./types";

export function registerProvidersRoute(app: App): void {
  app.get("/oauth/providers", (c) => {
    const providers = c.get("config").providers.map((provider) => ({
      id: provider.id,
      display_name: provider.displayName,
    }));
    return c.json({ providers }, 200, { "cache-control": "no-store" });
  });
}
