/**
 * Deny by default: a provider that is not configured is indistinguishable from
 * one that does not exist. The registry only ever hands back something the
 * deployment can actually complete.
 */
import type { AppConfig, ProviderConfig } from "../config";
import { GithubProvider } from "./github";
import { MockProvider } from "./mock";
import { Oauth2Provider } from "./oauth2";
import type { OAuthProvider } from "./provider";

export function buildProvider(config: ProviderConfig): OAuthProvider {
  switch (config.kind) {
    case "github":
      return new GithubProvider(config);
    case "mock":
      return new MockProvider(config);
    case "oauth2":
      return new Oauth2Provider(config);
  }
}

export function resolveProvider(config: AppConfig, id: unknown): OAuthProvider | undefined {
  if (typeof id !== "string" || id.length === 0) return undefined;
  const entry = config.providers.find((provider) => provider.id === id);
  return entry ? buildProvider(entry) : undefined;
}
