/**
 * A textbook RFC 6749 authorization-code provider, entirely config-driven.
 *
 * Everything that *is* textbook should be a config block rather than another
 * near-duplicate implementation: this type takes the three endpoints, an
 * optional scope, and the two identity field names.
 *
 * Three deliberate accommodations, all of which look like quirks and are in fact
 * the reason real deployments work:
 *
 *  1. **Credentials go both ways by default.** RFC 6749 §2.3.1 prefers HTTP
 *     Basic; most servers in the wild read the form body. Sending both is
 *     accepted far more widely than either, so `basic_and_body` is the default
 *     and narrowing it is a per-provider decision.
 *  2. **The subject may be a JSON number or a string.** Ids come back both ways,
 *     and a number silently failing to parse looks like "the provider returned
 *     no identity", which is a miserable thing to debug.
 *  3. **A wrapped profile is unwrapped one level.** Some servers answer
 *     `{"user": {...}}`, and that difference is invisible from configuration.
 */
import type { ProviderConfig } from "../config";
import { readTextLimited } from "../http/body";
import {
  MAX_PROVIDER_BODY_BYTES,
  ProviderError,
  USER_AGENT,
  readDisplayName,
  readSubject,
  type AuthorizeInput,
  type ExchangeInput,
  type Identity,
  type OAuthProvider,
} from "./provider";

export class Oauth2Provider implements OAuthProvider {
  constructor(private readonly config: ProviderConfig) {}

  get id(): string {
    return this.config.id;
  }

  get displayName(): string {
    return this.config.displayName;
  }

  authorizeUrl(input: AuthorizeInput): URL {
    const url = new URL(this.config.authorizeEndpoint);
    // Mandatory in RFC 6749 §4.1.1; a provider that silently defaults to
    // something else fails at the callback instead of here.
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", this.config.clientId);
    url.searchParams.set("redirect_uri", input.redirectUri);
    url.searchParams.set("state", input.state);
    if (this.config.scope.length > 0) url.searchParams.set("scope", this.config.scope);
    return url;
  }

  async exchange(input: ExchangeInput): Promise<Identity> {
    const form = new URLSearchParams({
      grant_type: "authorization_code",
      code: input.code,
      redirect_uri: input.redirectUri,
      client_id: this.config.clientId,
    });
    if (this.config.clientAuth !== "basic") {
      form.set("client_secret", this.config.clientSecret);
    }

    const headers: Record<string, string> = {
      accept: "application/json",
      "content-type": "application/x-www-form-urlencoded",
      "user-agent": USER_AGENT,
    };
    if (this.config.clientAuth !== "body") {
      headers["authorization"] = `Basic ${basicCredentials(
        this.config.clientId,
        this.config.clientSecret,
      )}`;
    }

    const tokenResponse = await request(this.config.tokenEndpoint, {
      method: "POST",
      headers,
      body: form.toString(),
      signal: input.signal,
    });

    const body = await readTextLimited(tokenResponse, MAX_PROVIDER_BODY_BYTES);
    if (body === null) {
      throw new ProviderError("token_exchange", "response body exceeded the limit");
    }
    let token: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(body);
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new Error();
      token = parsed as Record<string, unknown>;
    } catch {
      throw new ProviderError("token_exchange", "unparsable token body", tokenResponse.status);
    }

    // Parse before checking the status: RFC 6749 §5.2 puts the machine-readable
    // reason in a 400 body, and `access_denied` there is a player's decision,
    // not a fault worth logging as one.
    const error = token["error"];
    if (typeof error === "string") {
      if (error === "access_denied") throw new ProviderError("denied", "user refused");
      throw new ProviderError(
        "token_exchange",
        "token endpoint returned an error",
        tokenResponse.status,
      );
    }
    if (!tokenResponse.ok) {
      throw new ProviderError(
        "token_exchange",
        "token endpoint rejected the request",
        tokenResponse.status,
      );
    }
    const accessToken = token["access_token"];
    if (typeof accessToken !== "string" || accessToken.length === 0) {
      throw new ProviderError("token_exchange", "no access_token in response");
    }

    const userResponse = await request(this.config.userinfoEndpoint, {
      method: "GET",
      headers: {
        authorization: `Bearer ${accessToken}`,
        accept: "application/json",
        "user-agent": USER_AGENT,
      },
      signal: input.signal,
    });
    if (!userResponse.ok) {
      throw new ProviderError(
        "userinfo",
        "userinfo endpoint rejected the request",
        userResponse.status,
      );
    }
    const profileText = await readTextLimited(userResponse, MAX_PROVIDER_BODY_BYTES);
    if (profileText === null)
      throw new ProviderError("userinfo", "response body exceeded the limit");

    let profile: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(profileText);
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new Error();
      profile = parsed as Record<string, unknown>;
    } catch {
      throw new ProviderError("userinfo", "unparsable user body");
    }

    const nested = profile["user"];
    const source =
      typeof nested === "object" && nested !== null && !Array.isArray(nested)
        ? (nested as Record<string, unknown>)
        : profile;

    const subject = readSubject(source[this.config.subjectField]);
    if (!subject) {
      throw new ProviderError("userinfo", `no usable ${this.config.subjectField} in the user body`);
    }
    return { subject, displayName: readDisplayName(source, this.config.nameField) };
  }
}

function basicCredentials(clientId: string, clientSecret: string): string {
  const raw = new TextEncoder().encode(`${clientId}:${clientSecret}`);
  let binary = "";
  for (const byte of raw) binary += String.fromCharCode(byte);
  return btoa(binary);
}

async function request(url: string, init: RequestInit): Promise<Response> {
  try {
    return await fetch(url, init);
  } catch (error) {
    const kind = error instanceof Error && error.name === "TimeoutError" ? "timeout" : "transport";
    throw new ProviderError("transport", kind);
  }
}
