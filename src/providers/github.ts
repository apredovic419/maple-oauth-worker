/**
 * GitHub OAuth App.
 *
 * GitHub needs its own implementation because it is not textbook: its token
 * endpoint answers `application/x-www-form-urlencoded` unless asked otherwise,
 * and its API rejects any request without a `User-Agent`.
 *
 * Scope is deliberately **empty** — no `user:email`, no `read:user`. The
 * token-bearing `GET /user` still returns `id` and `login`, which is all a
 * ticket needs. Requesting less keeps the consent screen to one line and means
 * no personal data is ever received.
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

export class GithubProvider implements OAuthProvider {
  constructor(private readonly config: ProviderConfig) {}

  get id(): string {
    return this.config.id;
  }

  get displayName(): string {
    return this.config.displayName;
  }

  authorizeUrl(input: AuthorizeInput): URL {
    const url = new URL(this.config.authorizeEndpoint);
    url.searchParams.set("client_id", this.config.clientId);
    url.searchParams.set("redirect_uri", input.redirectUri);
    url.searchParams.set("state", input.state);
    // No `scope` parameter at all — see the module header.
    if (this.config.scope.length > 0) url.searchParams.set("scope", this.config.scope);
    return url;
  }

  async exchange(input: ExchangeInput): Promise<Identity> {
    const form = new URLSearchParams({
      client_id: this.config.clientId,
      client_secret: this.config.clientSecret,
      code: input.code,
      redirect_uri: input.redirectUri,
    });

    const tokenResponse = await request(this.config.tokenEndpoint, {
      method: "POST",
      headers: {
        // Without this GitHub answers form-encoded.
        accept: "application/json",
        "content-type": "application/x-www-form-urlencoded",
        "user-agent": USER_AGENT,
      },
      body: form.toString(),
      signal: input.signal,
    });

    if (!tokenResponse.ok) {
      throw new ProviderError(
        "token_exchange",
        "token endpoint rejected the request",
        tokenResponse.status,
      );
    }

    const token = await readJson(tokenResponse, "token_exchange");
    const error = token["error"];
    if (typeof error === "string") {
      // `access_denied` normally arrives through the redirect query, but GitHub
      // can also surface it here.
      if (error === "access_denied") throw new ProviderError("denied", "user refused");
      throw new ProviderError("token_exchange", "token endpoint returned an error");
    }
    const accessToken = token["access_token"];
    if (typeof accessToken !== "string" || accessToken.length === 0) {
      throw new ProviderError("token_exchange", "no access_token in response");
    }

    const userResponse = await request(this.config.userinfoEndpoint, {
      method: "GET",
      headers: {
        authorization: `Bearer ${accessToken}`,
        accept: "application/vnd.github+json",
        // GitHub rejects API requests without a User-Agent.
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

    const profile = await readJson(userResponse, "userinfo");
    // The numeric id is the stable key; `login` is renameable and must never be
    // used for identity.
    const subject = readSubject(profile[this.config.subjectField]);
    if (!subject) {
      throw new ProviderError("userinfo", `no usable ${this.config.subjectField} in the profile`);
    }
    return { subject, displayName: readDisplayName(profile, this.config.nameField) };
  }
}

async function request(url: string, init: RequestInit): Promise<Response> {
  try {
    return await fetch(url, init);
  } catch (error) {
    const kind = error instanceof Error && error.name === "TimeoutError" ? "timeout" : "transport";
    throw new ProviderError("transport", kind);
  }
}

async function readJson(
  response: Response,
  stage: "token_exchange" | "userinfo",
): Promise<Record<string, unknown>> {
  const text = await readTextLimited(response, MAX_PROVIDER_BODY_BYTES);
  if (text === null) throw new ProviderError(stage, "response body exceeded the limit");
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new ProviderError(stage, "unparsable response body");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new ProviderError(stage, "response body was not a JSON object");
  }
  return parsed as Record<string, unknown>;
}
