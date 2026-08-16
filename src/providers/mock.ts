/**
 * A provider that completes the whole flow without leaving the Worker.
 *
 * It accepts one fixed code and returns one fixed identity, so an instance
 * running it will mint a ticket for anyone who can reach the callback. That is
 * why `config.ts` refuses it outside `ENVIRONMENT=development`. It exists so
 * integration tests and local development can walk create → callback → poll with
 * no network and no real OAuth application.
 */
import type { ProviderConfig } from "../config";
import {
  ProviderError,
  type AuthorizeInput,
  type ExchangeInput,
  type Identity,
  type OAuthProvider,
} from "./provider";

export const MOCK_CODE = "mock-code";
export const MOCK_SUBJECT = "mock-subject-1";
export const MOCK_DISPLAY_NAME = "MockUser";

export class MockProvider implements OAuthProvider {
  constructor(private readonly config: ProviderConfig) {}

  get id(): string {
    return this.config.id;
  }

  get displayName(): string {
    return this.config.displayName;
  }

  authorizeUrl(input: AuthorizeInput): URL {
    // Straight back at our own callback — no third party involved.
    const url = new URL(input.redirectUri);
    url.searchParams.set("code", MOCK_CODE);
    url.searchParams.set("state", input.state);
    return url;
  }

  exchange(input: ExchangeInput): Promise<Identity> {
    if (input.code !== MOCK_CODE) {
      return Promise.reject(new ProviderError("bad_code", "authorization code not accepted"));
    }
    return Promise.resolve({ subject: MOCK_SUBJECT, displayName: MOCK_DISPLAY_NAME });
  }
}
