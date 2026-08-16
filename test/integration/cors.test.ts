import { describe, expect, it } from "vitest";
import { envWith, fetchWith, get, jsonRequest } from "../helpers";

const ALLOWED = "https://play.example";

function preflight(path: string, origin: string): Request {
  return new Request(`https://auth.test${path}`, {
    method: "OPTIONS",
    headers: { origin, "access-control-request-method": "POST" },
  });
}

describe("CORS", () => {
  it("reflects an origin that is on the list", async () => {
    const response = await fetchWith(preflight("/oauth/session", ALLOWED));
    expect(response.status).toBe(204);
    expect(response.headers.get("access-control-allow-origin")).toBe(ALLOWED);
    expect(response.headers.get("access-control-allow-methods")).toContain("POST");
    expect(response.headers.get("access-control-allow-headers")).toBe("content-type");
    expect(response.headers.get("access-control-max-age")).toBe("600");
  });

  it("grants nothing to an origin that merely looks like one on the list", async () => {
    // Prefix and suffix matching is how `play.example.evil` gets read as
    // `play.example`; the comparison is exact for exactly this reason.
    for (const origin of [
      "https://play.example.evil",
      "https://evil.play.example",
      "http://play.example",
      "https://play.example:8443",
    ]) {
      const response = await fetchWith(preflight("/oauth/session", origin));
      expect(response.headers.get("access-control-allow-origin"), origin).toBeNull();
    }
  });

  it("marks every response as varying by origin", async () => {
    // Without this a cache could serve one origin's answer to another.
    for (const request of [
      get("/oauth/providers"),
      get("/nope"),
      jsonRequest("/oauth/ticket", { session_id: "x", verifier: "y" }),
    ]) {
      const response = await fetchWith(request);
      expect(response.headers.get("vary")).toContain("Origin");
    }
  });

  it("carries the grant on real responses, not only preflights", async () => {
    const response = await fetchWith(get("/oauth/providers", { headers: { origin: ALLOWED } }));
    expect(response.headers.get("access-control-allow-origin")).toBe(ALLOWED);
  });

  it("grants nothing when no origin is offered", async () => {
    // The native client's case: no Origin header, so nothing to grant.
    const response = await fetchWith(get("/oauth/providers"));
    expect(response.headers.get("access-control-allow-origin")).toBeNull();
  });

  it("grants nothing when the allow-list is empty", async () => {
    const response = await fetchWith(
      get("/oauth/providers", { headers: { origin: ALLOWED } }),
      envWith({ ALLOWED_ORIGINS: "[]" }),
    );
    expect(response.headers.get("access-control-allow-origin")).toBeNull();
  });

  it("offers no preflight on the callback, which is a navigation target", async () => {
    const response = await fetchWith(preflight("/oauth/callback/mock", ALLOWED));
    expect(response.status).toBe(404);
  });
});
