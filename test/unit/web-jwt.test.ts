import { beforeAll, describe, expect, it } from "vitest";
import { b64StdDecode, b64urlEncode } from "../../src/crypto/base64url";
import { importWebJwtKey } from "../../src/crypto/keys";
import { verifyWebJwt } from "../../src/crypto/web-jwt";

const SECRET_B64 = "IVHSGeEBioKPUcRpngwTgpXFuBM73GhFNZmDUIgsKyQ=";
const ISSUER = "web-backend";
let key: CryptoKey;

beforeAll(async () => {
  key = await importWebJwtKey(b64StdDecode(SECRET_B64)!);
});

/** Build a JWT with the real HMAC so negative cases can vary one field at a time. */
async function make(header: string, claims: string, signingKey: CryptoKey = key): Promise<string> {
  const encoder = new TextEncoder();
  const input = `${b64urlEncode(encoder.encode(header))}.${b64urlEncode(encoder.encode(claims))}`;
  const signature = await crypto.subtle.sign("HMAC", signingKey, encoder.encode(input));
  return `${input}.${b64urlEncode(signature)}`;
}

function verify(jwt: string, nowUnix = 50): ReturnType<typeof verifyWebJwt> {
  return verifyWebJwt({ jwt, key, issuer: ISSUER, nowUnix });
}

describe("web JWT", () => {
  it("accepts a well-formed token", async () => {
    const jwt = await make(
      '{"alg":"HS256","typ":"JWT"}',
      '{"iss":"web-backend","aud":"maple-oauthd","sub":"testuser","iat":1,"exp":100}',
    );
    await expect(verify(jwt)).resolves.toEqual({ ok: true, subject: "testuser" });
  });

  it("rejects alg none and an algorithm swap", async () => {
    // All of these are correctly HMAC-signed; only the header `alg` differs. The
    // algorithm is never taken from the header, so every one must fail.
    for (const alg of ["none", "RS256", "HS384", "hs256"]) {
      const jwt = await make(
        `{"alg":"${alg}","typ":"JWT"}`,
        '{"iss":"web-backend","aud":"maple-oauthd","sub":"u","exp":100}',
      );
      await expect(verify(jwt)).resolves.toEqual({ ok: false, reason: "unsupported_alg" });
    }
  });

  it("rejects a foreign secret", async () => {
    const other = await importWebJwtKey(new Uint8Array(32).fill(1));
    const jwt = await make(
      '{"alg":"HS256"}',
      '{"iss":"web-backend","aud":"maple-oauthd","sub":"u","exp":100}',
      other,
    );
    await expect(verify(jwt)).resolves.toEqual({ ok: false, reason: "bad_signature" });
  });

  it("treats the expiry boundary as expired", async () => {
    const jwt = await make(
      '{"alg":"HS256"}',
      '{"iss":"web-backend","aud":"maple-oauthd","sub":"u","exp":100}',
    );
    await expect(verify(jwt, 99)).resolves.toEqual({ ok: true, subject: "u" });
    await expect(verify(jwt, 100)).resolves.toEqual({ ok: false, reason: "expired" });
  });

  it("rejects a wrong issuer, wrong audience and missing claims", async () => {
    const cases: Array<[string, string]> = [
      ['{"iss":"someone-else","aud":"maple-oauthd","sub":"u","exp":100}', "wrong_issuer"],
      ['{"iss":"web-backend","aud":"other","sub":"u","exp":100}', "wrong_audience"],
      ['{"iss":"web-backend","aud":"maple-oauthd","exp":100}', "missing_claim"],
      ['{"iss":"web-backend","aud":"maple-oauthd","sub":"u"}', "missing_claim"],
      ['{"iss":"web-backend","aud":"maple-oauthd","sub":"","exp":100}', "missing_claim"],
    ];
    for (const [claims, reason] of cases) {
      const jwt = await make('{"alg":"HS256"}', claims);
      await expect(verify(jwt, 1)).resolves.toEqual({ ok: false, reason });
    }
  });

  it("rejects structural garbage", async () => {
    for (const jwt of ["", "a.b", "a.b.c.d", "a.b.c", ".b.c", "x".repeat(9000)]) {
      const result = await verify(jwt, 1);
      expect(result.ok).toBe(false);
    }
  });

  it("refuses a secret shorter than the floor", () => {
    // Thrown synchronously: whoever holds this key can mint a login for any
    // account, so the length floor is a startup failure, not a runtime one.
    expect(() => importWebJwtKey(new Uint8Array(31))).toThrow();
  });
});
