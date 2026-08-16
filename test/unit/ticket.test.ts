import { describe, expect, it } from "vitest";
import vectors from "../fixtures/interop_vectors.json";
import { b64StdDecode, b64urlDecode } from "../../src/crypto/base64url";
import { importTicketSigningKey, importTicketVerifyingKey } from "../../src/crypto/keys";
import {
  mintAcctTicket,
  mintOauthTicket,
  sanitizeDisplayName,
  serializePayload,
  signPayload,
  type TicketPayload,
} from "../../src/crypto/ticket";

const seed = b64StdDecode(vectors.ed25519.seed_b64)!;

async function signingKey(): Promise<CryptoKey> {
  return importTicketSigningKey(seed);
}

describe("ticket interoperability", () => {
  /**
   * The whole point of the fixture: these tickets were produced by the reference
   * implementation in another language. Reproducing them byte-for-byte is what
   * proves the field order, the JSON encoding and the signature input all agree.
   */
  it("reproduces every valid fixture ticket byte-for-byte", async () => {
    const key = await signingKey();
    const valid = vectors.ed25519.vectors.filter((vector) => vector.name !== "bad_sig");
    expect(valid.length).toBeGreaterThan(0);

    for (const vector of valid) {
      const payload = JSON.parse(vector.payload) as TicketPayload;
      expect(new TextDecoder().decode(serializePayload(payload))).toBe(vector.payload);
      await expect(signPayload(key, payload)).resolves.toBe(vector.ticket);
    }
  });

  it("agrees with the fixture's public key", async () => {
    const spki = b64StdDecode(vectors.ed25519.public_spki_b64)!;
    const publicKey = await importTicketVerifyingKey(spki);
    const vector = vectors.ed25519.vectors[0]!;
    const [payloadB64, sigB64] = vector.ticket.split(".") as [string, string];
    const verified = await crypto.subtle.verify(
      { name: "Ed25519" },
      publicKey,
      b64urlDecode(sigB64)!,
      b64urlDecode(payloadB64)!,
    );
    expect(verified).toBe(true);
  });

  it("does not reproduce the deliberately broken vector", async () => {
    const key = await signingKey();
    const badSig = vectors.ed25519.vectors.find((vector) => vector.name === "bad_sig")!;
    const payload = JSON.parse(badSig.payload) as TicketPayload;
    await expect(signPayload(key, payload)).resolves.not.toBe(badSig.ticket);
  });
});

describe("ticket shape", () => {
  it("writes oauth fields in the frozen wire order", async () => {
    const key = await signingKey();
    const { ticket } = await mintOauthTicket({
      key,
      audience: "gameserver",
      provider: "github",
      subject: "1",
      displayName: "n",
      issuedAt: 1000,
      ttlSecs: 60,
    });
    const payload = new TextDecoder().decode(b64urlDecode(ticket.split(".")[0]!)!);
    expect(payload).toMatch(
      /^\{"v":1,"iss":"maple-oauthd","aud":"gameserver","typ":"oauth","prv":"github","sub":"1","nam":"n","jti":"[^"]+","iat":1000,"exp":1060\}$/,
    );
  });

  it("omits the oauth fields from an account ticket", async () => {
    const key = await signingKey();
    const { ticket } = await mintAcctTicket({
      key,
      audience: "gameserver",
      account: "testuser",
      issuedAt: 1000,
      ttlSecs: 60,
    });
    const payload = new TextDecoder().decode(b64urlDecode(ticket.split(".")[0]!)!);
    expect(payload).toMatch(
      /^\{"v":1,"iss":"maple-oauthd","aud":"gameserver","typ":"acct","acc":"testuser","jti":"[^"]+","iat":1000,"exp":1060\}$/,
    );
    expect(payload).not.toContain("null");
  });

  it("refuses a lifetime outside the contract", async () => {
    const key = await signingKey();
    await expect(
      mintAcctTicket({ key, audience: "a", account: "u", issuedAt: 0, ttlSecs: 61 }),
    ).rejects.toThrow();
    await expect(
      mintAcctTicket({ key, audience: "a", account: "u", issuedAt: 0, ttlSecs: 0 }),
    ).rejects.toThrow();
  });

  it("refuses a payload whose type and fields disagree", async () => {
    const key = await signingKey();
    await expect(
      signPayload(key, {
        v: 1,
        iss: "maple-oauthd",
        aud: "gameserver",
        typ: "acct",
        prv: "github",
        sub: "1",
        jti: "j",
        iat: 1,
        exp: 2,
      }),
    ).rejects.toThrow();
  });
});

describe("display-name sanitisation", () => {
  it("keeps ordinary handles, including non-ASCII ones", () => {
    expect(sanitizeDisplayName("octocat")).toBe("octocat");
    expect(sanitizeDisplayName("玩家一號")).toBe("玩家一號");
    expect(sanitizeDisplayName("player 🐙")).toBe("player 🐙");
  });

  it("drops a lone surrogate", () => {
    // The reference implementation's string type cannot hold one, so signing it
    // would produce different bytes in the two languages — for a field that is
    // decoration. Dropping it is the only outcome that keeps the contract.
    expect(sanitizeDisplayName("bad\ud800name")).toBeUndefined();
    expect(sanitizeDisplayName("\udfff")).toBeUndefined();
  });

  it("drops control characters and absurd lengths", () => {
    expect(sanitizeDisplayName("bad\u0000name")).toBeUndefined();
    expect(sanitizeDisplayName("bad\nname")).toBeUndefined();
    expect(sanitizeDisplayName("bad\u007fname")).toBeUndefined();
    expect(sanitizeDisplayName("x".repeat(65))).toBeUndefined();
    expect(sanitizeDisplayName("x".repeat(64))).toBe("x".repeat(64));
  });

  it("treats an empty or missing name as absent", () => {
    expect(sanitizeDisplayName("")).toBeUndefined();
    expect(sanitizeDisplayName(undefined)).toBeUndefined();
    expect(sanitizeDisplayName(null)).toBeUndefined();
  });

  it("keeps a sanitised name out of the ticket entirely", async () => {
    const key = await signingKey();
    const { ticket } = await mintOauthTicket({
      key,
      audience: "gameserver",
      provider: "github",
      subject: "1",
      displayName: "bad\ud800name",
      issuedAt: 1000,
      ttlSecs: 60,
    });
    const payload = new TextDecoder().decode(b64urlDecode(ticket.split(".")[0]!)!);
    expect(payload).not.toContain("nam");
  });
});
