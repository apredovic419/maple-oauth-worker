import { beforeAll, describe, expect, it } from "vitest";
import { b64urlDecode, b64urlEncode } from "../../src/crypto/base64url";
import { importStateKey } from "../../src/crypto/keys";
import { openState, sealState } from "../../src/crypto/state";

const RAW_KEY = new Uint8Array(32).fill(7);
const OTHER_KEY = new Uint8Array(32).fill(9);
let key: CryptoKey;
let otherKey: CryptoKey;

beforeAll(async () => {
  key = await importStateKey(RAW_KEY);
  otherKey = await importStateKey(OTHER_KEY);
});

const payload = { sid: "0123456789abcdef".repeat(4), n: "nonce-value", exp: 2000 };

describe("state locator", () => {
  it("round-trips", async () => {
    const state = await sealState(key, payload);
    await expect(openState(key, state, 1000)).resolves.toEqual(payload);
  });

  it("reveals nothing about the session it points at", async () => {
    // The whole reason this is encrypted rather than signed: a provider's logs,
    // the browser history and any referrer all see this string, and a readable
    // session id would hand each of them a cancellation handle.
    const state = await sealState(key, payload);
    expect(state).not.toContain(payload.sid);
    expect(state).not.toContain(payload.n);
    const body = b64urlDecode(state.slice(state.indexOf(".") + 1))!;
    expect(new TextDecoder().decode(body)).not.toContain("sid");
  });

  it("produces a different ciphertext every time", async () => {
    const a = await sealState(key, payload);
    const b = await sealState(key, payload);
    expect(a).not.toBe(b);
  });

  it("refuses a forged or tampered locator", async () => {
    const state = await sealState(key, payload);
    await expect(openState(otherKey, state, 1000)).resolves.toBeNull();

    const prefix = state.slice(0, state.indexOf(".") + 1);
    const bytes = b64urlDecode(state.slice(state.indexOf(".") + 1))!;
    bytes.set([(bytes.at(-1) ?? 0) ^ 0x01], bytes.length - 1);
    await expect(openState(key, `${prefix}${b64urlEncode(bytes)}`, 1000)).resolves.toBeNull();
  });

  it("refuses a wrong or missing version", async () => {
    const state = await sealState(key, payload);
    const body = state.slice(state.indexOf(".") + 1);
    await expect(openState(key, `2.${body}`, 1000)).resolves.toBeNull();
    await expect(openState(key, body, 1000)).resolves.toBeNull();
    await expect(openState(key, "", 1000)).resolves.toBeNull();
    await expect(openState(key, "1.!!!", 1000)).resolves.toBeNull();
  });

  it("refuses an expired locator", async () => {
    const state = await sealState(key, payload);
    await expect(openState(key, state, 1999)).resolves.toEqual(payload);
    await expect(openState(key, state, 2000)).resolves.toBeNull();
  });

  it("refuses an absurdly long input before touching the key", async () => {
    await expect(openState(key, `1.${"A".repeat(4096)}`, 1000)).resolves.toBeNull();
  });
});
