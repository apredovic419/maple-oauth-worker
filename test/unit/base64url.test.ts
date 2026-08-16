import { describe, expect, it } from "vitest";
import { b64StdDecode, b64StdEncode, b64urlDecode, b64urlEncode } from "../../src/crypto/base64url";

describe("base64url", () => {
  it("round-trips without padding", () => {
    const bytes = new Uint8Array([0xff, 0x00, 0x41, 0x42]);
    const encoded = b64urlEncode(bytes);
    expect(encoded).not.toContain("=");
    expect(b64urlDecode(encoded)).toEqual(bytes);
  });

  it("rejects padding and characters outside the alphabet", () => {
    expect(b64urlDecode("QUJD=")).toBeNull();
    expect(b64urlDecode("!!!")).toBeNull();
    expect(b64urlDecode("QU+D")).toBeNull();
    expect(b64urlDecode("QU/D")).toBeNull();
  });

  it("rejects a non-canonical encoding whose trailing bits are not zero", () => {
    // "QQ" decodes to 0x41; "QR" decodes to the same byte with stray low bits,
    // which atob would accept silently. Two spellings of one value would let the
    // two sides of an interop boundary disagree about what was signed.
    expect(b64urlDecode("QQ")).toEqual(new Uint8Array([0x41]));
    expect(b64urlDecode("QR")).toBeNull();
  });

  it("rejects an impossible length", () => {
    expect(b64urlDecode("A")).toBeNull();
  });

  it("accepts the empty string", () => {
    expect(b64urlDecode("")).toEqual(new Uint8Array([]));
  });

  it("decodes key material in either spelling", () => {
    const raw = new Uint8Array([0xfb, 0xff, 0xfe]);
    expect(b64StdDecode(b64StdEncode(raw))).toEqual(raw);
    expect(b64StdDecode(b64urlEncode(raw))).toEqual(raw);
    expect(b64StdDecode("  QUJD  ")).toEqual(new Uint8Array([0x41, 0x42, 0x43]));
  });
});
