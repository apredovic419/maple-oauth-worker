#!/usr/bin/env node
/**
 * Key material for an operator, printed once and never stored.
 *
 * Two jobs, both of which otherwise invite improvisation with `openssl` and a
 * hex editor:
 *
 *   node scripts/keygen.mjs new        generate a fresh ticket seed + state key
 *   node scripts/keygen.mjs pub <seed> derive the public key a game server pins
 *
 * The Worker itself cannot derive its own public key — Web Crypto will not hand
 * back the public half of an Ed25519 private key — so `pub` exists to produce
 * the value for `TICKET_PUBLIC_SPKI_B64` and for the game server's configuration
 * from a seed you already have. It runs locally, prints to stdout, and writes
 * nothing to disk.
 */
import { createPrivateKey, createPublicKey, randomBytes } from "node:crypto";

const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function usage(code = 0) {
  process.stdout.write(
    [
      "usage:",
      "  node scripts/keygen.mjs new          generate TICKET_SEED_B64 and STATE_KEY_B64",
      "  node scripts/keygen.mjs pub <seed>   derive the public key from a base64 seed",
      "",
    ].join("\n"),
  );
  process.exit(code);
}

/** Ed25519 seed (base64) -> { raw, spki } public key, both base64. */
function publicFromSeed(seedB64) {
  const seed = Buffer.from(seedB64.trim(), "base64");
  if (seed.length !== 32) {
    throw new Error(`seed must decode to exactly 32 bytes, got ${seed.length}`);
  }
  const privateKey = createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
  const spki = createPublicKey(privateKey).export({ format: "der", type: "spki" });
  if (spki.length !== SPKI_ED25519_PREFIX.length + 32) {
    throw new Error("unexpected SPKI length");
  }
  return {
    raw: spki.subarray(SPKI_ED25519_PREFIX.length).toString("base64"),
    spki: spki.toString("base64"),
  };
}

const [command, argument] = process.argv.slice(2);

if (command === "new") {
  const seed = randomBytes(32).toString("base64");
  const stateKey = randomBytes(32).toString("base64");
  const { raw, spki } = publicFromSeed(seed);
  process.stdout.write(
    [
      "# Secrets — set with `wrangler secret put <NAME>`, never commit them.",
      `TICKET_SEED_B64=${seed}`,
      `STATE_KEY_B64=${stateKey}`,
      "",
      "# Var — safe to commit; the Worker refuses to start if it disagrees with the seed.",
      `TICKET_PUBLIC_SPKI_B64=${spki}`,
      "",
      "# The same public key as 32 raw bytes, for verifiers that want it that way.",
      `# raw: ${raw}`,
      "",
    ].join("\n"),
  );
} else if (command === "pub") {
  if (!argument) usage(1);
  const { raw, spki } = publicFromSeed(argument);
  process.stdout.write(`spki: ${spki}\nraw:  ${raw}\n`);
} else {
  usage(command === undefined || command === "--help" || command === "-h" ? 0 : 1);
}
