# Interoperability vectors

`interop_vectors.json` is a **copy**, not a generated file.

|         |                                                                             |
| ------- | --------------------------------------------------------------------------- |
| Source  | The `maple-oauthd` reference implementation in the Halcyon project          |
| SHA-256 | `7cb8b7edd34c35a8087f6dacd56c24f133b95f4ab9b1cd50ebea06691c89bb60`          |
| Keys    | Test only. The seed is published here; it must never be used anywhere real. |

The point of these vectors is that they were produced by a _different_
implementation in a _different_ language. `test/unit/ticket.test.ts` reproduces
every valid ticket byte for byte, which is what proves the field order, the JSON
encoding and the signature input all agree across the boundary.

That makes them a tripwire, so treat them accordingly:

- **A failure here is a protocol change.** Do not adjust the fixture to match new
  output. Work out which side changed and why.
- **New vectors must come from an issuer, not from this code.** A vector this
  implementation generated only proves it agrees with itself.
- The `bad_sig` vector is deliberately unreproducible; the tests assert that it
  does _not_ match.

The vectors are ASCII, so they say nothing about how a non-ASCII display name
encodes. That gap is covered from the other direction: `nam` is validated before
signing, and anything the two languages could encode differently — control
characters, unpaired surrogates, absurd lengths — is dropped rather than signed.
See `sanitizeDisplayName` and its tests.
