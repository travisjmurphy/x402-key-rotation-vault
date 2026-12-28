# x402-key-rotation-vault

Zero-dependency, runtime-portable **zero-downtime key rotation vault** for x402 receipts (Ed25519) and webhooks (HMAC-SHA256), plus an offline CLI.

- No runtime dependencies. No `node:*` imports in `src/` or `built/`.
- Uses only Web Crypto (`crypto.subtle`, `crypto.getRandomValues`) and standard JS APIs, so the core runs the same on Cloudflare Workers, Node 24+, Bun and Deno.
- Never exports private Ed25519 material or HMAC secrets. MIT licensed, Copyright (c) 2026 LOUDTZU.

## Why an agent buyer cares

Agents that sell paid x402 endpoints sign receipts and webhooks. Rotating those keys without breaking in-flight verification avoids failed receipt checks, disputes and lost revenue. This library keeps the previous key verifiable for a grace window after rotation, supports instant revocation, and exports a public keyset that buyers can use to verify receipts offline.

## Install / build

```bash
npm run build   # compiles src/ to built/ (ESM + .d.ts)
npm test        # build + node --test
```

## Library usage

```ts
import { createKeyRotationVault, verifyEnvelopeWithPublicKeyset } from "x402-key-rotation-vault";

const vault = createKeyRotationVault({ defaultGracePeriodSec: 86400 });

await vault.rotateKey({ alg: "Ed25519", kid: "receipt-v1" });
const receipt = await vault.signEnvelope({ receiptId: "r1", amountAtomic: "10000" }, { alg: "Ed25519" });

// Zero-downtime rotation: receipt-v1 becomes VERIFY_ONLY, receipt-v2 becomes ACTIVE.
await vault.rotateKey({ alg: "Ed25519", kid: "receipt-v2" });
await vault.verifyEnvelope(receipt); // still valid during the grace window

await vault.revokeKey("receipt-v1", "scheduled retirement");

const keyset = vault.exportPublicKeyset(); // public Ed25519 keys + HS256 metadata only
const check = await verifyEnvelopeWithPublicKeyset(receipt, keyset);
```

### API

- `canonicalJsonStringify(value)`: sorted-key canonical JSON; rejects `undefined`, non-finite numbers, bigint, functions and non-plain objects.
- `base64UrlEncode(bytes)` / `base64UrlDecode(str)`: portable, no `Buffer`; decode returns `null` on invalid input.
- `timingSafeEqualBytes(a, b)`: constant-time comparison.
- `generateEd25519KeyMaterial()`: `{ keyPair, publicJwk }` where `publicJwk` is strictly `{ kty: "OKP", crv: "Ed25519", x }`.
- `generateHmacSecretKey()`: non-extractable HMAC-SHA256 key from 32 random bytes.
- `importEd25519PublicJwk(jwk)`: imports a public key; rejects JWKs that carry `d`.
- `createKeyRotationVault({ now?, defaultGracePeriodSec?, defaultTtlSec? })`
  - `rotateKey({ alg, kid?, notBefore?, expiresAt?, gracePeriodSec?, secretBytes?, keyPair? })`: new key becomes `ACTIVE`; the previous `ACTIVE` key of the same alg becomes `VERIFY_ONLY` with `verifyUntil = rotationTime + its gracePeriodSec`. Returns public metadata only.
  - `retireKey(kid)`, `revokeKey(kid, reason)`, `listKeys(filter?)` (frozen public metadata).
  - `signEnvelope(payload, { alg?, kid?, now? })`: signs canonical JSON of `{ kid, alg, iat, payload }` with the `ACTIVE` key; returns `{ kid, alg, iat, payload, sig }`. If both algs have an `ACTIVE` key, pass `alg`.
  - `verifyEnvelope(envelope, { now?, expectedAlg?, clockSkewSec? })`: returns `{ valid: true, ... }` or `{ valid: false, reason }` with reason `INVALID_ENVELOPE`, `UNKNOWN_KID`, `ALG_MISMATCH`, `KEY_REVOKED`, `KEY_RETIRED`, `NOT_YET_VALID`, `KEY_EXPIRED`, `SIGNATURE_INVALID`.
  - `exportPublicKeyset()`: `{ version: "1", generatedAt, keys: [...], symmetricMetadata: [...] }`. `keys` holds Ed25519 public keys (`kty`, `crv`, `x`) with `kid`, `alg`, `use: "sig"`, `status`, `createdAt`, `notBefore`, `expiresAt`, `gracePeriodSec`, `verifyUntil`. `symmetricMetadata` lists HS256 keys with metadata only and no key bytes.
- `verifyEnvelopeWithPublicKeyset(envelope, keyset, opts?)`: offline Ed25519 verification from the exported keyset. HS256 envelopes are rejected with `ALG_MISMATCH` because symmetric verification needs the secret.
- `inspectPublicKeyset(keyset)`: validates structure and reports any private/secret field names (never values).
- `simulateRotation(alg)`: offline lifecycle simulation used by the CLI.

### Lifecycle and time rules

States: `ACTIVE -> VERIFY_ONLY -> RETIRED | REVOKED` (revocation is allowed from any state).

All timestamps are epoch **seconds**. A clock or `now` value >= 1e11 is treated as milliseconds and converted.

A key verifies only when:
- status is `ACTIVE` or `VERIFY_ONLY`;
- `now + skew >= notBefore`;
- `expiresAt` is null or `now - skew <= expiresAt + gracePeriodSec`;
- for `VERIFY_ONLY`, `verifyUntil` is null or `now - skew <= verifyUntil`.

Signing requires an `ACTIVE` key with `notBefore <= now < expiresAt`.

Default `gracePeriodSec` is 86400. Mutating operations are serialized so concurrent rotations leave exactly one `ACTIVE` key per alg.

## CLI

```bash
node bin/x402-keys.js inspect-keyset --input keyset.json [--json]
node bin/x402-keys.js verify-envelope --keyset keyset.json --envelope envelope.json [--now <iso-or-epoch>] [--json]
node bin/x402-keys.js simulate-rotation [--alg Ed25519|HS256|both] [--json]
node bin/x402-keys.js --help
node bin/x402-keys.js --version
```

Exit codes: `0` success, `1` invalid/rejected/failed, `2` usage or file error. The CLI makes no network calls and never prints secrets. `inspect-keyset` exits `1` if a private `d` or symmetric `k` field is present. `verify-envelope` refuses an unsafe keyset.

`simulate-rotation` steps: create v1, sign and verify v1, rotate to v2 (v1 becomes VERIFY_ONLY), sign v2 and verify both v1 and v2, reject a tampered v2, revoke v1 and confirm v1 is rejected while v2 passes, export the public keyset and confirm no secret fields.

## Limits

- State is in memory. Persist key material yourself if you need it across restarts; this library does not serialize private keys.
- Deno was not run locally (not installed); the code uses only standard Web APIs.
