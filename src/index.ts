// x402-key-rotation-vault public API. Runtime-portable, zero dependencies.

export const VERSION = "1.0.0";

export {
  KeyVaultError,
  canonicalJsonStringify,
  base64UrlEncode,
  base64UrlDecode,
  timingSafeEqualBytes,
  generateEd25519KeyMaterial,
  generateHmacSecretKey,
  importEd25519PublicJwk,
  toPublicEd25519Jwk,
} from "./crypto.js";
export type { Ed25519PublicJwk, JsonValue } from "./crypto.js";

export {
  createKeyRotationVault,
  verifyEnvelopeWithPublicKeyset,
  inspectPublicKeyset,
  simulateRotation,
  toEpochSeconds,
  DEFAULT_GRACE_PERIOD_SEC,
} from "./vault.js";
export type {
  KeyAlg,
  KeyStatus,
  VerifyFailureReason,
  KeyMetadata,
  SignedEnvelope,
  VaultOptions,
  RotateKeyOptions,
  SignOptions,
  VerifyOptions,
  VerifyResult,
  PublicKeyset,
  PublicKeysetEntry,
  SymmetricMetadataEntry,
  KeyRotationVault,
  KeysetInspection,
  SimulationStep,
  SimulationResult,
} from "./vault.js";
