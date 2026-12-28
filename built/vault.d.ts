import { type Ed25519PublicJwk } from "./crypto.js";
export type KeyAlg = "Ed25519" | "HS256";
export type KeyStatus = "ACTIVE" | "VERIFY_ONLY" | "RETIRED" | "REVOKED";
export type VerifyFailureReason = "INVALID_ENVELOPE" | "UNKNOWN_KID" | "ALG_MISMATCH" | "KEY_REVOKED" | "KEY_RETIRED" | "NOT_YET_VALID" | "KEY_EXPIRED" | "SIGNATURE_INVALID";
/** Public metadata for one key. Never contains private key material or HMAC secret bytes. */
export interface KeyMetadata {
    kid: string;
    alg: KeyAlg;
    status: KeyStatus;
    createdAt: number;
    notBefore: number;
    expiresAt: number | null;
    gracePeriodSec: number;
    verifyUntil: number | null;
    revokedAt?: number;
    revokeReason?: string;
    publicJwk?: Ed25519PublicJwk;
}
export interface SignedEnvelope {
    kid: string;
    alg: KeyAlg;
    iat: number;
    payload: unknown;
    sig: string;
}
export interface VaultOptions {
    /** Clock returning epoch seconds (values >= 1e11 are treated as milliseconds). Default: Date.now. */
    now?: () => number;
    defaultGracePeriodSec?: number;
    defaultTtlSec?: number;
}
export interface RotateKeyOptions {
    alg: KeyAlg;
    kid?: string;
    notBefore?: number;
    expiresAt?: number;
    gracePeriodSec?: number;
    /** HS256 only: caller-provided secret (>= 16 bytes). Copied and imported non-extractable. */
    secretBytes?: Uint8Array;
    /** Ed25519 only: caller-provided key pair. */
    keyPair?: CryptoKeyPair;
}
export interface SignOptions {
    alg?: KeyAlg;
    kid?: string;
    now?: number;
}
export interface VerifyOptions {
    now?: number;
    expectedAlg?: KeyAlg;
    clockSkewSec?: number;
}
export type VerifyResult = {
    valid: true;
    kid: string;
    alg: KeyAlg;
    status: KeyStatus;
    iat: number;
    payload: unknown;
} | {
    valid: false;
    reason: VerifyFailureReason;
    kid?: string;
    alg?: string;
};
export interface PublicKeysetEntry {
    kid: string;
    alg: "Ed25519";
    use: "sig";
    kty: "OKP";
    crv: "Ed25519";
    x: string;
    status: KeyStatus;
    createdAt: number;
    notBefore: number;
    expiresAt: number | null;
    gracePeriodSec: number;
    verifyUntil: number | null;
}
export interface SymmetricMetadataEntry {
    kid: string;
    alg: "HS256";
    use: "sig";
    status: KeyStatus;
    createdAt: number;
    notBefore: number;
    expiresAt: number | null;
    gracePeriodSec: number;
    verifyUntil: number | null;
}
export interface PublicKeyset {
    version: "1";
    generatedAt: number;
    keys: PublicKeysetEntry[];
    symmetricMetadata: SymmetricMetadataEntry[];
}
export interface KeyRotationVault {
    rotateKey(opts: RotateKeyOptions): Promise<KeyMetadata>;
    retireKey(kid: string): Promise<KeyMetadata>;
    revokeKey(kid: string, reason: string): Promise<KeyMetadata>;
    listKeys(filter?: {
        alg?: KeyAlg;
        status?: KeyStatus;
    }): KeyMetadata[];
    signEnvelope(payload: unknown, opts?: SignOptions): Promise<SignedEnvelope>;
    verifyEnvelope(envelope: unknown, opts?: VerifyOptions): Promise<VerifyResult>;
    exportPublicKeyset(): PublicKeyset;
}
export declare const DEFAULT_GRACE_PERIOD_SEC = 86400;
/** Normalize a clock reading to epoch seconds. Values >= 1e11 are treated as milliseconds. */
export declare function toEpochSeconds(t: number): number;
export declare function createKeyRotationVault(options?: VaultOptions): KeyRotationVault;
export interface KeysetInspection {
    valid: boolean;
    errors: string[];
    secretFieldsFound: string[];
    totalKeys: number;
    ed25519Keys: number;
    hs256Keys: number;
    byStatus: Record<string, number>;
    byAlg: Record<string, number>;
}
/** Validate a public keyset and detect any private/symmetric secret fields. Never echoes secret values. */
export declare function inspectPublicKeyset(keyset: unknown): KeysetInspection;
/**
 * Verify an Ed25519 envelope using only an exported public keyset (offline, no vault needed).
 * HS256 envelopes cannot be verified from a public keyset and are rejected with ALG_MISMATCH.
 */
export declare function verifyEnvelopeWithPublicKeyset(envelope: unknown, keyset: unknown, opts?: VerifyOptions): Promise<VerifyResult>;
export interface SimulationStep {
    step: number;
    name: string;
    ok: boolean;
    detail: string;
}
export interface SimulationResult {
    ok: boolean;
    alg: KeyAlg;
    steps: SimulationStep[];
    keyset: PublicKeyset;
}
/** Offline zero-downtime rotation lifecycle simulation for one algorithm. Prints nothing; returns a report. */
export declare function simulateRotation(alg: KeyAlg): Promise<SimulationResult>;
