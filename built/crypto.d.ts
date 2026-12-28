export type JsonValue = null | boolean | number | string | JsonValue[] | {
    [key: string]: JsonValue;
};
export interface Ed25519PublicJwk {
    kty: "OKP";
    crv: "Ed25519";
    x: string;
}
export declare class KeyVaultError extends Error {
    readonly code: string;
    constructor(code: string, message: string);
}
/**
 * Deterministic canonical JSON: object keys sorted (UTF-16 code unit order) recursively,
 * arrays kept in order. Rejects undefined, non-finite numbers, bigint, functions, symbols,
 * and non-plain objects (Date, Map, class instances) with code INVALID_PAYLOAD.
 */
export declare function canonicalJsonStringify(value: unknown): string;
/** Portable Base64url encode (no padding, no Buffer). */
export declare function base64UrlEncode(bytes: Uint8Array): string;
/** Portable Base64url decode. Returns null for invalid input (fail closed). */
export declare function base64UrlDecode(input: string): Uint8Array | null;
/** Constant-time comparison of two byte arrays. Length mismatch returns false. */
export declare function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean;
export declare function utf8(s: string): Uint8Array;
/** Strip any private/extra fields: returns strictly { kty, crv, x }. */
export declare function toPublicEd25519Jwk(jwk: JsonWebKey): Ed25519PublicJwk;
/** Generate an Ed25519 key pair and extract the strictly public JWK (never includes the private scalar). */
export declare function generateEd25519KeyMaterial(): Promise<{
    keyPair: CryptoKeyPair;
    publicJwk: Ed25519PublicJwk;
}>;
/** Extract the public JWK from an existing Ed25519 key pair. */
export declare function publicJwkFromKeyPair(keyPair: CryptoKeyPair): Promise<Ed25519PublicJwk>;
/** Generate a non-extractable HMAC-SHA256 key from 32 fresh random bytes. The raw bytes are never returned. */
export declare function generateHmacSecretKey(): Promise<CryptoKey>;
/** Import caller-provided HMAC secret bytes as a non-extractable HMAC-SHA256 key. */
export declare function importHmacSecretBytes(secretBytes: Uint8Array): Promise<CryptoKey>;
/** Import a public Ed25519 JWK for verification. Rejects JWKs carrying private material. */
export declare function importEd25519PublicJwk(jwk: JsonWebKey): Promise<CryptoKey>;
export declare function ed25519Sign(privateKey: CryptoKey, data: Uint8Array): Promise<Uint8Array>;
export declare function ed25519Verify(publicKey: CryptoKey, sig: Uint8Array, data: Uint8Array): Promise<boolean>;
export declare function hmacSign(key: CryptoKey, data: Uint8Array): Promise<Uint8Array>;
/** HMAC verification via recomputation + constant-time byte comparison. */
export declare function hmacVerify(key: CryptoKey, sig: Uint8Array, data: Uint8Array): Promise<boolean>;
