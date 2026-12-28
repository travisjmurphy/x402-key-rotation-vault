// Canonical JSON, Base64url and Web Crypto helpers. No Node builtins; runs on Workers, Node 24+, Bun, Deno.

export type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue };

export interface Ed25519PublicJwk {
  kty: "OKP";
  crv: "Ed25519";
  x: string;
}

export class KeyVaultError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "KeyVaultError";
    this.code = code;
  }
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (v === null || typeof v !== "object") return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

/**
 * Deterministic canonical JSON: object keys sorted (UTF-16 code unit order) recursively,
 * arrays kept in order. Rejects undefined, non-finite numbers, bigint, functions, symbols,
 * and non-plain objects (Date, Map, class instances) with code INVALID_PAYLOAD.
 */
export function canonicalJsonStringify(value: unknown): string {
  const enc = (v: unknown, path: string): string => {
    if (v === null) return "null";
    switch (typeof v) {
      case "boolean":
        return v ? "true" : "false";
      case "number":
        if (!Number.isFinite(v)) throw new KeyVaultError("INVALID_PAYLOAD", "non-finite number at " + path);
        return JSON.stringify(v);
      case "string":
        return JSON.stringify(v);
      case "undefined":
        throw new KeyVaultError("INVALID_PAYLOAD", "undefined at " + path);
      case "object":
        break;
      default:
        throw new KeyVaultError("INVALID_PAYLOAD", "unsupported " + typeof v + " at " + path);
    }
    if (Array.isArray(v)) {
      return "[" + v.map((item, i) => enc(item, path + "[" + i + "]")).join(",") + "]";
    }
    if (!isPlainObject(v)) throw new KeyVaultError("INVALID_PAYLOAD", "non-plain object at " + path);
    const keys = Object.keys(v).sort();
    const parts: string[] = [];
    for (const k of keys) parts.push(JSON.stringify(k) + ":" + enc(v[k], path + "." + k));
    return "{" + parts.join(",") + "}";
  };
  return enc(value, "$");
}

const B64URL_RE = /^[A-Za-z0-9_-]*$/;

/** Portable Base64url encode (no padding, no Buffer). */
export function base64UrlEncode(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x2000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x2000));
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Portable Base64url decode. Returns null for invalid input (fail closed). */
export function base64UrlDecode(input: string): Uint8Array | null {
  if (typeof input !== "string" || !B64URL_RE.test(input) || input.length % 4 === 1) return null;
  const b64 = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  try {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    // Reject non-canonical encodings.
    if (base64UrlEncode(out) !== input) return null;
    return out;
  } catch {
    return null;
  }
}

/** Constant-time comparison of two byte arrays. Length mismatch returns false. */
export function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
  let diff = a.length ^ b.length;
  const n = Math.max(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const x = i < a.length ? (a[i] as number) : 0;
    const y = i < b.length ? (b[i] as number) : 0;
    diff |= x ^ y;
  }
  return diff === 0;
}

export function utf8(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

function subtle(): SubtleCrypto {
  const c = (globalThis as { crypto?: Crypto }).crypto;
  if (!c || !c.subtle) throw new KeyVaultError("CRYPTO_UNAVAILABLE", "Web Crypto crypto.subtle is not available");
  return c.subtle;
}

/** Strip any private/extra fields: returns strictly { kty, crv, x }. */
export function toPublicEd25519Jwk(jwk: JsonWebKey): Ed25519PublicJwk {
  if (!jwk || jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || typeof jwk.x !== "string" || jwk.x.length === 0) {
    throw new KeyVaultError("INVALID_PUBLIC_JWK", "expected an Ed25519 public JWK { kty: 'OKP', crv: 'Ed25519', x }");
  }
  const x = base64UrlDecode(jwk.x);
  if (!x || x.length !== 32) throw new KeyVaultError("INVALID_PUBLIC_JWK", "Ed25519 public key x must be 32 bytes of base64url");
  return { kty: "OKP", crv: "Ed25519", x: jwk.x };
}

/** Generate an Ed25519 key pair and extract the strictly public JWK (never includes the private scalar). */
export async function generateEd25519KeyMaterial(): Promise<{ keyPair: CryptoKeyPair; publicJwk: Ed25519PublicJwk }> {
  const kp = (await subtle().generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const jwk = await subtle().exportKey("jwk", kp.publicKey);
  return { keyPair: kp, publicJwk: toPublicEd25519Jwk(jwk) };
}

/** Extract the public JWK from an existing Ed25519 key pair. */
export async function publicJwkFromKeyPair(keyPair: CryptoKeyPair): Promise<Ed25519PublicJwk> {
  if (!keyPair || !keyPair.privateKey || !keyPair.publicKey) throw new KeyVaultError("INVALID_KEY_PAIR", "keyPair must be a CryptoKeyPair");
  if (keyPair.privateKey.algorithm.name !== "Ed25519") throw new KeyVaultError("INVALID_KEY_PAIR", "keyPair must be Ed25519");
  const jwk = await subtle().exportKey("jwk", keyPair.publicKey);
  return toPublicEd25519Jwk(jwk);
}

/** Generate a non-extractable HMAC-SHA256 key from 32 fresh random bytes. The raw bytes are never returned. */
export async function generateHmacSecretKey(): Promise<CryptoKey> {
  const bytes = new Uint8Array(32);
  (globalThis as { crypto: Crypto }).crypto.getRandomValues(bytes);
  const key = await subtle().importKey("raw", bytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
  bytes.fill(0);
  return key;
}

/** Import caller-provided HMAC secret bytes as a non-extractable HMAC-SHA256 key. */
export async function importHmacSecretBytes(secretBytes: Uint8Array): Promise<CryptoKey> {
  if (!(secretBytes instanceof Uint8Array) || secretBytes.length < 16) {
    throw new KeyVaultError("INVALID_SECRET", "secretBytes must be a Uint8Array of at least 16 bytes");
  }
  return subtle().importKey("raw", secretBytes as Uint8Array<ArrayBuffer>, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}

/** Import a public Ed25519 JWK for verification. Rejects JWKs carrying private material. */
export async function importEd25519PublicJwk(jwk: JsonWebKey): Promise<CryptoKey> {
  if (jwk && typeof jwk === "object" && "d" in jwk) {
    throw new KeyVaultError("PRIVATE_KEY_REJECTED", "public JWK must not contain private key material");
  }
  const pub = toPublicEd25519Jwk(jwk);
  return subtle().importKey("jwk", pub, { name: "Ed25519" }, true, ["verify"]);
}

export async function ed25519Sign(privateKey: CryptoKey, data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await subtle().sign({ name: "Ed25519" }, privateKey, data as Uint8Array<ArrayBuffer>));
}

export async function ed25519Verify(publicKey: CryptoKey, sig: Uint8Array, data: Uint8Array): Promise<boolean> {
  try {
    return await subtle().verify({ name: "Ed25519" }, publicKey, sig as Uint8Array<ArrayBuffer>, data as Uint8Array<ArrayBuffer>);
  } catch {
    return false;
  }
}

export async function hmacSign(key: CryptoKey, data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await subtle().sign({ name: "HMAC" }, key, data as Uint8Array<ArrayBuffer>));
}

/** HMAC verification via recomputation + constant-time byte comparison. */
export async function hmacVerify(key: CryptoKey, sig: Uint8Array, data: Uint8Array): Promise<boolean> {
  const expected = await hmacSign(key, data);
  return timingSafeEqualBytes(expected, sig);
}
