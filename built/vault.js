// Zero-downtime key rotation vault for x402 receipts (Ed25519) and webhooks (HMAC-SHA256).
// Runtime-portable: Web Crypto only, no Node builtins.
import { KeyVaultError, base64UrlDecode, base64UrlEncode, canonicalJsonStringify, ed25519Sign, ed25519Verify, generateEd25519KeyMaterial, generateHmacSecretKey, hmacSign, hmacVerify, importEd25519PublicJwk, importHmacSecretBytes, publicJwkFromKeyPair, toPublicEd25519Jwk, utf8, } from "./crypto.js";
export const DEFAULT_GRACE_PERIOD_SEC = 86400;
/** Normalize a clock reading to epoch seconds. Values >= 1e11 are treated as milliseconds. */
export function toEpochSeconds(t) {
    if (typeof t !== "number" || !Number.isFinite(t))
        throw new KeyVaultError("INVALID_TIME", "time must be a finite number");
    return Math.floor(t >= 1e11 ? t / 1000 : t);
}
function isAlg(v) {
    return v === "Ed25519" || v === "HS256";
}
function checkNonNegInt(v, name) {
    if (typeof v !== "number" || !Number.isFinite(v) || v < 0 || !Number.isInteger(v)) {
        throw new KeyVaultError("INVALID_ARGUMENT", name + " must be a non-negative integer (seconds)");
    }
    return v;
}
function publicMeta(r) {
    const m = {
        kid: r.kid,
        alg: r.alg,
        status: r.status,
        createdAt: r.createdAt,
        notBefore: r.notBefore,
        expiresAt: r.expiresAt,
        gracePeriodSec: r.gracePeriodSec,
        verifyUntil: r.verifyUntil,
    };
    if (r.revokedAt !== undefined)
        m.revokedAt = r.revokedAt;
    if (r.revokeReason !== undefined)
        m.revokeReason = r.revokeReason;
    if (r.publicJwk)
        m.publicJwk = { kty: "OKP", crv: "Ed25519", x: r.publicJwk.x };
    return Object.freeze(m);
}
/** Lifecycle/time check shared by vault and public-keyset verification. Returns null if usable. */
function checkWindow(k, now, skew) {
    if (k.status === "REVOKED")
        return "KEY_REVOKED";
    if (k.status === "RETIRED")
        return "KEY_RETIRED";
    if (now + skew < k.notBefore)
        return "NOT_YET_VALID";
    if (k.expiresAt !== null && now - skew > k.expiresAt + k.gracePeriodSec)
        return "KEY_EXPIRED";
    if (k.status === "VERIFY_ONLY" && k.verifyUntil !== null && now - skew > k.verifyUntil)
        return "KEY_EXPIRED";
    return null;
}
function parseEnvelope(envelope) {
    if (!envelope || typeof envelope !== "object" || Array.isArray(envelope))
        return null;
    const e = envelope;
    if (typeof e.kid !== "string" || e.kid.length === 0)
        return null;
    if (typeof e.alg !== "string" || e.alg.length === 0)
        return null;
    if (typeof e.iat !== "number" || !Number.isFinite(e.iat))
        return null;
    if (!("payload" in e))
        return null;
    if (typeof e.sig !== "string")
        return null;
    const sigBytes = base64UrlDecode(e.sig);
    if (!sigBytes || sigBytes.length === 0)
        return null;
    let canonical;
    try {
        canonical = canonicalJsonStringify({ kid: e.kid, alg: e.alg, iat: e.iat, payload: e.payload });
    }
    catch {
        return null;
    }
    return { kid: e.kid, alg: e.alg, iat: e.iat, payload: e.payload, sig: e.sig, sigBytes, signingInput: utf8(canonical) };
}
function signingInputFor(kid, alg, iat, payload) {
    return utf8(canonicalJsonStringify({ kid, alg, iat, payload }));
}
export function createKeyRotationVault(options = {}) {
    const clock = options.now ?? (() => Date.now());
    const defaultGrace = options.defaultGracePeriodSec === undefined ? DEFAULT_GRACE_PERIOD_SEC : checkNonNegInt(options.defaultGracePeriodSec, "defaultGracePeriodSec");
    const defaultTtl = options.defaultTtlSec === undefined ? null : checkNonNegInt(options.defaultTtlSec, "defaultTtlSec");
    const keys = new Map();
    const counters = { Ed25519: 0, HS256: 0 };
    let chain = Promise.resolve();
    const nowSec = (override) => toEpochSeconds(override === undefined ? clock() : override);
    // Serialize mutating operations so concurrent rotations cannot leave two ACTIVE keys per alg.
    const locked = (fn) => {
        const run = chain.then(fn, fn);
        chain = run.then(() => undefined, () => undefined);
        return run;
    };
    const nextKid = (alg) => {
        let kid;
        do {
            counters[alg]++;
            kid = (alg === "Ed25519" ? "ed25519-" : "hs256-") + counters[alg];
        } while (keys.has(kid));
        return kid;
    };
    async function rotateKey(opts) {
        if (!opts || typeof opts !== "object")
            throw new KeyVaultError("INVALID_ARGUMENT", "rotateKey options required");
        if (!isAlg(opts.alg))
            throw new KeyVaultError("INVALID_ARGUMENT", "alg must be 'Ed25519' or 'HS256'");
        const alg = opts.alg;
        if (opts.kid !== undefined && (typeof opts.kid !== "string" || opts.kid.length === 0))
            throw new KeyVaultError("INVALID_ARGUMENT", "kid must be a non-empty string");
        if (opts.kid !== undefined && keys.has(opts.kid))
            throw new KeyVaultError("DUPLICATE_KID", "kid already exists");
        if (alg === "Ed25519" && opts.secretBytes !== undefined)
            throw new KeyVaultError("INVALID_ARGUMENT", "secretBytes is only valid for HS256");
        if (alg === "HS256" && opts.keyPair !== undefined)
            throw new KeyVaultError("INVALID_ARGUMENT", "keyPair is only valid for Ed25519");
        const grace = opts.gracePeriodSec === undefined ? defaultGrace : checkNonNegInt(opts.gracePeriodSec, "gracePeriodSec");
        const t = nowSec();
        const notBefore = opts.notBefore === undefined ? t : toEpochSeconds(opts.notBefore);
        let expiresAt;
        if (opts.expiresAt !== undefined)
            expiresAt = toEpochSeconds(opts.expiresAt);
        else
            expiresAt = defaultTtl === null ? null : t + defaultTtl;
        if (expiresAt !== null && expiresAt <= notBefore)
            throw new KeyVaultError("INVALID_ARGUMENT", "expiresAt must be after notBefore");
        const rec = {
            kid: opts.kid ?? nextKid(alg),
            alg,
            status: "ACTIVE",
            createdAt: t,
            notBefore,
            expiresAt,
            gracePeriodSec: grace,
            verifyUntil: null,
        };
        if (alg === "Ed25519") {
            if (opts.keyPair) {
                rec.privateKey = opts.keyPair.privateKey;
                rec.publicJwk = await publicJwkFromKeyPair(opts.keyPair);
            }
            else {
                const gen = await generateEd25519KeyMaterial();
                rec.privateKey = gen.keyPair.privateKey;
                rec.publicJwk = gen.publicJwk;
            }
        }
        else {
            rec.hmacKey = opts.secretBytes ? await importHmacSecretBytes(opts.secretBytes) : await generateHmacSecretKey();
        }
        if (keys.has(rec.kid))
            throw new KeyVaultError("DUPLICATE_KID", "kid already exists");
        for (const prev of keys.values()) {
            if (prev.alg === alg && prev.status === "ACTIVE") {
                prev.status = "VERIFY_ONLY";
                prev.verifyUntil = t + prev.gracePeriodSec;
            }
        }
        keys.set(rec.kid, rec);
        return publicMeta(rec);
    }
    function getKey(kid) {
        if (typeof kid !== "string")
            throw new KeyVaultError("INVALID_ARGUMENT", "kid must be a string");
        const r = keys.get(kid);
        if (!r)
            throw new KeyVaultError("UNKNOWN_KID", "unknown kid");
        return r;
    }
    async function retireKey(kid) {
        const r = getKey(kid);
        if (r.status !== "ACTIVE" && r.status !== "VERIFY_ONLY") {
            throw new KeyVaultError("INVALID_STATE", "only ACTIVE or VERIFY_ONLY keys can be retired");
        }
        r.status = "RETIRED";
        return publicMeta(r);
    }
    async function revokeKey(kid, reason) {
        const r = getKey(kid);
        if (typeof reason !== "string" || reason.length === 0)
            throw new KeyVaultError("INVALID_ARGUMENT", "revoke reason must be a non-empty string");
        if (r.status !== "REVOKED") {
            r.status = "REVOKED";
            r.revokedAt = nowSec();
            r.revokeReason = reason;
            // Drop signing/verification material for revoked keys.
            delete r.privateKey;
            delete r.hmacKey;
        }
        return publicMeta(r);
    }
    function listKeys(filter) {
        const out = [];
        for (const r of keys.values()) {
            if (filter?.alg !== undefined && r.alg !== filter.alg)
                continue;
            if (filter?.status !== undefined && r.status !== filter.status)
                continue;
            out.push(publicMeta(r));
        }
        return Object.freeze(out);
    }
    async function signEnvelope(payload, opts = {}) {
        if (opts.alg !== undefined && !isAlg(opts.alg))
            throw new KeyVaultError("INVALID_ARGUMENT", "alg must be 'Ed25519' or 'HS256'");
        let rec;
        if (opts.kid !== undefined) {
            rec = keys.get(opts.kid);
            if (!rec)
                throw new KeyVaultError("UNKNOWN_KID", "unknown kid");
            if (opts.alg !== undefined && rec.alg !== opts.alg)
                throw new KeyVaultError("ALG_MISMATCH", "kid belongs to a different alg");
            if (rec.status !== "ACTIVE")
                throw new KeyVaultError("NO_ACTIVE_KEY", "kid is not ACTIVE");
        }
        else {
            const active = [...keys.values()].filter((r) => r.status === "ACTIVE" && (opts.alg === undefined || r.alg === opts.alg));
            if (active.length === 0)
                throw new KeyVaultError("NO_ACTIVE_KEY", "no ACTIVE key available");
            if (active.length > 1)
                throw new KeyVaultError("AMBIGUOUS_ALG", "both Ed25519 and HS256 have ACTIVE keys; pass opts.alg");
            rec = active[0];
        }
        const key = rec;
        const t = nowSec(opts.now);
        if (t < key.notBefore)
            throw new KeyVaultError("NOT_YET_VALID", "ACTIVE key is not yet valid");
        if (key.expiresAt !== null && t >= key.expiresAt)
            throw new KeyVaultError("KEY_EXPIRED", "ACTIVE key is expired");
        const input = signingInputFor(key.kid, key.alg, t, payload);
        let sig;
        if (key.alg === "Ed25519") {
            if (!key.privateKey)
                throw new KeyVaultError("NO_ACTIVE_KEY", "signing key unavailable");
            sig = await ed25519Sign(key.privateKey, input);
        }
        else {
            if (!key.hmacKey)
                throw new KeyVaultError("NO_ACTIVE_KEY", "signing key unavailable");
            sig = await hmacSign(key.hmacKey, input);
        }
        return { kid: key.kid, alg: key.alg, iat: t, payload, sig: base64UrlEncode(sig) };
    }
    async function verifyEnvelope(envelope, opts = {}) {
        const p = parseEnvelope(envelope);
        if (!p)
            return { valid: false, reason: "INVALID_ENVELOPE" };
        const rec = keys.get(p.kid);
        if (!rec)
            return { valid: false, reason: "UNKNOWN_KID", kid: p.kid };
        if (p.alg !== rec.alg || (opts.expectedAlg !== undefined && opts.expectedAlg !== p.alg)) {
            return { valid: false, reason: "ALG_MISMATCH", kid: p.kid, alg: p.alg };
        }
        const skew = opts.clockSkewSec === undefined ? 0 : Math.max(0, opts.clockSkewSec);
        const w = checkWindow(rec, nowSec(opts.now), skew);
        if (w)
            return { valid: false, reason: w, kid: p.kid, alg: p.alg };
        let ok = false;
        if (rec.alg === "Ed25519") {
            if (!rec.publicJwk)
                return { valid: false, reason: "SIGNATURE_INVALID", kid: p.kid, alg: p.alg };
            const pub = await importEd25519PublicJwk(rec.publicJwk);
            ok = await ed25519Verify(pub, p.sigBytes, p.signingInput);
        }
        else {
            if (!rec.hmacKey)
                return { valid: false, reason: "SIGNATURE_INVALID", kid: p.kid, alg: p.alg };
            ok = await hmacVerify(rec.hmacKey, p.sigBytes, p.signingInput);
        }
        if (!ok)
            return { valid: false, reason: "SIGNATURE_INVALID", kid: p.kid, alg: p.alg };
        return { valid: true, kid: rec.kid, alg: rec.alg, status: rec.status, iat: p.iat, payload: p.payload };
    }
    function exportPublicKeyset() {
        const out = { version: "1", generatedAt: nowSec(), keys: [], symmetricMetadata: [] };
        for (const r of keys.values()) {
            if (r.alg === "Ed25519" && r.publicJwk) {
                out.keys.push({
                    kid: r.kid,
                    alg: "Ed25519",
                    use: "sig",
                    kty: "OKP",
                    crv: "Ed25519",
                    x: r.publicJwk.x,
                    status: r.status,
                    createdAt: r.createdAt,
                    notBefore: r.notBefore,
                    expiresAt: r.expiresAt,
                    gracePeriodSec: r.gracePeriodSec,
                    verifyUntil: r.verifyUntil,
                });
            }
            else if (r.alg === "HS256") {
                out.symmetricMetadata.push({
                    kid: r.kid,
                    alg: "HS256",
                    use: "sig",
                    status: r.status,
                    createdAt: r.createdAt,
                    notBefore: r.notBefore,
                    expiresAt: r.expiresAt,
                    gracePeriodSec: r.gracePeriodSec,
                    verifyUntil: r.verifyUntil,
                });
            }
        }
        return out;
    }
    return {
        rotateKey: (opts) => locked(() => rotateKey(opts)),
        retireKey: (kid) => locked(() => retireKey(kid)),
        revokeKey: (kid, reason) => locked(() => revokeKey(kid, reason)),
        listKeys,
        signEnvelope: (payload, opts) => locked(() => signEnvelope(payload, opts)),
        verifyEnvelope,
        exportPublicKeyset,
    };
}
const STATUSES = new Set(["ACTIVE", "VERIFY_ONLY", "RETIRED", "REVOKED"]);
const SECRET_FIELDS = ["d", "k", "p", "q", "dp", "dq", "qi", "oth", "secret", "secretBytes", "privateKey", "key_ops"];
function findSecretFields(v, path, out) {
    if (Array.isArray(v)) {
        v.forEach((item, i) => findSecretFields(item, path + "[" + i + "]", out));
        return;
    }
    if (v && typeof v === "object") {
        for (const [k, val] of Object.entries(v)) {
            if (SECRET_FIELDS.includes(k))
                out.push(path + "." + k);
            findSecretFields(val, path + "." + k, out);
        }
    }
}
function numOrNull(v) {
    return v === null || v === undefined || (typeof v === "number" && Number.isFinite(v));
}
/** Validate a public keyset and detect any private/symmetric secret fields. Never echoes secret values. */
export function inspectPublicKeyset(keyset) {
    const res = { valid: false, errors: [], secretFieldsFound: [], totalKeys: 0, ed25519Keys: 0, hs256Keys: 0, byStatus: {}, byAlg: {} };
    if (!keyset || typeof keyset !== "object" || Array.isArray(keyset)) {
        res.errors.push("keyset must be a JSON object");
        return res;
    }
    const ks = keyset;
    findSecretFields(ks, "$", res.secretFieldsFound);
    if (res.secretFieldsFound.length)
        res.errors.push("secret or private key fields detected: " + res.secretFieldsFound.join(", "));
    if (ks.version !== "1")
        res.errors.push("version must be \"1\"");
    if (!Array.isArray(ks.keys)) {
        res.errors.push("keys must be an array");
        return res;
    }
    const sym = ks.symmetricMetadata === undefined ? [] : ks.symmetricMetadata;
    if (!Array.isArray(sym))
        res.errors.push("symmetricMetadata must be an array");
    const seen = new Set();
    const bump = (status, alg) => {
        const s = typeof status === "string" ? status : "UNKNOWN";
        res.byStatus[s] = (res.byStatus[s] ?? 0) + 1;
        res.byAlg[alg] = (res.byAlg[alg] ?? 0) + 1;
    };
    ks.keys.forEach((raw, i) => {
        const at = "keys[" + i + "]";
        if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
            res.errors.push(at + " must be an object");
            return;
        }
        const k = raw;
        if (typeof k.kid !== "string" || !k.kid)
            res.errors.push(at + ".kid must be a non-empty string");
        else if (seen.has(k.kid))
            res.errors.push(at + ".kid is duplicated");
        else
            seen.add(k.kid);
        if (k.alg !== "Ed25519")
            res.errors.push(at + ".alg must be Ed25519 (symmetric keys belong in symmetricMetadata)");
        if (k.kty !== "OKP" || k.crv !== "Ed25519")
            res.errors.push(at + " must be kty OKP / crv Ed25519");
        const x = typeof k.x === "string" ? base64UrlDecode(k.x) : null;
        if (!x || x.length !== 32)
            res.errors.push(at + ".x must be a 32-byte base64url Ed25519 public key");
        if (typeof k.status !== "string" || !STATUSES.has(k.status))
            res.errors.push(at + ".status is invalid");
        for (const f of ["createdAt", "notBefore", "expiresAt", "gracePeriodSec", "verifyUntil"]) {
            if (!numOrNull(k[f]))
                res.errors.push(at + "." + f + " must be a number or null");
        }
        res.ed25519Keys++;
        bump(k.status, "Ed25519");
    });
    if (Array.isArray(sym)) {
        sym.forEach((raw, i) => {
            const at = "symmetricMetadata[" + i + "]";
            if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
                res.errors.push(at + " must be an object");
                return;
            }
            const k = raw;
            if (typeof k.kid !== "string" || !k.kid)
                res.errors.push(at + ".kid must be a non-empty string");
            else if (seen.has(k.kid))
                res.errors.push(at + ".kid is duplicated");
            else
                seen.add(k.kid);
            if (k.alg !== "HS256")
                res.errors.push(at + ".alg must be HS256");
            if (typeof k.status !== "string" || !STATUSES.has(k.status))
                res.errors.push(at + ".status is invalid");
            res.hs256Keys++;
            bump(k.status, "HS256");
        });
    }
    res.totalKeys = res.ed25519Keys + res.hs256Keys;
    res.valid = res.errors.length === 0;
    return res;
}
/**
 * Verify an Ed25519 envelope using only an exported public keyset (offline, no vault needed).
 * HS256 envelopes cannot be verified from a public keyset and are rejected with ALG_MISMATCH.
 */
export async function verifyEnvelopeWithPublicKeyset(envelope, keyset, opts = {}) {
    const p = parseEnvelope(envelope);
    if (!p)
        return { valid: false, reason: "INVALID_ENVELOPE" };
    if (!keyset || typeof keyset !== "object" || !Array.isArray(keyset.keys)) {
        return { valid: false, reason: "UNKNOWN_KID", kid: p.kid };
    }
    const ks = keyset;
    const entries = ks.keys;
    const sym = Array.isArray(ks.symmetricMetadata) ? ks.symmetricMetadata : [];
    const found = entries.find((e) => e && typeof e === "object" && e.kid === p.kid);
    if (!found) {
        const isSym = sym.some((e) => e && typeof e === "object" && e.kid === p.kid);
        if (isSym || p.alg === "HS256")
            return { valid: false, reason: "ALG_MISMATCH", kid: p.kid, alg: p.alg };
        return { valid: false, reason: "UNKNOWN_KID", kid: p.kid };
    }
    if (p.alg !== "Ed25519" || found.alg !== "Ed25519" || (opts.expectedAlg !== undefined && opts.expectedAlg !== p.alg)) {
        return { valid: false, reason: "ALG_MISMATCH", kid: p.kid, alg: p.alg };
    }
    // Fail closed if the entry carries private material or is malformed.
    if ("d" in found)
        return { valid: false, reason: "SIGNATURE_INVALID", kid: p.kid, alg: p.alg };
    const status = found.status;
    if (typeof status !== "string" || !STATUSES.has(status))
        return { valid: false, reason: "SIGNATURE_INVALID", kid: p.kid, alg: p.alg };
    const notBefore = typeof found.notBefore === "number" ? found.notBefore : 0;
    const expiresAt = typeof found.expiresAt === "number" ? found.expiresAt : null;
    const grace = typeof found.gracePeriodSec === "number" ? found.gracePeriodSec : 0;
    const verifyUntil = typeof found.verifyUntil === "number" ? found.verifyUntil : null;
    const skew = opts.clockSkewSec === undefined ? 0 : Math.max(0, opts.clockSkewSec);
    const now = toEpochSeconds(opts.now === undefined ? Date.now() : opts.now);
    const w = checkWindow({ status: status, notBefore, expiresAt, gracePeriodSec: grace, verifyUntil }, now, skew);
    if (w)
        return { valid: false, reason: w, kid: p.kid, alg: p.alg };
    let pub;
    try {
        pub = await importEd25519PublicJwk(toPublicEd25519Jwk(found));
    }
    catch {
        return { valid: false, reason: "SIGNATURE_INVALID", kid: p.kid, alg: p.alg };
    }
    const ok = await ed25519Verify(pub, p.sigBytes, p.signingInput);
    if (!ok)
        return { valid: false, reason: "SIGNATURE_INVALID", kid: p.kid, alg: p.alg };
    return { valid: true, kid: p.kid, alg: "Ed25519", status: status, iat: p.iat, payload: p.payload };
}
/** Offline zero-downtime rotation lifecycle simulation for one algorithm. Prints nothing; returns a report. */
export async function simulateRotation(alg) {
    if (!isAlg(alg))
        throw new KeyVaultError("INVALID_ARGUMENT", "alg must be 'Ed25519' or 'HS256'");
    let t = 1_800_000_000;
    const vault = createKeyRotationVault({ now: () => t, defaultGracePeriodSec: 3600 });
    const steps = [];
    const add = (name, ok, detail) => steps.push({ step: steps.length + 1, name, ok, detail });
    const prefix = alg === "Ed25519" ? "ed25519" : "hs256";
    const k1 = prefix + "-v1";
    const k2 = prefix + "-v2";
    const m1 = await vault.rotateKey({ alg, kid: k1 });
    add("create key v1 (ACTIVE)", m1.status === "ACTIVE" && m1.kid === k1, k1 + " status=" + m1.status);
    const e1 = await vault.signEnvelope({ receipt: "sim-1", amountAtomic: "9007199254740993123456" }, { alg });
    const v1a = await vault.verifyEnvelope(e1);
    add("sign envelope with v1 -> verify v1 passes", e1.kid === k1 && v1a.valid, "signed kid=" + e1.kid + " verify=" + (v1a.valid ? "valid" : v1a.reason));
    t += 60;
    const m2 = await vault.rotateKey({ alg, kid: k2 });
    const old = vault.listKeys({ alg }).find((k) => k.kid === k1);
    add("rotate to key v2 (v2 = ACTIVE, v1 = VERIFY_ONLY)", m2.status === "ACTIVE" && old?.status === "VERIFY_ONLY", k2 + "=" + m2.status + " " + k1 + "=" + (old?.status ?? "missing"));
    t += 60;
    const e2 = await vault.signEnvelope({ receipt: "sim-2" }, { alg });
    const v1b = await vault.verifyEnvelope(e1);
    const v2b = await vault.verifyEnvelope(e2);
    add("sign with v2 -> verify BOTH v1 and v2 pass (zero-downtime)", e2.kid === k2 && v1b.valid && v2b.valid, "v1=" + (v1b.valid ? "valid" : v1b.reason) + " v2=" + (v2b.valid ? "valid" : v2b.reason));
    const tampered = { ...e2, payload: { receipt: "sim-2-tampered" } };
    const vt = await vault.verifyEnvelope(tampered);
    add("tampered v2 payload rejected (SIGNATURE_INVALID)", !vt.valid && vt.reason === "SIGNATURE_INVALID", vt.valid ? "valid" : vt.reason);
    await vault.revokeKey(k1, "simulated compromise");
    const v1c = await vault.verifyEnvelope(e1);
    const v2c = await vault.verifyEnvelope(e2);
    add("revoke v1 -> v1 rejected (KEY_REVOKED), v2 still passes", !v1c.valid && v1c.reason === "KEY_REVOKED" && v2c.valid, "v1=" + (v1c.valid ? "valid" : v1c.reason) + " v2=" + (v2c.valid ? "valid" : v2c.reason));
    const keyset = vault.exportPublicKeyset();
    const insp = inspectPublicKeyset(JSON.parse(JSON.stringify(keyset)));
    let offlineOk = true;
    let offlineDetail = "n/a for HS256 (symmetric keys are metadata-only in the public keyset)";
    if (alg === "Ed25519") {
        const o2 = await verifyEnvelopeWithPublicKeyset(e2, keyset, { now: t });
        const o1 = await verifyEnvelopeWithPublicKeyset(e1, keyset, { now: t });
        offlineOk = o2.valid && !o1.valid && o1.reason === "KEY_REVOKED";
        offlineDetail = "public-keyset verify v2=" + (o2.valid ? "valid" : o2.reason) + " v1=" + (o1.valid ? "valid" : o1.reason);
    }
    add("export public keyset -> zero private/secret fields", insp.valid && insp.secretFieldsFound.length === 0 && offlineOk, "secretFields=" + insp.secretFieldsFound.length + "; " + offlineDetail);
    return { ok: steps.every((s) => s.ok), alg, steps, keyset };
}
