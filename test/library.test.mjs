// Standalone library tests for x402-key-rotation-vault. Offline. Never prints secrets.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  createKeyRotationVault,
  verifyEnvelopeWithPublicKeyset,
  inspectPublicKeyset,
  simulateRotation,
  canonicalJsonStringify,
  base64UrlEncode,
  base64UrlDecode,
  timingSafeEqualBytes,
  generateEd25519KeyMaterial,
  generateHmacSecretKey,
  importEd25519PublicJwk,
  toEpochSeconds,
  KeyVaultError,
} from '../built/index.js';

const T0 = 1_800_000_000;
function clock(start = T0) {
  const c = { t: start };
  c.now = () => c.t;
  return c;
}
const reason = (r) => (r.valid ? 'valid' : r.reason);

function collectKeys(v, out = []) {
  if (Array.isArray(v)) v.forEach((x) => collectKeys(x, out));
  else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) { out.push(k); collectKeys(x, out); }
  return out;
}

test('canonical JSON sorts keys recursively and rejects bad values', () => {
  assert.equal(canonicalJsonStringify({ b: 1, a: { d: [3, { z: 1, y: 2 }], c: null }, e: 'x"y' }), JSON.stringify({ a: { c: null, d: [3, { y: 2, z: 1 }] }, b: 1, e: 'x"y' }));
  assert.equal(canonicalJsonStringify({ a: true, b: false }), '{"a":true,"b":false}');
  for (const bad of [undefined, NaN, Infinity, -Infinity, 1n, () => 1, new Date(0), [undefined], { a: undefined }]) {
    assert.throws(() => canonicalJsonStringify(bad), (e) => e instanceof KeyVaultError && e.code === 'INVALID_PAYLOAD');
  }
});

test('base64url roundtrip and rejection of invalid input', () => {
  for (const len of [0, 1, 2, 3, 31, 32, 64, 1000]) {
    const bytes = new Uint8Array(len).map((_, i) => (i * 37 + 251) & 0xff);
    const enc = base64UrlEncode(bytes);
    assert.match(enc, /^[A-Za-z0-9_-]*$/);
    assert.deepEqual(base64UrlDecode(enc), bytes);
  }
  assert.equal(base64UrlDecode('a+b'), null);
  assert.equal(base64UrlDecode('a'), null);
  assert.equal(base64UrlDecode('===='), null);
});

test('timingSafeEqualBytes', () => {
  assert.equal(timingSafeEqualBytes(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3])), true);
  assert.equal(timingSafeEqualBytes(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 4])), false);
  assert.equal(timingSafeEqualBytes(new Uint8Array([1, 2]), new Uint8Array([1, 2, 0])), false);
  assert.equal(timingSafeEqualBytes(new Uint8Array([]), new Uint8Array([])), true);
});

test('key generation helpers return only public Ed25519 material', async () => {
  const { keyPair, publicJwk } = await generateEd25519KeyMaterial();
  assert.deepEqual(Object.keys(publicJwk).sort(), ['crv', 'kty', 'x']);
  assert.equal(publicJwk.kty, 'OKP');
  assert.equal(base64UrlDecode(publicJwk.x).length, 32);
  const pub = await importEd25519PublicJwk(publicJwk);
  assert.equal(pub.type, 'public');
  const priv = await crypto.subtle.exportKey('jwk', keyPair.privateKey);
  await assert.rejects(() => importEd25519PublicJwk(priv), (e) => e.code === 'PRIVATE_KEY_REJECTED');
  const hk = await generateHmacSecretKey();
  assert.equal(hk.extractable, false);
  assert.equal(hk.algorithm.name, 'HMAC');
});

test('toEpochSeconds accepts seconds and milliseconds', () => {
  assert.equal(toEpochSeconds(T0), T0);
  assert.equal(toEpochSeconds(T0 * 1000 + 999), T0);
});

test('Ed25519 full lifecycle: rotate, tamper, revoke, retire', async () => {
  const c = clock();
  const v = createKeyRotationVault({ now: c.now, defaultGracePeriodSec: 3600 });
  const m1 = await v.rotateKey({ alg: 'Ed25519', kid: 'r-v1' });
  assert.equal(m1.status, 'ACTIVE');
  assert.deepEqual(Object.keys(m1.publicJwk).sort(), ['crv', 'kty', 'x']);
  const e1 = await v.signEnvelope({ receiptId: 'a', nested: { b: [1, 2] } });
  assert.equal(e1.kid, 'r-v1');
  assert.equal(e1.alg, 'Ed25519');
  assert.equal(base64UrlDecode(e1.sig).length, 64);
  assert.equal(reason(await v.verifyEnvelope(e1)), 'valid');

  c.t += 10;
  const m2 = await v.rotateKey({ alg: 'Ed25519', kid: 'r-v2' });
  assert.equal(m2.status, 'ACTIVE');
  const list = v.listKeys({ alg: 'Ed25519' });
  assert.equal(list.find((k) => k.kid === 'r-v1').status, 'VERIFY_ONLY');
  assert.equal(list.find((k) => k.kid === 'r-v1').verifyUntil, c.t + 3600);
  assert.ok(Object.isFrozen(list));

  const e2 = await v.signEnvelope({ receiptId: 'b' }, { alg: 'Ed25519' });
  assert.equal(e2.kid, 'r-v2');
  assert.equal(reason(await v.verifyEnvelope(e1)), 'valid');
  assert.equal(reason(await v.verifyEnvelope(e2)), 'valid');
  // Key order in payload must not matter (canonical).
  const reordered = { ...e1, payload: { nested: { b: [1, 2] }, receiptId: 'a' } };
  assert.equal(reason(await v.verifyEnvelope(reordered)), 'valid');

  assert.equal(reason(await v.verifyEnvelope({ ...e2, payload: { receiptId: 'evil' } })), 'SIGNATURE_INVALID');
  assert.equal(reason(await v.verifyEnvelope({ ...e2, iat: e2.iat + 1 })), 'SIGNATURE_INVALID');
  assert.equal(reason(await v.verifyEnvelope({ ...e1, sig: e2.sig })), 'SIGNATURE_INVALID');
  assert.equal(reason(await v.verifyEnvelope({ ...e2, sig: '!!!' })), 'INVALID_ENVELOPE');
  assert.equal(reason(await v.verifyEnvelope(null)), 'INVALID_ENVELOPE');
  assert.equal(reason(await v.verifyEnvelope({ ...e2, kid: 'nope' })), 'UNKNOWN_KID');
  assert.equal(reason(await v.verifyEnvelope({ ...e2, alg: 'HS256' })), 'ALG_MISMATCH');
  assert.equal(reason(await v.verifyEnvelope(e2, { expectedAlg: 'HS256' })), 'ALG_MISMATCH');

  const rv = await v.revokeKey('r-v1', 'compromised');
  assert.equal(rv.status, 'REVOKED');
  assert.equal(rv.revokeReason, 'compromised');
  assert.equal(rv.revokedAt, c.t);
  assert.equal(reason(await v.verifyEnvelope(e1)), 'KEY_REVOKED');
  assert.equal(reason(await v.verifyEnvelope(e2)), 'valid');

  await v.retireKey('r-v2');
  assert.equal(reason(await v.verifyEnvelope(e2)), 'KEY_RETIRED');
  await assert.rejects(() => v.signEnvelope({ x: 1 }, { alg: 'Ed25519' }), (e) => e.code === 'NO_ACTIVE_KEY');
  await assert.rejects(() => v.retireKey('r-v2'), (e) => e.code === 'INVALID_STATE');
  await assert.rejects(() => v.revokeKey('missing', 'x'), (e) => e.code === 'UNKNOWN_KID');
});

test('HS256 full lifecycle with constant-time verification and alg mismatch', async () => {
  const c = clock();
  const v = createKeyRotationVault({ now: c.now, defaultGracePeriodSec: 600 });
  await v.rotateKey({ alg: 'HS256', kid: 'h-v1' });
  await v.rotateKey({ alg: 'Ed25519', kid: 'e-v1' });
  const h1 = await v.signEnvelope({ event: 'paid', amountAtomic: '9007199254740993123456' }, { alg: 'HS256' });
  assert.equal(h1.kid, 'h-v1');
  assert.equal(base64UrlDecode(h1.sig).length, 32);
  assert.equal(reason(await v.verifyEnvelope(h1)), 'valid');
  await assert.rejects(() => v.signEnvelope({ x: 1 }), (e) => e.code === 'AMBIGUOUS_ALG');

  c.t += 5;
  await v.rotateKey({ alg: 'HS256', kid: 'h-v2' });
  const h2 = await v.signEnvelope({ event: 'paid2' }, { alg: 'HS256' });
  assert.equal(h2.kid, 'h-v2');
  assert.equal(reason(await v.verifyEnvelope(h1)), 'valid');
  assert.equal(reason(await v.verifyEnvelope(h2)), 'valid');
  assert.equal(reason(await v.verifyEnvelope({ ...h2, payload: { event: 'forged' } })), 'SIGNATURE_INVALID');
  assert.equal(reason(await v.verifyEnvelope({ ...h2, sig: h2.sig.slice(0, -2) + (h2.sig.endsWith('AA') ? 'BB' : 'AA') })), 'SIGNATURE_INVALID');
  // Present an Ed25519 envelope kid under HS256 alg and vice versa.
  assert.equal(reason(await v.verifyEnvelope({ ...h2, alg: 'Ed25519' })), 'ALG_MISMATCH');
  const ed = await v.signEnvelope({ r: 1 }, { alg: 'Ed25519' });
  assert.equal(reason(await v.verifyEnvelope({ ...ed, alg: 'HS256' })), 'ALG_MISMATCH');
  assert.equal(reason(await v.verifyEnvelope(h2, { expectedAlg: 'Ed25519' })), 'ALG_MISMATCH');

  await v.revokeKey('h-v1', 'rotation leak drill');
  assert.equal(reason(await v.verifyEnvelope(h1)), 'KEY_REVOKED');
  assert.equal(reason(await v.verifyEnvelope(h2)), 'valid');
  await v.retireKey('h-v2');
  assert.equal(reason(await v.verifyEnvelope(h2)), 'KEY_RETIRED');
  // listKeys never exposes secret material
  const keys = collectKeys(v.listKeys());
  for (const f of ['d', 'k', 'secret', 'secretBytes', 'hmacKey', 'privateKey']) assert.ok(!keys.includes(f), 'leaked field ' + f);
});

test('caller-provided key material: HS256 secretBytes and Ed25519 keyPair', async () => {
  const c = clock();
  const secret = new Uint8Array(32).map((_, i) => (i * 7 + 3) & 0xff);
  const a = createKeyRotationVault({ now: c.now });
  await a.rotateKey({ alg: 'HS256', kid: 'shared', secretBytes: secret });
  const env = await a.signEnvelope({ webhook: 1 }, { alg: 'HS256' });
  const b = createKeyRotationVault({ now: c.now });
  await b.rotateKey({ alg: 'HS256', kid: 'shared', secretBytes: secret });
  assert.equal(reason(await b.verifyEnvelope(env)), 'valid');
  const other = createKeyRotationVault({ now: c.now });
  await other.rotateKey({ alg: 'HS256', kid: 'shared', secretBytes: new Uint8Array(32).fill(9) });
  assert.equal(reason(await other.verifyEnvelope(env)), 'SIGNATURE_INVALID');
  await assert.rejects(() => a.rotateKey({ alg: 'HS256', secretBytes: new Uint8Array(4) }), (e) => e.code === 'INVALID_SECRET');

  const { keyPair } = await generateEd25519KeyMaterial();
  const e = createKeyRotationVault({ now: c.now });
  const m = await e.rotateKey({ alg: 'Ed25519', keyPair });
  assert.equal(m.kid, 'ed25519-1');
  const ee = await e.signEnvelope({ ok: true });
  const pub = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
  const ks = { version: '1', generatedAt: c.t, keys: [{ ...e.exportPublicKeyset().keys[0], x: pub.x }] };
  assert.equal(reason(await verifyEnvelopeWithPublicKeyset(ee, ks, { now: c.t })), 'valid');
  await assert.rejects(() => e.rotateKey({ alg: 'Ed25519', kid: 'ed25519-1' }), (err) => err.code === 'DUPLICATE_KID');
  await assert.rejects(() => e.rotateKey({ alg: 'HS256', keyPair }), (err) => err.code === 'INVALID_ARGUMENT');
});

test('time-window guards with deterministic clock', async () => {
  const c = clock();
  const v = createKeyRotationVault({ now: c.now });
  await v.rotateKey({ alg: 'Ed25519', kid: 't-v1', notBefore: T0 + 100, expiresAt: T0 + 1000, gracePeriodSec: 50 });
  await assert.rejects(() => v.signEnvelope({ a: 1 }), (e) => e.code === 'NOT_YET_VALID');
  c.t = T0 + 100;
  const e1 = await v.signEnvelope({ a: 1 });
  c.t = T0 + 99;
  assert.equal(reason(await v.verifyEnvelope(e1)), 'NOT_YET_VALID');
  assert.equal(reason(await v.verifyEnvelope(e1, { clockSkewSec: 1 })), 'valid');
  c.t = T0 + 500;
  assert.equal(reason(await v.verifyEnvelope(e1)), 'valid');
  c.t = T0 + 1000;
  assert.equal(reason(await v.verifyEnvelope(e1)), 'valid');
  await assert.rejects(() => v.signEnvelope({ a: 2 }), (e) => e.code === 'KEY_EXPIRED');

  // Rotate: t-v1 becomes VERIFY_ONLY with verifyUntil = rotation + 50.
  c.t = T0 + 600;
  await v.rotateKey({ alg: 'Ed25519', kid: 't-v2' });
  c.t = T0 + 650;
  assert.equal(reason(await v.verifyEnvelope(e1)), 'valid');
  c.t = T0 + 651;
  assert.equal(reason(await v.verifyEnvelope(e1)), 'KEY_EXPIRED');

  // Grace after expiresAt for a VERIFY_ONLY key: rotate inside the post-expiry grace window.
  const c2 = clock();
  const w = createKeyRotationVault({ now: c2.now });
  await w.rotateKey({ alg: 'HS256', kid: 'g-v1', expiresAt: T0 + 1000, gracePeriodSec: 100 });
  const g1 = await w.signEnvelope({ a: 1 }, { alg: 'HS256' });
  c2.t = T0 + 1020;
  await w.rotateKey({ alg: 'HS256', kid: 'g-v2' });
  assert.equal(w.listKeys().find((k) => k.kid === 'g-v1').verifyUntil, T0 + 1120);
  assert.equal(w.listKeys().find((k) => k.kid === 'g-v1').status, 'VERIFY_ONLY');
  c2.t = T0 + 1000;
  assert.equal(reason(await w.verifyEnvelope(g1)), 'valid');
  c2.t = T0 + 1050;
  assert.equal(reason(await w.verifyEnvelope(g1)), 'valid');
  c2.t = T0 + 1100;
  assert.equal(reason(await w.verifyEnvelope(g1)), 'valid');
  c2.t = T0 + 1101;
  assert.equal(reason(await w.verifyEnvelope(g1)), 'KEY_EXPIRED');

  // Millisecond clock input is normalized.
  const m = createKeyRotationVault({ now: () => T0 * 1000 });
  await m.rotateKey({ alg: 'Ed25519', notBefore: (T0 + 5) * 1000 });
  await assert.rejects(() => m.signEnvelope({}), (e) => e.code === 'NOT_YET_VALID');

  // defaultTtlSec
  const c3 = clock();
  const d = createKeyRotationVault({ now: c3.now, defaultTtlSec: 10 });
  const dm = await d.rotateKey({ alg: 'Ed25519' });
  assert.equal(dm.expiresAt, T0 + 10);
});

test('zero private/secret leak in exportPublicKeyset and listKeys', async () => {
  const c = clock();
  const markerText = 'MARKERSECRET-7f3a9c-DO-NOT-LEAK';
  const marker = new TextEncoder().encode(markerText);
  const v = createKeyRotationVault({ now: c.now });
  await v.rotateKey({ alg: 'Ed25519', kid: 'leak-ed-1' });
  await v.rotateKey({ alg: 'HS256', kid: 'leak-hs-1', secretBytes: marker });
  await v.rotateKey({ alg: 'Ed25519', kid: 'leak-ed-2' });
  await v.rotateKey({ alg: 'HS256', kid: 'leak-hs-2', secretBytes: marker });
  await v.revokeKey('leak-hs-1', 'test');
  const ks = v.exportPublicKeyset();
  const list = v.listKeys();
  const forbidden = ['d', 'k', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'secret', 'secretBytes', 'privateKey', 'hmacKey', 'key_ops'];
  for (const obj of [ks, list, JSON.parse(JSON.stringify(ks))]) {
    const ks2 = collectKeys(obj);
    for (const f of forbidden) assert.ok(!ks2.includes(f), 'forbidden field present: ' + f);
  }
  const hex = Array.from(marker, (b) => b.toString(16).padStart(2, '0')).join('');
  const forms = [markerText, base64UrlEncode(marker), base64UrlEncode(marker).replace(/-/g, '+').replace(/_/g, '/'), hex, hex.toUpperCase(), Array.from(marker).join(',')];
  for (const s of [JSON.stringify(ks), JSON.stringify(list), JSON.stringify(v.exportPublicKeyset())]) {
    for (const f of forms) assert.ok(!s.includes(f), 'secret bytes leaked');
    assert.ok(!/"d"\s*:/.test(s));
    assert.ok(!/"k"\s*:/.test(s));
  }
  assert.equal(ks.version, '1');
  assert.equal(ks.keys.length, 2);
  assert.equal(ks.symmetricMetadata.length, 2);
  for (const k of ks.keys) {
    assert.deepEqual(Object.keys(k).sort(), ['alg', 'createdAt', 'crv', 'expiresAt', 'gracePeriodSec', 'kid', 'kty', 'notBefore', 'status', 'use', 'verifyUntil', 'x']);
  }
  assert.equal(inspectPublicKeyset(JSON.parse(JSON.stringify(ks))).valid, true);
});

test('standalone verifyEnvelopeWithPublicKeyset: valid, tampered, revoked, expired', async () => {
  const c = clock();
  const v = createKeyRotationVault({ now: c.now, defaultGracePeriodSec: 100 });
  await v.rotateKey({ alg: 'Ed25519', kid: 'p-v1', expiresAt: T0 + 5000 });
  const e1 = await v.signEnvelope({ receipt: 1 });
  c.t += 10;
  await v.rotateKey({ alg: 'Ed25519', kid: 'p-v2' });
  const e2 = await v.signEnvelope({ receipt: 2 });
  await v.rotateKey({ alg: 'HS256', kid: 'p-h1' });
  const h1 = await v.signEnvelope({ hook: 1 }, { alg: 'HS256' });

  const exported = JSON.parse(JSON.stringify(v.exportPublicKeyset()));
  assert.equal(reason(await verifyEnvelopeWithPublicKeyset(e1, exported, { now: c.t })), 'valid');
  assert.equal(reason(await verifyEnvelopeWithPublicKeyset(e2, exported, { now: c.t })), 'valid');
  assert.equal(reason(await verifyEnvelopeWithPublicKeyset({ ...e2, payload: { receipt: 3 } }, exported, { now: c.t })), 'SIGNATURE_INVALID');
  assert.equal(reason(await verifyEnvelopeWithPublicKeyset({ ...e2, kid: 'zzz' }, exported, { now: c.t })), 'UNKNOWN_KID');
  assert.equal(reason(await verifyEnvelopeWithPublicKeyset(h1, exported, { now: c.t })), 'ALG_MISMATCH');
  assert.equal(reason(await verifyEnvelopeWithPublicKeyset('bad', exported, { now: c.t })), 'INVALID_ENVELOPE');

  // Swap public key x between kids -> signature invalid.
  const swapped = JSON.parse(JSON.stringify(exported));
  const tmp = swapped.keys[0].x;
  swapped.keys[0].x = swapped.keys[1].x;
  swapped.keys[1].x = tmp;
  assert.equal(reason(await verifyEnvelopeWithPublicKeyset(e2, swapped, { now: c.t })), 'SIGNATURE_INVALID');

  // Rotation grace expiry for p-v1 in the keyset.
  assert.equal(reason(await verifyEnvelopeWithPublicKeyset(e1, exported, { now: c.t + 100 })), 'valid');
  assert.equal(reason(await verifyEnvelopeWithPublicKeyset(e1, exported, { now: c.t + 101 })), 'KEY_EXPIRED');
  // p-v1 also has expiresAt T0+5000: keyset copy with rotation grace removed still honours expiresAt + grace.
  const noRot = JSON.parse(JSON.stringify(exported));
  noRot.keys[0].verifyUntil = null;
  assert.equal(reason(await verifyEnvelopeWithPublicKeyset(e1, noRot, { now: T0 + 5000 + 100 })), 'valid');
  assert.equal(reason(await verifyEnvelopeWithPublicKeyset(e1, noRot, { now: T0 + 5000 + 101 })), 'KEY_EXPIRED');

  await v.revokeKey('p-v1', 'leak');
  const after = JSON.parse(JSON.stringify(v.exportPublicKeyset()));
  assert.equal(reason(await verifyEnvelopeWithPublicKeyset(e1, after, { now: c.t })), 'KEY_REVOKED');
  await v.retireKey('p-v2');
  const after2 = JSON.parse(JSON.stringify(v.exportPublicKeyset()));
  assert.equal(reason(await verifyEnvelopeWithPublicKeyset(e2, after2, { now: c.t })), 'KEY_RETIRED');

  // Keyset entry carrying private material fails closed.
  const unsafe = JSON.parse(JSON.stringify(exported));
  unsafe.keys[1].d = 'AAAA';
  assert.equal(reason(await verifyEnvelopeWithPublicKeyset(e2, unsafe, { now: c.t })), 'SIGNATURE_INVALID');
});

test('inspectPublicKeyset flags secret fields and malformed entries', async () => {
  const v = createKeyRotationVault({ now: () => T0 });
  await v.rotateKey({ alg: 'Ed25519' });
  await v.rotateKey({ alg: 'HS256' });
  const ks = JSON.parse(JSON.stringify(v.exportPublicKeyset()));
  const ok = inspectPublicKeyset(ks);
  assert.equal(ok.valid, true);
  assert.equal(ok.ed25519Keys, 1);
  assert.equal(ok.hs256Keys, 1);
  assert.equal(ok.byStatus.ACTIVE, 2);
  const leaked = JSON.parse(JSON.stringify(ks));
  leaked.keys[0].d = 'x';
  const bad = inspectPublicKeyset(leaked);
  assert.equal(bad.valid, false);
  assert.equal(bad.secretFieldsFound.length, 1);
  const leakedK = JSON.parse(JSON.stringify(ks));
  leakedK.symmetricMetadata[0].k = 'x';
  assert.equal(inspectPublicKeyset(leakedK).valid, false);
  assert.equal(inspectPublicKeyset([]).valid, false);
  assert.equal(inspectPublicKeyset({ version: '2', keys: [] }).valid, false);
});

test('concurrent rotations keep exactly one ACTIVE key per alg', async () => {
  const v = createKeyRotationVault({ now: () => T0 });
  await Promise.all(Array.from({ length: 10 }, (_, i) => v.rotateKey({ alg: i % 2 ? 'HS256' : 'Ed25519' })));
  assert.equal(v.listKeys({ alg: 'Ed25519', status: 'ACTIVE' }).length, 1);
  assert.equal(v.listKeys({ alg: 'HS256', status: 'ACTIVE' }).length, 1);
  assert.equal(v.listKeys().length, 10);
});

test('simulateRotation passes for both algorithms and leaks nothing', async () => {
  for (const alg of ['Ed25519', 'HS256']) {
    const r = await simulateRotation(alg);
    assert.equal(r.ok, true);
    assert.equal(r.steps.length, 7);
    const keys = collectKeys(r.keyset);
    for (const f of ['d', 'k', 'p', 'q', 'dp', 'dq', 'qi']) assert.ok(!keys.includes(f));
  }
});

test('signing rejects non-canonical payloads', async () => {
  const v = createKeyRotationVault({ now: () => T0 });
  await v.rotateKey({ alg: 'Ed25519' });
  await assert.rejects(() => v.signEnvelope({ n: NaN }), (e) => e.code === 'INVALID_PAYLOAD');
  await assert.rejects(() => v.signEnvelope({ u: undefined }), (e) => e.code === 'INVALID_PAYLOAD');
});
