// Standalone CLI tests for x402-key-rotation-vault. Offline, spawns the local bin only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createKeyRotationVault } from '../built/index.js';

const BIN = fileURLToPath(new URL('../bin/x402-keys.js', import.meta.url));
const dir = mkdtempSync(join(tmpdir(), 'pp65-cli-'));
const run = (...args) => spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8' });
const T0 = 1_800_000_000;

async function fixture() {
  const c = { t: T0 };
  const v = createKeyRotationVault({ now: () => c.t, defaultGracePeriodSec: 3600 });
  await v.rotateKey({ alg: 'Ed25519', kid: 'cli-v1' });
  const e1 = await v.signEnvelope({ receipt: 'cli', amountAtomic: '9007199254740993123456' });
  c.t += 10;
  await v.rotateKey({ alg: 'Ed25519', kid: 'cli-v2' });
  await v.rotateKey({ alg: 'HS256', kid: 'cli-h1', secretBytes: new TextEncoder().encode('CLI-MARKER-SECRET-0123456789abcdef') });
  const ks = JSON.parse(JSON.stringify(v.exportPublicKeyset()));
  return { v, c, e1, ks };
}
function write(name, obj) {
  const p = join(dir, name);
  writeFileSync(p, typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2));
  return p;
}
function assertNoSecrets(text) {
  assert.ok(!/"d"\s*:/.test(text), 'private d field in output');
  assert.ok(!/"k"\s*:/.test(text), 'symmetric k field in output');
  assert.ok(!text.includes('CLI-MARKER-SECRET'), 'marker secret in output');
  assert.ok(!text.includes('PRIVATE KEY'));
}

test('CLI --help and --version', () => {
  const h = run('--help');
  assert.equal(h.status, 0);
  assert.match(h.stdout, /inspect-keyset/);
  assert.match(h.stdout, /verify-envelope/);
  assert.match(h.stdout, /simulate-rotation/);
  assert.equal(run('-h').status, 0);
  const v = run('--version');
  assert.equal(v.status, 0);
  assert.equal(v.stdout.trim(), '1.0.0');
  assert.equal(run('-V').stdout.trim(), '1.0.0');
  assert.equal(run().status, 2);
  assert.equal(run('bogus').status, 2);
});

test('CLI inspect-keyset: valid 0, leaked d 1, missing file 2', async () => {
  const { ks } = await fixture();
  const ok = run('inspect-keyset', '--input', write('ks.json', ks), '--json');
  assert.equal(ok.status, 0);
  const s = JSON.parse(ok.stdout);
  assert.equal(s.valid, true);
  assert.equal(s.ed25519Keys, 2);
  assert.equal(s.hs256Keys, 1);
  assertNoSecrets(ok.stdout);
  assert.equal(run('inspect-keyset', '--input', join(dir, 'ks.json')).status, 0);

  const leaked = JSON.parse(JSON.stringify(ks));
  leaked.keys[0].d = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
  const bad = run('inspect-keyset', '--input', write('leak.json', leaked), '--json');
  assert.equal(bad.status, 1);
  assert.equal(JSON.parse(bad.stdout).secretFieldsFound.length, 1);
  assert.ok(!bad.stdout.includes('AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'));

  const leakedK = JSON.parse(JSON.stringify(ks));
  leakedK.symmetricMetadata[0].k = 'c2VjcmV0';
  assert.equal(run('inspect-keyset', '--input', write('leakk.json', leakedK)).status, 1);

  assert.equal(run('inspect-keyset', '--input', join(dir, 'missing.json')).status, 2);
  assert.equal(run('inspect-keyset').status, 2);
  assert.equal(run('inspect-keyset', '--input', write('bad.json', '{not json')).status, 1);
});

test('CLI verify-envelope: valid 0, tampered 1, bad args 2', async () => {
  const { e1, ks, v, c } = await fixture();
  const ksp = write('vks.json', ks);
  const ok = run('verify-envelope', '--keyset', ksp, '--envelope', write('e1.json', e1), '--now', String(c.t), '--json');
  assert.equal(ok.status, 0);
  assert.equal(JSON.parse(ok.stdout).kid, 'cli-v1');
  assert.equal(run('verify-envelope', '--keyset', ksp, '--envelope', join(dir, 'e1.json'), '--now', new Date(c.t * 1000).toISOString()).status, 0);

  const tam = run('verify-envelope', '--keyset', ksp, '--envelope', write('tam.json', { ...e1, payload: { receipt: 'forged' } }), '--now', String(c.t), '--json');
  assert.equal(tam.status, 1);
  assert.equal(JSON.parse(tam.stdout).reason, 'SIGNATURE_INVALID');

  await v.revokeKey('cli-v1', 'cli test');
  const rev = run('verify-envelope', '--keyset', write('rev.json', v.exportPublicKeyset()), '--envelope', join(dir, 'e1.json'), '--now', String(c.t), '--json');
  assert.equal(rev.status, 1);
  assert.equal(JSON.parse(rev.stdout).reason, 'KEY_REVOKED');

  assert.equal(run('verify-envelope', '--keyset', ksp).status, 2);
  assert.equal(run('verify-envelope', '--keyset', ksp, '--envelope', join(dir, 'e1.json'), '--now', 'not-a-time').status, 2);
  assert.equal(run('verify-envelope', '--keyset', join(dir, 'nope.json'), '--envelope', join(dir, 'e1.json')).status, 2);
  assert.equal(run('verify-envelope', '--keyset', ksp, '--envelope', join(dir, 'missing-env.json')).status, 2);
});

test('CLI simulate-rotation: Ed25519, HS256, both exit 0 with no secrets', () => {
  for (const alg of ['Ed25519', 'HS256', 'both']) {
    const r = run('simulate-rotation', '--alg', alg);
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.match(r.stdout, /SIMULATION OK/);
    assertNoSecrets(r.stdout);
    const j = run('simulate-rotation', '--alg', alg, '--json');
    assert.equal(j.status, 0);
    const parsed = JSON.parse(j.stdout);
    assert.equal(parsed.ok, true);
    assert.equal(parsed.results.length, alg === 'both' ? 2 : 1);
    assertNoSecrets(j.stdout);
  }
  assert.equal(run('simulate-rotation').status, 0);
  assert.equal(run('simulate-rotation', '--alg', 'RSA').status, 2);
});
