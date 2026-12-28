#!/usr/bin/env node
// Offline CLI for x402-key-rotation-vault. Zero network calls. Never prints secrets or private key material.
// Node-only file IO lives here, not in src/.
import { readFileSync } from 'node:fs';
import {
  VERSION,
  inspectPublicKeyset,
  verifyEnvelopeWithPublicKeyset,
  simulateRotation,
  toEpochSeconds,
} from '../built/index.js';

const HELP = `x402-keys ${VERSION} - offline key rotation keyset inspector, envelope verifier and rotation simulation

Usage:
  x402-keys inspect-keyset    --input <keyset.json> [--json]
  x402-keys verify-envelope   --keyset <keyset.json> --envelope <envelope.json> [--now <iso-or-epoch>] [--json]
  x402-keys simulate-rotation [--alg Ed25519|HS256|both] [--json]
  x402-keys --help | --version

Commands:
  inspect-keyset     Validate and summarize a public keyset (counts by status and alg). Fails with
                     exit 1 if any private "d" or symmetric "k" secret field is present.
  verify-envelope    Verify an Ed25519 envelope against a public keyset JSON (offline).
  simulate-rotation  Run the offline zero-downtime lifecycle: create v1 -> sign/verify v1 ->
                     rotate to v2 -> verify v1 and v2 -> revoke v1 -> reject v1 -> export keyset.
                     Zero network calls; never prints secrets.

Exit codes: 0 success, 1 invalid/rejected/failed, 2 usage or file error.
`;

function parseArgs(argv) {
  const opts = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--help' || a === '-h') opts.help = true;
    else if (a === '--version' || a === '-V') opts.version = true;
    else if (a === '--json') opts.json = true;
    else if (a === '--input' || a === '--keyset' || a === '--envelope' || a === '--now' || a === '--alg') {
      const v = argv[++i];
      if (v === undefined || v.startsWith('--')) return { error: 'missing value for ' + a };
      opts[a.slice(2)] = v;
    } else if (a.startsWith('-')) return { error: 'unknown option ' + a };
    else opts._.push(a);
  }
  return opts;
}

function out(opts, obj, text) {
  if (opts.json) process.stdout.write(JSON.stringify(obj, null, 2) + '\n');
  else process.stdout.write(text);
}

function readJson(path) {
  let txt;
  try {
    txt = readFileSync(path, 'utf8');
  } catch {
    return { error: 'cannot read file: ' + path };
  }
  try {
    return { value: JSON.parse(txt) };
  } catch {
    return { error: 'invalid JSON in file: ' + path, invalidJson: true };
  }
}

function parseNow(s) {
  if (/^-?\d+(\.\d+)?$/.test(s)) return toEpochSeconds(Number(s));
  const ms = Date.parse(s);
  if (Number.isNaN(ms)) return null;
  return Math.floor(ms / 1000);
}

async function main() {
  const argv = process.argv.slice(2);
  const opts = parseArgs(argv);
  if (opts.error) {
    process.stderr.write('error: ' + opts.error + '\n');
    return 2;
  }
  if (opts.version) {
    process.stdout.write(VERSION + '\n');
    return 0;
  }
  const cmd = opts._[0];
  if (opts.help || !cmd) {
    process.stdout.write(HELP);
    return opts.help ? 0 : 2;
  }
  if (opts._.length > 1) {
    process.stderr.write('error: unexpected argument ' + opts._[1] + '\n');
    return 2;
  }

  if (cmd === 'inspect-keyset') {
    if (!opts.input) { process.stderr.write('error: inspect-keyset requires --input <keyset.json>\n'); return 2; }
    const r = readJson(opts.input);
    if (r.error) {
      process.stderr.write('error: ' + r.error + '\n');
      return r.invalidJson ? 1 : 2;
    }
    const insp = inspectPublicKeyset(r.value);
    const summary = {
      valid: insp.valid,
      totalKeys: insp.totalKeys,
      ed25519Keys: insp.ed25519Keys,
      hs256Keys: insp.hs256Keys,
      byStatus: insp.byStatus,
      byAlg: insp.byAlg,
      secretFieldsFound: insp.secretFieldsFound,
      errors: insp.errors,
    };
    let text = (insp.valid ? 'OK' : 'INVALID') + ': ' + insp.totalKeys + ' keys (Ed25519 ' + insp.ed25519Keys + ', HS256 ' + insp.hs256Keys + ')\n';
    text += 'byStatus: ' + JSON.stringify(insp.byStatus) + '\n';
    text += 'secretFieldsFound: ' + insp.secretFieldsFound.length + '\n';
    for (const e of insp.errors) text += 'error: ' + e + '\n';
    out(opts, summary, text);
    return insp.valid ? 0 : 1;
  }

  if (cmd === 'verify-envelope') {
    if (!opts.keyset || !opts.envelope) { process.stderr.write('error: verify-envelope requires --keyset <keyset.json> and --envelope <envelope.json>\n'); return 2; }
    let now;
    if (opts.now !== undefined) {
      now = parseNow(opts.now);
      if (now === null) { process.stderr.write('error: --now must be ISO-8601 or epoch seconds/milliseconds\n'); return 2; }
    }
    const ks = readJson(opts.keyset);
    if (ks.error) { process.stderr.write('error: ' + ks.error + '\n'); return ks.invalidJson ? 1 : 2; }
    const ev = readJson(opts.envelope);
    if (ev.error) { process.stderr.write('error: ' + ev.error + '\n'); return ev.invalidJson ? 1 : 2; }
    const insp = inspectPublicKeyset(ks.value);
    if (insp.secretFieldsFound.length) {
      out(opts, { valid: false, reason: 'UNSAFE_KEYSET', secretFieldsFound: insp.secretFieldsFound }, 'REJECTED: UNSAFE_KEYSET (secret fields present)\n');
      return 1;
    }
    const res = await verifyEnvelopeWithPublicKeyset(ev.value, ks.value, now === undefined ? {} : { now });
    if (res.valid) {
      out(opts, { valid: true, kid: res.kid, alg: res.alg, status: res.status, iat: res.iat }, 'VALID: kid=' + res.kid + ' alg=' + res.alg + ' status=' + res.status + '\n');
      return 0;
    }
    out(opts, { valid: false, reason: res.reason, kid: res.kid ?? null }, 'REJECTED: ' + res.reason + '\n');
    return 1;
  }

  if (cmd === 'simulate-rotation') {
    const alg = opts.alg ?? 'both';
    if (!['Ed25519', 'HS256', 'both'].includes(alg)) { process.stderr.write('error: --alg must be Ed25519, HS256 or both\n'); return 2; }
    const algs = alg === 'both' ? ['Ed25519', 'HS256'] : [alg];
    const results = [];
    for (const a of algs) results.push(await simulateRotation(a));
    const ok = results.every((r) => r.ok);
    let text = '';
    for (const r of results) {
      text += '== ' + r.alg + ' ==\n';
      for (const s of r.steps) text += (s.ok ? 'PASS' : 'FAIL') + ' ' + s.step + '. ' + s.name + ' [' + s.detail + ']\n';
    }
    text += ok ? 'SIMULATION OK\n' : 'SIMULATION FAILED\n';
    out(opts, { ok, results: results.map((r) => ({ alg: r.alg, ok: r.ok, steps: r.steps, keyset: r.keyset })) }, text);
    return ok ? 0 : 1;
  }

  process.stderr.write('error: unknown command ' + cmd + '\n');
  return 2;
}

main().then((code) => { process.exitCode = code; }, (err) => {
  process.stderr.write('error: ' + (err && err.code ? err.code : 'unexpected failure') + '\n');
  process.exitCode = 1;
});
