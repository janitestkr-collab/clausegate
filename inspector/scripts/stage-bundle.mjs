#!/usr/bin/env node
/**
 * Stages a verified ClauseGate v1 evidence bundle into inspector/public/bundles/
 * with a digest-addressed filename and pins its expected SHA-256 in
 * inspector/src/bundle-manifest.ts.
 *
 * Usage:
 *   node scripts/stage-bundle.mjs --bundle <path-to-clausegate.v1.json>
 *   node scripts/stage-bundle.mjs --reset
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const inspectorRoot = path.resolve(__dirname, '..');
const manifestPath = path.join(inspectorRoot, 'src', 'bundle-manifest.ts');
const bundlesDir = path.join(inspectorRoot, 'public', 'bundles');

const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function canonicalizeJcs(value, depth = 0) {
  if (depth > 64) throw new Error('JSON depth exceeds canonicalization limit');
  if (value === null) return 'null';
  const kind = typeof value;
  if (kind === 'boolean') return value ? 'true' : 'false';
  if (kind === 'number') {
    if (!Number.isFinite(value)) throw new Error('Non-finite number');
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (kind === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalizeJcs(v, depth + 1)).join(',')}]`;
  }
  if (kind === 'object') {
    const keys = Object.keys(value).filter((k) => value[k] !== undefined);
    for (const k of keys) {
      if (DANGEROUS_KEYS.has(k)) throw new Error(`Forbidden key: ${k}`);
    }
    keys.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJcs(value[k], depth + 1)}`).join(',')}}`;
  }
  throw new Error(`Unsupported value type: ${kind}`);
}

function writeManifest(manifest) {
  const formatVal = (v) => (v === null ? 'null' : JSON.stringify(v));
  const content = `export interface PublishedBundleManifest {
  readonly url: string | null;
  readonly expectedSha256: string | null;
  readonly runId: string | null;
  readonly commit: string | null;
}

/**
 * Build-time pointer to the sealed CI evidence bundle.
 * Updated by \`scripts/stage-bundle.mjs\` before a production deploy.
 * Never embeds synthetic sample data in production source.
 */
export const PUBLISHED_BUNDLE: PublishedBundleManifest = {
  url: ${formatVal(manifest.url)},
  expectedSha256: ${formatVal(manifest.expectedSha256)},
  runId: ${formatVal(manifest.runId)},
  commit: ${formatVal(manifest.commit)},
};
`;
  fs.writeFileSync(manifestPath, content, 'utf8');
}

function resetStage() {
  if (fs.existsSync(bundlesDir)) {
    fs.rmSync(bundlesDir, { recursive: true, force: true });
  }
  writeManifest({
    url: null,
    expectedSha256: null,
    runId: null,
    commit: null,
  });
  console.log('Reset bundle manifest to unstaged state (url: null).');
}

function stageBundle(bundlePath) {
  const abs = path.resolve(bundlePath);
  const rawBytes = fs.readFileSync(abs);
  if (rawBytes.byteLength > 2 * 1024 * 1024) {
    throw new Error(`Bundle exceeds 2 MiB (${rawBytes.byteLength} bytes)`);
  }
  const rawText = new TextDecoder('utf-8', { fatal: true }).decode(rawBytes);
  const parsed = JSON.parse(rawText);

  if (parsed?.schema !== 'clausegate.v1' || parsed?.payload?.schemaVersion !== 1) {
    throw new Error('Invalid bundle schema or schemaVersion');
  }
  const canonical = canonicalizeJcs(parsed.payload);
  const computedSha = crypto
    .createHash('sha256')
    .update(Buffer.from(canonical, 'utf8'))
    .digest('hex');

  if (computedSha !== parsed.sha256) {
    throw new Error(
      `Bundle JCS SHA-256 mismatch: file=${parsed.sha256} computed=${computedSha}`,
    );
  }

  fs.mkdirSync(bundlesDir, { recursive: true });
  for (const existing of fs.readdirSync(bundlesDir)) {
    if (existing.endsWith('.json')) {
      fs.rmSync(path.join(bundlesDir, existing), { force: true });
    }
  }

  const fileName = `clausegate-${computedSha.slice(0, 16)}.v1.json`;
  const destPath = path.join(bundlesDir, fileName);
  fs.writeFileSync(destPath, rawBytes);

  const manifest = {
    url: `/bundles/${fileName}`,
    expectedSha256: computedSha,
    runId: String(parsed.payload.run.id),
    commit: String(parsed.payload.run.commit),
  };
  writeManifest(manifest);
  console.log(`Staged ${fileName} (sha256=${computedSha})`);
}

const args = process.argv.slice(2);
if (args.includes('--reset')) {
  resetStage();
} else {
  const idx = args.indexOf('--bundle');
  const bundlePath = idx >= 0 ? args[idx + 1] : null;
  if (!bundlePath) {
    console.error('Usage: node scripts/stage-bundle.mjs --bundle <file> | --reset');
    process.exit(2);
  }
  stageBundle(bundlePath);
}
