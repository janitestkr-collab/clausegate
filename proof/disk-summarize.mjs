#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const U64_DEC_RE = /^\d+$/;

function parseNonNegBigInt(raw) {
  if (typeof raw !== 'string' && typeof raw !== 'number' && typeof raw !== 'bigint') {
    return null;
  }
  const s = String(raw).trim();
  if (!U64_DEC_RE.test(s)) return null;
  return BigInt(s);
}

/**
 * Summarizes 2s disk monitor samples + checkpoints, deduplicating /, /var/lib/docker, /tmp
 * by device ID. Preserves genuine free == 0 samples (P1-6) instead of dropping them.
 */
export function summarizeDiskSamples({
  startMeta,
  logText = '',
  checkpoints = [],
  budgetDeltaBytes = '12000000000',
  minHeadroomBytes = '1000000000',
}) {
  const budgetDelta = BigInt(budgetDeltaBytes);
  const minHeadroom = BigInt(minHeadroomBytes);
  const devices = new Map();

  const registerSample = (devId, freeBytes) => {
    if (freeBytes === null || freeBytes < 0n) return;
    const key = String(devId);
    const cur = devices.get(key);
    if (!cur) {
      devices.set(key, { startFree: freeBytes, minFree: freeBytes });
    } else if (freeBytes < cur.minFree) {
      cur.minFree = freeBytes;
    }
  };

  registerSample(startMeta.root.dev, parseNonNegBigInt(startMeta.root.startFree));
  registerSample(startMeta.docker.dev, parseNonNegBigInt(startMeta.docker.startFree));
  registerSample(startMeta.tmp.dev, parseNonNegBigInt(startMeta.tmp.startFree));

  for (const rawLine of String(logText).split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const parts = line.split(/\s+/);
    const rootB = parseNonNegBigInt(parts[1]);
    const dockerB = parseNonNegBigInt(parts[2]);
    const tmpB = parseNonNegBigInt(parts[3]);
    const dRoot = parts[4] || String(startMeta.root.dev);
    const dDocker = parts[5] || String(startMeta.docker.dev);
    const dTmp = parts[6] || String(startMeta.tmp.dev);
    registerSample(dRoot, rootB);
    registerSample(dDocker, dockerB);
    registerSample(dTmp, tmpB);
  }

  for (const cp of checkpoints) {
    if (!cp || typeof cp !== 'object') continue;
    registerSample(startMeta.root.dev, parseNonNegBigInt(cp.rootFreeBytes));
    registerSample(startMeta.docker.dev, parseNonNegBigInt(cp.dockerFreeBytes));
    registerSample(startMeta.tmp.dev, parseNonNegBigInt(cp.tmpFreeBytes));
  }

  let totalPeakDelta = 0n;
  let globalMinFree = null;
  for (const [, info] of devices) {
    const delta = info.startFree > info.minFree ? info.startFree - info.minFree : 0n;
    totalPeakDelta += delta;
    if (globalMinFree === null || info.minFree < globalMinFree) {
      globalMinFree = info.minFree;
    }
  }
  const minFree = globalMinFree ?? 0n;
  const withinBudget = devices.size > 0 && totalPeakDelta <= budgetDelta && minFree >= minHeadroom;
  return {
    peakDeltaBytes: totalPeakDelta.toString(),
    minFreeBytes: minFree.toString(),
    withinBudget,
    checkpoints,
  };
}

function main() {
  const [logFile, cpFile, outFile] = process.argv.slice(2);
  if (!logFile || !cpFile || !outFile) {
    console.error('Usage: disk-summarize.mjs <disk.log> <checkpoints.jsonl> <summary.json>');
    process.exit(2);
  }
  const startRaw = fs.readFileSync(`${logFile}.start`, 'utf8').trim();
  const startMeta = JSON.parse(startRaw);
  const logText = fs.existsSync(logFile) ? fs.readFileSync(logFile, 'utf8') : '';
  const checkpoints = fs.existsSync(cpFile)
    ? fs
        .readFileSync(cpFile, 'utf8')
        .trim()
        .split(/\r?\n/)
        .filter(Boolean)
        .map((l) => JSON.parse(l))
    : [];

  const summary = summarizeDiskSamples({
    startMeta,
    logText,
    checkpoints,
    budgetDeltaBytes: process.env.CG_DISK_BUDGET_DELTA_BYTES || '12000000000',
    minHeadroomBytes: process.env.CG_DISK_MIN_HEADROOM_BYTES || '1000000000',
  });
  fs.writeFileSync(outFile, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');
  if (!summary.withinBudget) {
    console.error('DISK BUDGET EXCEEDED:', summary);
    process.exit(1);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main();
}
