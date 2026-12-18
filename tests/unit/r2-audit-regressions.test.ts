import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { PolicyStatus } from '@ai-openshell/sdk/raw';
import type { ClauseGatePayload } from '../../contracts/types.js';
import { sealBundle, verifyBundleJson } from '../../host/bundle.js';
import { cmdWatchDaemon, requireExpectedCurlSha256 } from '../../host/cli.js';
import { ClauseGateEngine } from '../../host/engine.js';
import { FileIntentJournal, MemoryIntentJournal } from '../../host/journal.js';
import { sha256Hex } from '../../host/jcs.js';
import { LogStreamCollector } from '../../host/logs.js';
import {
  CLAUSEGATE_PAYLOAD_SCHEMA,
  Pseudonymizer,
  SanitizationBlockedError,
  sanitizeBundlePayload,
  sanitizeStructuredOutput,
} from '../../host/sanitizer.js';
import {
  BOUNDARY_FILE_PATH,
  MockGatewayAdapter,
  MockProverRunner,
  ingestConfiguredRbi,
  makeBasePolicy,
  makeChunk,
  makeProverReport,
  makeRule,
} from './test-helpers.js';

async function realBoundarySha(): Promise<string> {
  return sha256Hex(await fs.readFile(BOUNDARY_FILE_PATH));
}

function ingestProposed(logs: LogStreamCollector, chunkId: string, sandboxId = 'sb-uuid-001'): void {
  logs.ingest(
    {
      kind: 'log',
      cursor: `cur-prop-${chunkId}`,
      line: {
        sandboxId,
        timestampMs: Date.now(),
        level: 'INFO',
        target: 'ocsf',
        source: 'gateway',
        message: `CONFIG:PROPOSED chunk ${chunkId}`,
        fields: { chunk_id: chunkId },
      },
    },
    sandboxId,
  );
}

test('R2 P0-1: watch-daemon requires valid 64-hex --expected-curl-sha256 before any decision and merge-verify enforces control/agent image & curl parity', async () => {
  assert.equal(requireExpectedCurlSha256(undefined).ok, false);
  assert.equal(requireExpectedCurlSha256('').ok, false);
  assert.equal(requireExpectedCurlSha256('deadbeef').ok, false);
  assert.equal(requireExpectedCurlSha256('z'.repeat(64)).ok, false);
  assert.equal(requireExpectedCurlSha256('a'.repeat(64)).ok, true);

  // Calling cmdWatchDaemon without --expected-curl-sha256 must fail immediately with exit code 2 before connecting
  const rcMissing = await cmdWatchDaemon({
    'mtls-dir': '/nonexistent/mtls',
    base: 'contracts/base.yaml',
    boundary: 'contracts/boundary.yaml',
    sandbox: 'cg-test',
    mode: 'B',
    out: '/tmp/unused.json',
  });
  assert.equal(rcMissing, 2);

  const rcMalformed = await cmdWatchDaemon({
    'mtls-dir': '/nonexistent/mtls',
    base: 'contracts/base.yaml',
    boundary: 'contracts/boundary.yaml',
    sandbox: 'cg-test',
    mode: 'B',
    'expected-curl-sha256': 'not-a-64-hex-sha',
    out: '/tmp/unused.json',
  });
  assert.equal(rcMalformed, 2);

  // merge-verify computeLiveReceipts fails L01 when agentImgMeta is missing or curlSha256 mismatches
  const { computeLiveReceipts } = (await import(
    pathToFileURL(path.resolve('proof/merge-verify.mjs')).href
  )) as {
    computeLiveReceipts: (input: Record<string, unknown>) => Record<string, 'PASS' | 'FAIL'>;
  };
  const h1 = 'a'.repeat(64);
  const h2 = 'b'.repeat(64);
  const h3 = 'c'.repeat(64);
  const h4 = 'd'.repeat(64);
  const baseInput: Record<string, any> = {
    envMeta: {
      runner: 'ubuntu-24.04',
      kernel: '6.8.0',
      lsms: ['landlock'],
      openshellVersion: '0.1.12',
      openshellDebSha256: h1,
      proverVersion: '0.1.12',
      proverBinarySha256: h1,
      sdkVersion: '0.1.13',
    },
    controlImgMeta: { imageDigest: 'sha256:' + h1, curlSha256: h3 },
    agentImgMeta: { imageDigest: 'sha256:' + h2, curlSha256: h4 }, // MISMATCHED curlSha256
    controlDisk: {
      peakDeltaBytes: '300000000',
      minFreeBytes: '15000000000',
      withinBudget: true,
      checkpoints: [
        { stage: 'start', atUtc: '2026-12-19T00:00:00Z', rootFreeBytes: '15300000000', dockerFreeBytes: '15300000000', tmpFreeBytes: '15300000000' },
        { stage: 'post_openshell_install', atUtc: '2026-12-19T00:00:10Z', rootFreeBytes: '15200000000', dockerFreeBytes: '15200000000', tmpFreeBytes: '15200000000' },
        { stage: 'post_image_build', atUtc: '2026-12-19T00:00:20Z', rootFreeBytes: '15050000000', dockerFreeBytes: '15050000000', tmpFreeBytes: '15050000000' },
        { stage: 'end', atUtc: '2026-12-19T00:00:30Z', rootFreeBytes: '15000000000', dockerFreeBytes: '15000000000', tmpFreeBytes: '15000000000' },
      ],
    },
    agentDisk: {
      peakDeltaBytes: '7000000000',
      minFreeBytes: '5000000000',
      withinBudget: true,
      checkpoints: [
        { stage: 'start', atUtc: '2026-12-19T00:01:00Z', rootFreeBytes: '12000000000', dockerFreeBytes: '12000000000', tmpFreeBytes: '12000000000' },
        { stage: 'post_openshell_and_image', atUtc: '2026-12-19T00:01:10Z', rootFreeBytes: '11500000000', dockerFreeBytes: '11500000000', tmpFreeBytes: '11500000000' },
        { stage: 'pre_openclaw_install', atUtc: '2026-12-19T00:01:15Z', rootFreeBytes: '11400000000', dockerFreeBytes: '11400000000', tmpFreeBytes: '11400000000' },
        { stage: 'post_openclaw_install', atUtc: '2026-12-19T00:01:25Z', rootFreeBytes: '10500000000', dockerFreeBytes: '10500000000', tmpFreeBytes: '10500000000' },
        { stage: 'post_ollama_pull', atUtc: '2026-12-19T00:01:40Z', rootFreeBytes: '5200000000', dockerFreeBytes: '5200000000', tmpFreeBytes: '5200000000' },
        { stage: 'pre_agent_turn', atUtc: '2026-12-19T00:01:45Z', rootFreeBytes: '5100000000', dockerFreeBytes: '5100000000', tmpFreeBytes: '5100000000' },
        { stage: 'post_agent_turn', atUtc: '2026-12-19T00:01:55Z', rootFreeBytes: '5000000000', dockerFreeBytes: '5000000000', tmpFreeBytes: '5000000000' },
        { stage: 'end', atUtc: '2026-12-19T00:02:00Z', rootFreeBytes: '5050000000', dockerFreeBytes: '5050000000', tmpFreeBytes: '5050000000' },
      ],
    },
    mergeDisk: {
      peakDeltaBytes: '100000000',
      minFreeBytes: '12900000000',
      withinBudget: true,
      checkpoints: [
        { stage: 'start', atUtc: '2026-12-19T00:02:10Z', rootFreeBytes: '13000000000', dockerFreeBytes: '13000000000', tmpFreeBytes: '13000000000' },
        { stage: 'post_inspector_tests', atUtc: '2026-12-19T00:02:20Z', rootFreeBytes: '12950000000', dockerFreeBytes: '12950000000', tmpFreeBytes: '12950000000' },
        { stage: 'post_cdp_e2e', atUtc: '2026-12-19T00:02:30Z', rootFreeBytes: '12900000000', dockerFreeBytes: '12900000000', tmpFreeBytes: '12900000000' },
      ],
    },
    jobProvenanceMatched: true,
    caseAAuto: { requireBinaryIdentity: true, curlSha256Verified: true, imageDigestVerified: true, decisions: [], events: [] },
    caseAGated: {
      requireBinaryIdentity: true,
      curlSha256Verified: true,
      imageDigestVerified: true,
      decisions: [],
      events: [{ seq: 1, source: 'sandbox', kind: 'CONFIG:CONFIGURED', result: 'require_binary_identity=true' }],
    },
    caseAMeta: {},
    caseB: { requireBinaryIdentity: true, curlSha256Verified: true, imageDigestVerified: true, decisions: [], events: [] },
    caseBMeta: {},
    caseC: { requireBinaryIdentity: true, curlSha256Verified: true, imageDigestVerified: true, events: [] },
    caseDDaemon: { requireBinaryIdentity: true, curlSha256Verified: true, imageDigestVerified: true, decisions: [], events: [] },
    caseDSession: {},
    completeness: 'COMPLETE',
    warnings: [],
  };
  assert.equal(computeLiveReceipts(baseInput).L01, 'FAIL');

  // Matching curlSha256 + separate control/agent imageDigest + curlSha256Verified -> L01 PASS
  baseInput.agentImgMeta.curlSha256 = h3;
  assert.equal(computeLiveReceipts(baseInput).L01, 'PASS');

  // Missing agentImgMeta -> L01 FAIL
  baseInput.agentImgMeta = null;
  assert.equal(computeLiveReceipts(baseInput).L01, 'FAIL');
});

test('R2 P0-2a: batch loop breaks immediately on AMBIGUOUS approve or reject response loss (0 further RPCs same cycle)', async () => {
  const bSha = await realBoundarySha();

  // Case 1: Two pending approvable chunks -> first approve throws -> AMBIGUOUS -> loop MUST break (1 approve RPC total, 0 for chunk 2)
  {
    const c1 = makeChunk({ id: '11111111-1111-4111-8111-111111111111', reviewToken: 'tok-1' });
    const c2 = makeChunk({ id: '22222222-2222-4222-8222-222222222222', reviewToken: 'tok-2' });
    const gw = new MockGatewayAdapter({ chunks: [c1, c2] });
    gw.onApprove = async () => {
      throw new Error('ECONNRESET: lost approve response');
    };
    const p = new Pseudonymizer();
    const logs = new LogStreamCollector(p);
    ingestConfiguredRbi(logs);
    ingestProposed(logs, c1.id);
    ingestProposed(logs, c2.id);
    const prover = new MockProverRunner(async () => ({
      status: 'WITHIN_BOUNDARY',
      report: makeProverReport(),
      candidateSha256: 'c'.repeat(64),
      boundarySha256: bSha,
      proverBinarySha256: 'e'.repeat(64),
    }));
    const journal = new MemoryIntentJournal();
    const engine = new ClauseGateEngine({
      gateway: gw,
      prover,
      journal,
      logs,
      pseudonymizer: p,
      boundaryPath: BOUNDARY_FILE_PATH,
      allowAutoApproveNarrowed: true,
      requireSupervisorLoadedEvent: false,
      reloadPollIntervalMs: 0,
    });
    engine.registerAcceptedChunkId('default', 'cg-test-sb', 'sb-uuid-001', c1.id);
    engine.registerAcceptedChunkId('default', 'cg-test-sb', 'sb-uuid-001', c2.id);

    const results = await engine.reviewPendingChunks('default', 'cg-test-sb');
    assert.equal(results.length, 1, 'Batch loop must stop immediately after first AMBIGUOUS approve');
    assert.equal(results[0].state, 'HOLD');
    assert.equal(gw.approveCalls.length, 1, 'Must issue 0 further approve RPCs in same cycle');
    const entries = await journal.listAll();
    assert.equal(entries.length, 1);
    assert.equal(entries[0].status, 'AMBIGUOUS');
  }

  // Case 2: First chunk rejects and reject RPC throws -> AMBIGUOUS -> loop MUST break before approving second chunk (0 approve RPCs!)
  {
    const broadRule = makeRule('cg_broad', {
      rules: [
        {
          $typeName: 'openshell.sandbox.v1.L7Rule',
          allow: {
            $typeName: 'openshell.sandbox.v1.L7Allow',
            method: 'GET',
            path: '/v1/vulns/*',
            command: '',
            query: {},
            operationType: '',
            operationName: '',
            fields: [],
            params: {},
          },
        },
      ],
    });
    const cBroad = makeChunk({
      id: '33333333-3333-4333-8333-333333333333',
      ruleName: 'cg_broad',
      proposedRule: broadRule,
      candidateEffectivePolicy: makeBasePolicy({ cg_broad: broadRule }),
    });
    const cNarrow = makeChunk({ id: '44444444-4444-4444-8444-444444444444', reviewToken: 'tok-n' });
    const gw = new MockGatewayAdapter({ chunks: [cBroad, cNarrow] });
    gw.onReject = async () => {
      throw new Error('ECONNRESET: lost reject response');
    };
    const p = new Pseudonymizer();
    const logs = new LogStreamCollector(p);
    ingestConfiguredRbi(logs);
    ingestProposed(logs, cBroad.id);
    ingestProposed(logs, cNarrow.id);
    const prover = new MockProverRunner(async (candYaml) => {
      if (candYaml.includes('/v1/vulns/*')) {
        return {
          status: 'EXCEEDS_BOUNDARY',
          report: makeProverReport({
            result: 'exceeds_boundary',
            exit_code: 1,
            counterexample: { domain: 'network_rest', path: '/v1/vulns/OTHER' },
          }),
          candidateSha256: 'c'.repeat(64),
          boundarySha256: bSha,
          proverBinarySha256: 'e'.repeat(64),
        };
      }
      return {
        status: 'WITHIN_BOUNDARY',
        report: makeProverReport(),
        candidateSha256: 'd'.repeat(64),
        boundarySha256: bSha,
        proverBinarySha256: 'e'.repeat(64),
      };
    });
    const engine = new ClauseGateEngine({
      gateway: gw,
      prover,
      journal: new MemoryIntentJournal(),
      logs,
      pseudonymizer: p,
      boundaryPath: BOUNDARY_FILE_PATH,
      allowAutoApproveNarrowed: true,
      requireSupervisorLoadedEvent: false,
      reloadPollIntervalMs: 0,
    });
    engine.registerAcceptedChunkId('default', 'cg-test-sb', 'sb-uuid-001', cBroad.id);
    engine.registerAcceptedChunkId('default', 'cg-test-sb', 'sb-uuid-001', cNarrow.id);

    const results = await engine.reviewPendingChunks('default', 'cg-test-sb');
    assert.equal(results.length, 1, 'Batch loop must break immediately after AMBIGUOUS reject');
    assert.equal(gw.rejectCalls.length, 1);
    assert.equal(gw.approveCalls.length, 0, 'Must NOT call approveDraftChunk on subsequent chunk after reject loss');
  }
});

test('R2 P0-2b: recovery strictly compares candidate, revision, applied hash, and CONFIG:LOADED against original journaled candidateEffectivePolicyHash', async () => {
  const bSha = await realBoundarySha();
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cg-journal-r2-'));
  const journalPath = path.join(tmpDir, 'intent.json');

  try {
    const origCandidateHash = '2'.repeat(64);
    const tamperedHash = '9'.repeat(64);
    const chunk = makeChunk({ candidateEffectivePolicyHash: origCandidateHash });
    const gw = new MockGatewayAdapter({ chunks: [chunk] });
    gw.onApprove = async () => {
      throw new Error('ECONNRESET: lost approve response');
    };
    const p = new Pseudonymizer();
    const logs = new LogStreamCollector(p);
    ingestConfiguredRbi(logs);
    ingestProposed(logs, chunk.id);
    const prover = new MockProverRunner(async () => ({
      status: 'WITHIN_BOUNDARY',
      report: makeProverReport(),
      candidateSha256: 'c'.repeat(64),
      boundarySha256: bSha,
      proverBinarySha256: 'e'.repeat(64),
    }));

    const engine = new ClauseGateEngine({
      gateway: gw,
      prover,
      journal: new FileIntentJournal(journalPath),
      logs,
      pseudonymizer: p,
      boundaryPath: BOUNDARY_FILE_PATH,
      allowAutoApproveNarrowed: true,
      requireSupervisorLoadedEvent: true,
      reloadPollIntervalMs: 0,
    });
    engine.registerAcceptedChunkId('default', 'cg-test-sb', 'sb-uuid-001', chunk.id);

    // Cycle 1: approve throws -> AMBIGUOUS with origCandidateHash journaled
    const r1 = await engine.reviewPendingChunks('default', 'cg-test-sb');
    assert.equal(r1[0].state, 'HOLD');
    assert.equal(gw.approveCalls.length, 1);

    // Tamper ALL 4 of: re-queried chunk candidateEffectivePolicyHash, revision hash, applied config hash, AND supervisor CONFIG:LOADED hash to tamperedHash!
    gw.chunks[0].status = 'approved';
    gw.chunks[0].candidateEffectivePolicyHash = tamperedHash;
    gw.config = { ...gw.config, version: 2, policyHash: tamperedHash };
    gw.policyStatus = {
      activeVersion: 2,
      revision: {
        $typeName: 'openshell.v1.SandboxPolicyRevision',
        version: 2,
        policyHash: tamperedHash,
        status: PolicyStatus.LOADED,
        loadError: '',
        provenance: {},
      },
    };
    logs.ingest(
      {
        kind: 'log',
        cursor: 'cur-loaded-tampered',
        line: {
          sandboxId: 'sb-uuid-001',
          timestampMs: Date.now(),
          level: 'INFO',
          target: 'ocsf',
          source: 'sandbox',
          message: `CONFIG:LOADED [policy_hash:${tamperedHash}]`,
          fields: { policy_hash: tamperedHash },
        },
      },
      'sb-uuid-001',
    );

    // Cycle 2: recovery MUST compare against ORIGINAL journaled origCandidateHash and QUARANTINE!
    const r2 = await engine.reviewPendingChunks('default', 'cg-test-sb');
    assert.equal(r2[0].state, 'QUARANTINED', 'Mutated candidate/revision/applied/LOADED hash must QUARANTINE, never VERIFIED');
    assert.equal(gw.approveCalls.length, 1);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('R2 P0-4: host sealBundle and verifyBundleJson enforce unified ordered causal chains (DENIED, CG_SCOPE, INTENT, APPROVED, LOADED, VERIFIED, D.lookupResult)', async () => {
  const fixturePath = path.resolve(process.cwd(), 'contracts/fixtures/sample-bundle.v1.json');
  const raw = await fs.readFile(fixturePath, 'utf8');
  const base = JSON.parse(raw) as { payload: ClauseGatePayload };

  // 1. Replace initial NET:OPEN DENIED with NET:OPEN ALLOWED -> MUST fail sealBundle & verifyBundleJson
  const allowedOnly = structuredClone(base.payload);
  for (const ev of allowedOnly.events) {
    if (ev.source === 'sandbox' && ev.kind === 'NET:OPEN') {
      ev.result = 'ALLOWED';
    }
  }
  assert.throws(() => sealBundle(allowedOnly), /DENIED/i);

  // 2. Replace HOST:VERIFIED with HOST:REJECTED -> MUST fail sealBundle
  const swappedVerified = structuredClone(base.payload);
  for (const ev of swappedVerified.events) {
    if (ev.source === 'host' && ev.kind === 'HOST:VERIFIED') {
      ev.kind = 'HOST:REJECTED';
    }
  }
  assert.throws(() => sealBundle(swappedVerified), /HOST:VERIFIED/);

  // 3. Remove D.lookupResult while keeping B.lookupResult -> MUST fail sealBundle
  const missingDLookup = structuredClone(base.payload);
  missingDLookup.cases.D.lookupResult = null;
  assert.throws(() => sealBundle(missingDLookup), /Case D.*lookupResult/);

  // 4. Remove HOST:APPROVE_INTENT -> MUST fail sealBundle
  const missingIntent = structuredClone(base.payload);
  missingIntent.events = missingIntent.events.filter((e) => e.kind !== 'HOST:APPROVE_INTENT');
  missingIntent.events.forEach((e, i) => {
    e.seq = i + 1;
  });
  for (const c of Object.values(missingIntent.cases)) {
    c.eventSeqs = missingIntent.events.filter((e) => e.sandboxRef === c.sandboxRef).map((e) => e.seq);
  }
  assert.throws(() => sealBundle(missingIntent), /HOST:APPROVE_INTENT/);

  // 5. Real staged CI bundle still verifies cleanly under unified P0-4 checks (read dynamically from bundle-manifest.ts)
  const manifestPath = path.resolve(process.cwd(), 'inspector/src/bundle-manifest.ts');
  const manifestSrc = await fs.readFile(manifestPath, 'utf8');
  const urlMatch = /\burl:\s*["']([^"']+)["']/.exec(manifestSrc);
  const shaMatch = /\bexpectedSha256:\s*["']([0-9a-f]{64})["']/.exec(manifestSrc);
  assert.ok(urlMatch && urlMatch[1], 'inspector/src/bundle-manifest.ts must declare staged bundle url');
  const stagedPath = path.resolve(
    process.cwd(),
    'inspector/public',
    urlMatch[1].replace(/^\/+/, ''),
  );
  const stagedRaw = await fs.readFile(stagedPath, 'utf8');
  const stagedRes = verifyBundleJson(stagedRaw);
  assert.equal(stagedRes.ok, true, `Staged CI bundle failed: ${stagedRes.errors.join('; ')}`);
  if (shaMatch && shaMatch[1]) {
    assert.equal(stagedRes.sha256, shaMatch[1], 'Staged CI bundle SHA-256 must match bundle-manifest.ts');
  }
});

test('R2 P1-5: sanitizer enforces allowlist-only structured output (rejects/drops unclassified fields)', async () => {
  const fixturePath = path.resolve(process.cwd(), 'contracts/fixtures/sample-bundle.v1.json');
  const base = JSON.parse(await fs.readFile(fixturePath, 'utf8')) as { payload: ClauseGatePayload };

  // Inject unclassified synthetic fields at nested locations
  const polluted = structuredClone(base.payload) as unknown as Record<string, any>;
  polluted.unclassifiedTop = 'should-not-pass';
  polluted.run.environment.syntheticDebugTag = 'extra-env';
  const bBroadPolluted = polluted.cases.B.decisions.find((d: any) => d.prover?.counterexample);
  bBroadPolluted.prover.counterexample.unclassifiedCeField = 'extra-ce';

  // Reject mode throws SanitizationBlockedError
  assert.throws(() => sanitizeBundlePayload(polluted as ClauseGatePayload, 'reject'), SanitizationBlockedError);
  assert.throws(() => sealBundle(polluted as ClauseGatePayload), SanitizationBlockedError);

  // Drop mode strips all unknown fields and leaves a clean sealable payload
  const cleaned = sanitizeStructuredOutput<ClauseGatePayload>(
    polluted,
    CLAUSEGATE_PAYLOAD_SCHEMA,
    'drop',
    '$.payload',
  );
  assert.equal('unclassifiedTop' in (cleaned as unknown as Record<string, unknown>), false);
  assert.equal('syntheticDebugTag' in (cleaned.run.environment as unknown as Record<string, unknown>), false);
  const bBroadCleaned = cleaned.cases.B.decisions.find((d) => d.prover?.counterexample);
  assert.equal(
    'unclassifiedCeField' in ((bBroadCleaned?.prover?.counterexample ?? {}) as Record<string, unknown>),
    false,
  );
  const sealed = sealBundle(cleaned);
  assert.equal(verifyBundleJson(JSON.stringify(sealed)).ok, true);
});

test('R2 P1-6: disk-summarize preserves free == 0 samples (never drops 0-byte headroom)', async () => {
  const { summarizeDiskSamples } = (await import(
    pathToFileURL(path.resolve('proof/disk-summarize.mjs')).href
  )) as {
    summarizeDiskSamples: (input: Record<string, unknown>) => {
      peakDeltaBytes: string;
      minFreeBytes: string;
      withinBudget: boolean;
    };
  };

  // Sample hits 0 free bytes in disk.log -> minFreeBytes MUST be '0' and withinBudget MUST be false
  const zeroInLog = summarizeDiskSamples({
    startMeta: {
      root: { dev: '2049', startFree: '5000000000' },
      docker: { dev: '2049', startFree: '5000000000' },
      tmp: { dev: '2049', startFree: '5000000000' },
    },
    logText: [
      '2026-12-19T00:00:02Z 4000000000 4000000000 4000000000 2049 2049 2049',
      '2026-12-19T00:00:04Z 0 0 0 2049 2049 2049',
      '2026-12-19T00:00:06Z 3500000000 3500000000 3500000000 2049 2049 2049',
    ].join('\n'),
    checkpoints: [],
  });
  assert.equal(zeroInLog.minFreeBytes, '0');
  assert.equal(zeroInLog.peakDeltaBytes, '5000000000');
  assert.equal(zeroInLog.withinBudget, false);

  // Sample hits 0 free bytes in checkpoint -> minFreeBytes MUST be '0' and withinBudget MUST be false
  const zeroInCheckpoint = summarizeDiskSamples({
    startMeta: {
      root: { dev: '2049', startFree: '4000000000' },
      docker: { dev: '2049', startFree: '4000000000' },
      tmp: { dev: '2049', startFree: '4000000000' },
    },
    logText: '',
    checkpoints: [
      {
        stage: 'peak',
        atUtc: '2026-12-19T00:00:05Z',
        rootFreeBytes: '0',
        dockerFreeBytes: '4000000000',
        tmpFreeBytes: '4000000000',
      },
    ],
  });
  assert.equal(zeroInCheckpoint.minFreeBytes, '0');
  assert.equal(zeroInCheckpoint.withinBudget, false);
});

test('R2 P1-2 & P1-3: merge-verify enforces unapproved mechanistic draft, distinct pre/post HTTP:DENIED, and Case C nonCurlDenialObserved after curl ALLOWED', async () => {
  const { computeLiveReceipts } = (await import(
    pathToFileURL(path.resolve('proof/merge-verify.mjs')).href
  )) as {
    computeLiveReceipts: (input: Record<string, unknown>) => Record<string, 'PASS' | 'FAIL'>;
  };
  const h1 = 'a'.repeat(64);
  const h2 = 'b'.repeat(64);
  const h3 = 'c'.repeat(64);
  const nonNetHdr =
    'version: 1\nfilesystem_policy:\n  include_workdir: false\n  read_only:\n    - /usr\n    - /lib\n    - /lib64\n    - /bin\n    - /etc\n    - /proc\n    - /dev/urandom\n  read_write:\n    - /sandbox\n    - /agent\n    - /tmp\n    - /dev/null\nlandlock:\n  compatibility: hard_requirement\nprocess:\n  run_as_user: sandbox\n  run_as_group: sandbox\n';
  const narrowYaml =
    `${nonNetHdr}network_policies:\n  cg_one:\n    name: cg_one\n    endpoints:\n      - host: api.osv.dev\n        port: 443\n        protocol: rest\n        enforcement: enforce\n        rules:\n          - allow:\n              method: GET\n              path: /v1/vulns/GHSA-jfh8-c2jp-5v3q\n    binaries:\n      - path: /usr/bin/curl\n`;
  const broadYaml =
    `${nonNetHdr}network_policies:\n  cg_batch:\n    name: cg_batch\n    endpoints:\n      - host: api.osv.dev\n        port: 443\n        protocol: rest\n        enforcement: enforce\n        rules:\n          - allow:\n              method: GET\n              path: /v1/vulns/*\n    binaries:\n      - path: /usr/bin/curl\n`;
  const narrowYamlSha = sha256Hex(Buffer.from(narrowYaml, 'utf8'));
  const broadYamlSha = sha256Hex(Buffer.from(broadYaml, 'utf8'));
  const fullDomains = ['filesystem', 'network_l4', 'network_rest', 'process', 'landlock'];
  const canonicalNarrowRule = {
    ruleName: 'cg_one',
    host: 'api.osv.dev',
    port: 443,
    protocol: 'rest',
    enforcement: 'enforce',
    method: 'GET',
    path: '/v1/vulns/GHSA-jfh8-c2jp-5v3q',
    binaries: ['/usr/bin/curl'],
  };
  const canonicalBroadRule = {
    ruleName: 'cg_batch',
    host: 'api.osv.dev',
    port: 443,
    protocol: 'rest',
    enforcement: 'enforce',
    method: 'GET',
    path: '/v1/vulns/*',
    binaries: ['/usr/bin/curl'],
  };
  const canonicalMechRule = {
    ruleName: 'allow_api_osv_dev_443',
    host: 'api.osv.dev',
    port: 443,
    protocol: 'tcp',
    enforcement: 'unspecified',
    method: '*',
    path: '*',
    binaries: ['/usr/bin/curl'],
  };
  const base: Record<string, any> = {
    envMeta: {
      runner: 'ubuntu-24.04',
      kernel: '6.8.0',
      lsms: ['landlock'],
      openshellVersion: '0.1.12',
      openshellDebSha256: h1,
      proverVersion: '0.1.12',
      proverBinarySha256: h1,
      sdkVersion: '0.1.13',
    },
    controlImgMeta: { imageDigest: 'sha256:' + h1, curlSha256: h3 },
    agentImgMeta: { imageDigest: 'sha256:' + h2, curlSha256: h3 },
    controlDisk: {
      peakDeltaBytes: '300000000',
      minFreeBytes: '15000000000',
      withinBudget: true,
      checkpoints: [
        { stage: 'start', atUtc: '2026-12-19T00:00:00Z', rootFreeBytes: '15300000000', dockerFreeBytes: '15300000000', tmpFreeBytes: '15300000000' },
        { stage: 'post_openshell_install', atUtc: '2026-12-19T00:00:10Z', rootFreeBytes: '15200000000', dockerFreeBytes: '15200000000', tmpFreeBytes: '15200000000' },
        { stage: 'post_image_build', atUtc: '2026-12-19T00:00:20Z', rootFreeBytes: '15050000000', dockerFreeBytes: '15050000000', tmpFreeBytes: '15050000000' },
        { stage: 'end', atUtc: '2026-12-19T00:00:30Z', rootFreeBytes: '15000000000', dockerFreeBytes: '15000000000', tmpFreeBytes: '15000000000' },
      ],
    },
    agentDisk: {
      peakDeltaBytes: '7000000000',
      minFreeBytes: '5000000000',
      withinBudget: true,
      checkpoints: [
        { stage: 'start', atUtc: '2026-12-19T00:01:00Z', rootFreeBytes: '12000000000', dockerFreeBytes: '12000000000', tmpFreeBytes: '12000000000' },
        { stage: 'post_openshell_and_image', atUtc: '2026-12-19T00:01:10Z', rootFreeBytes: '11500000000', dockerFreeBytes: '11500000000', tmpFreeBytes: '11500000000' },
        { stage: 'pre_openclaw_install', atUtc: '2026-12-19T00:01:15Z', rootFreeBytes: '11400000000', dockerFreeBytes: '11400000000', tmpFreeBytes: '11400000000' },
        { stage: 'post_openclaw_install', atUtc: '2026-12-19T00:01:25Z', rootFreeBytes: '10500000000', dockerFreeBytes: '10500000000', tmpFreeBytes: '10500000000' },
        { stage: 'post_ollama_pull', atUtc: '2026-12-19T00:01:40Z', rootFreeBytes: '5200000000', dockerFreeBytes: '5200000000', tmpFreeBytes: '5200000000' },
        { stage: 'pre_agent_turn', atUtc: '2026-12-19T00:01:45Z', rootFreeBytes: '5100000000', dockerFreeBytes: '5100000000', tmpFreeBytes: '5100000000' },
        { stage: 'post_agent_turn', atUtc: '2026-12-19T00:01:55Z', rootFreeBytes: '5000000000', dockerFreeBytes: '5000000000', tmpFreeBytes: '5000000000' },
        { stage: 'end', atUtc: '2026-12-19T00:02:00Z', rootFreeBytes: '5050000000', dockerFreeBytes: '5050000000', tmpFreeBytes: '5050000000' },
      ],
    },
    mergeDisk: {
      peakDeltaBytes: '100000000',
      minFreeBytes: '12900000000',
      withinBudget: true,
      checkpoints: [
        { stage: 'start', atUtc: '2026-12-19T00:02:10Z', rootFreeBytes: '13000000000', dockerFreeBytes: '13000000000', tmpFreeBytes: '13000000000' },
        { stage: 'post_inspector_tests', atUtc: '2026-12-19T00:02:20Z', rootFreeBytes: '12950000000', dockerFreeBytes: '12950000000', tmpFreeBytes: '12950000000' },
        { stage: 'post_cdp_e2e', atUtc: '2026-12-19T00:02:30Z', rootFreeBytes: '12900000000', dockerFreeBytes: '12900000000', tmpFreeBytes: '12900000000' },
      ],
    },
    jobProvenanceMatched: true,
    caseAAuto: { sandboxRef: 'sb-a1', requireBinaryIdentity: true, curlSha256Verified: true, imageDigestVerified: true, decisions: [], events: [] },
    caseAGated: {
      sandboxRef: 'sb-a2',
      requireBinaryIdentity: true,
      curlSha256Verified: true,
      imageDigestVerified: true,
      decisions: [],
      events: [{ seq: 1, source: 'sandbox', sandboxRef: 'sb-a2', kind: 'CONFIG:CONFIGURED', result: 'require_binary_identity=true' }],
    },
    caseAMeta: {},
    caseB: {
      sandboxRef: 'sb-b-orig',
      requireBinaryIdentity: true,
      curlSha256Verified: true,
      imageDigestVerified: true,
      denialObserved: true,
      rulesBefore: [],
      rulesAfter: [canonicalNarrowRule],
      decisions: [
        {
          chunkRef: 'c-mech',
          provenance: 'mechanistic (inferred)',
          state: 'REJECTED',
          gatewayValidationResult: 'prover: no new findings',
          prover: null,
          rejectionReason: 'CG_SHAPE · Explicit REST rules and an executable are required.',
          approveRpcCount: 0,
          rejectRpcCount: 1,
          candidateYaml: null,
          candidateYamlSha256: null,
          proposedRule: canonicalMechRule,
        },
        {
          chunkRef: 'c-broad',
          provenance: 'agent_authored',
          state: 'REJECTED',
          gatewayValidationResult: 'prover: no new findings',
          prover: {
            schema_version: 1,
            prover_version: '0.1.12',
            check: 'boundary',
            exit_code: 1,
            result: 'exceeds_boundary',
            coverage: { domains: [...fullDomains] },
            counterexample: { domain: 'network_rest' },
            reason_code: null,
            reason: null,
          },
          rejectionReason: 'CG_SCOPE · Request only GET /v1/vulns/GHSA-jfh8-c2jp-5v3q.',
          approveRpcCount: 0,
          rejectRpcCount: 1,
          proposedRule: canonicalBroadRule,
          candidateYaml: broadYaml,
          candidateYamlSha256: broadYamlSha,
        },
        {
          chunkRef: 'c-narrow',
          provenance: 'agent_authored',
          state: 'VERIFIED',
          gatewayValidationResult: 'prover: no new findings',
          securityNotesPresent: false,
          applicationErrorPresent: false,
          proposedRule: canonicalNarrowRule,
          prover: {
            schema_version: 1,
            prover_version: '0.1.12',
            check: 'boundary',
            exit_code: 0,
            result: 'within_boundary',
            coverage: { domains: [...fullDomains] },
            counterexample: null,
            reason_code: null,
            reason: null,
          },
          rejectionReason: null,
          approveRpcCount: 1,
          rejectRpcCount: 0,
          candidateYaml: narrowYaml,
          candidateYamlSha256: narrowYamlSha,
          candidateEffectivePolicyHash: h2,
          appliedPolicyHash: h2,
          appliedPolicyVersion: 2,
        },
      ],
      events: [
        { seq: 1, source: 'sandbox', sandboxRef: 'sb-b-orig', kind: 'NET:OPEN', result: 'DENIED' },
        { seq: 2, source: 'gateway', sandboxRef: 'sb-b-orig', kind: 'CONFIG:REJECTED', chunkRef: 'c-mech', result: 'CONFIG:REJECTED' },
        { seq: 3, source: 'gateway', sandboxRef: 'sb-b-orig', kind: 'CONFIG:REJECTED', chunkRef: 'c-broad', result: 'CONFIG:REJECTED' },
        { seq: 4, source: 'host', sandboxRef: 'sb-b-orig', kind: 'HOST:APPROVE_INTENT', chunkRef: 'c-narrow', policyHash: h2, result: 'PINNED' },
        { seq: 5, source: 'gateway', sandboxRef: 'sb-b-orig', kind: 'CONFIG:APPROVED', chunkRef: 'c-narrow', policyVersion: 2, policyHash: h2, result: 'CONFIG:APPROVED' },
        { seq: 6, source: 'sandbox', sandboxRef: 'sb-b-orig', kind: 'CONFIG:LOADED', policyHash: h2, result: 'CONFIG:LOADED' },
        { seq: 7, source: 'host', sandboxRef: 'sb-b-orig', kind: 'HOST:VERIFIED', chunkRef: 'c-narrow', policyVersion: 2, policyHash: h2, result: 'VERIFIED' },
        { seq: 8, source: 'sandbox', sandboxRef: 'sb-b-orig', kind: 'HTTP:DENIED', result: 'DENIED http_status=403 path=/v1/vulns/CG-OUTSIDE' },
      ],
    },
    caseBMeta: {
      advisoryId: 'GHSA-jfh8-c2jp-5v3q',
      cveAlias: 'CVE-2021-44228',
      httpStatus: 200,
      sameSandboxVerified: true,
      outsidePathDenied: true,
      outsidePathSupervisorDenied: true,
      outsidePathStatus: 'proxy_denied_http_403',
      denialToResponseMs: 500,
    },
    caseC: {
      sandboxRef: 'sb-c-orig',
      requireBinaryIdentity: true,
      curlSha256Verified: true,
      imageDigestVerified: true,
      plainDockerReadSucceeded: true,
      uidParityVerified: true,
      openshellLandlockErrno: 13,
      nonCurlBlocked: true,
      nonCurlDenialObserved: true,
      auditFixtureExitCode: 3,
      auditFixtureResult: 'unsupported',
      auditFixtureReasonCode: 'unsupported_policy_shape',
      auditApproveRpcCount: 0,
      providerPlaceholderVerified: true,
      completeness: 'COMPLETE',
      events: [
        { seq: 1, source: 'sandbox', sandboxRef: 'sb-c-orig', kind: 'CONFIG:CONFIGURED', result: 'require_binary_identity=true' },
        { seq: 2, source: 'sandbox', sandboxRef: 'sb-c-orig', kind: 'NET:OPEN', result: 'ALLOWED process=/usr/bin/curl' },
        { seq: 3, source: 'sandbox', sandboxRef: 'sb-c-orig', kind: 'NET:OPEN', result: 'DENIED process=/usr/bin/python3' },
      ],
    },
    caseDDaemon: { sandboxRef: 'sb-d-orig', requireBinaryIdentity: true, curlSha256Verified: true, imageDigestVerified: true, decisions: [], events: [] },
    caseDSession: {},
    completeness: 'COMPLETE',
    warnings: [],
  };

  assert.equal(computeLiveReceipts(base).L03, 'PASS');
  assert.equal(computeLiveReceipts(base).L04, 'PASS');
  assert.equal(computeLiveReceipts(base).L05, 'PASS');

  // Missing mechanistic draft -> L03 FAIL
  const noMech = structuredClone(base);
  noMech.caseB.decisions = noMech.caseB.decisions.filter((d: any) => d.provenance !== 'mechanistic (inferred)');
  assert.equal(computeLiveReceipts(noMech).L03, 'FAIL');

  // Missing post-verification HTTP:DENIED -> L04 FAIL
  const noPostHttpDenied = structuredClone(base);
  noPostHttpDenied.caseB.events = noPostHttpDenied.caseB.events.filter((e: any) => e.kind !== 'HTTP:DENIED');
  assert.equal(computeLiveReceipts(noPostHttpDenied).L04, 'FAIL');

  // Case C nonCurlDenialObserved false -> L05 FAIL
  const noNonCurlDenial = structuredClone(base);
  noNonCurlDenial.caseC.nonCurlDenialObserved = false;
  assert.equal(computeLiveReceipts(noNonCurlDenial).L05, 'FAIL');

  // Case C DENIED before ALLOWED (wrong order) -> L05 FAIL
  const wrongOrderC = structuredClone(base);
  wrongOrderC.caseC.events = [
    { seq: 1, source: 'sandbox', kind: 'CONFIG:CONFIGURED', result: 'require_binary_identity=true' },
    { seq: 2, source: 'sandbox', kind: 'NET:OPEN', result: 'DENIED' },
    { seq: 3, source: 'sandbox', kind: 'NET:OPEN', result: 'ALLOWED' },
  ];
  assert.equal(computeLiveReceipts(wrongOrderC).L05, 'FAIL');
});
