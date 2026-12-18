import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { PolicyStatus } from '@ai-openshell/sdk/raw';
import type { ClauseGatePayload } from '../../contracts/types.js';
import { sealBundle, verifyBundleJson } from '../../host/bundle.js';
import { ClauseGateEngine, canExecuteRetryLookup } from '../../host/engine.js';
import { FileIntentJournal, MemoryIntentJournal } from '../../host/journal.js';
import { sha256Hex } from '../../host/jcs.js';
import { LogStreamCollector, parseStructuredOcsfLine } from '../../host/logs.js';
import { OpenShellProverRunner, parseAndValidateProverOutput } from '../../host/prover.js';
import { Pseudonymizer, sanitizeTranscriptStrict } from '../../host/sanitizer.js';
import {
  BOUNDARY_FILE_PATH,
  MockGatewayAdapter,
  MockProverRunner,
  ingestConfiguredRbi,
  makeBasePolicy,
  makeChunk,
  makeProverReport,
  makeRule,
  makeSandboxConfig,
  makeSandboxRef,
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

test('R1 P0-1a: manual proposal_approval_mode with scope=sandbox (not global) aborts with 0 approve RPCs', async () => {
  const gw = new MockGatewayAdapter({
    config: makeSandboxConfig({
      settings: {
        proposal_approval_mode: {
          scope: 'sandbox',
          value: {
            $typeName: 'openshell.sandbox.v1.SettingValue',
            value: { case: 'stringValue', value: 'manual' },
          },
        },
      },
    }),
  });
  const p = new Pseudonymizer();
  const logs = new LogStreamCollector(p);
  ingestConfiguredRbi(logs);
  const engine = new ClauseGateEngine({
    gateway: gw,
    prover: new MockProverRunner(),
    journal: new MemoryIntentJournal(),
    logs,
    pseudonymizer: p,
    boundaryPath: BOUNDARY_FILE_PATH,
    requireSupervisorLoadedEvent: false,
  });

  const target = await engine.verifyTarget('default', 'cg-test-sb');
  assert.equal(target.ok, false);
  assert.equal(target.disposition, 'ABORT');
  assert.match(target.reason, /global manual required/i);
  assert.equal(gw.approveCalls.length, 0);
});

test('R1 P0-1b: requireBinaryIdentityEvidence defaults true and holds until CONFIG:CONFIGURED is observed', async () => {
  const gw = new MockGatewayAdapter();
  const p = new Pseudonymizer();
  const logs = new LogStreamCollector(p);
  const engine = new ClauseGateEngine({
    gateway: gw,
    prover: new MockProverRunner(),
    journal: new MemoryIntentJournal(),
    logs,
    pseudonymizer: p,
    boundaryPath: BOUNDARY_FILE_PATH,
    requireSupervisorLoadedEvent: false,
  });

  const before = await engine.verifyTarget('default', 'cg-test-sb');
  assert.equal(before.ok, false);
  assert.equal(before.disposition, 'HOLD');
  assert.match(before.reason, /require_binary_identity/i);

  ingestConfiguredRbi(logs);
  const after = await engine.verifyTarget('default', 'cg-test-sb');
  assert.equal(after.ok, true);
  assert.equal(after.disposition, 'READY');
});

test('R1 P0-1c: prover rejects missing binary digest and malformed raw JSON field types', async () => {
  const runner = new OpenShellProverRunner('/nonexistent/openshell-prover-missing', {
    execProver: async () => ({
      exitCode: 0,
      signal: null,
      timedOut: false,
      stdout: JSON.stringify(makeProverReport()),
      stderr: '',
    }),
  });
  const missingBin = await runner.checkBoundary('version: 1\n', BOUNDARY_FILE_PATH);
  assert.equal(missingBin.status, 'ABORTED');

  // Exit 0 with null proverBinarySha256 must abort
  const noDigest = parseAndValidateProverOutput(
    { exitCode: 0, signal: null, timedOut: false, stdout: JSON.stringify(makeProverReport()), stderr: '' },
    'a'.repeat(64),
    'b'.repeat(64),
    null,
  );
  assert.equal(noDigest.status, 'ABORTED');

  // Exit 0 with non-null malformed counterexample string must abort (never coerce to null!)
  const badCe = parseAndValidateProverOutput(
    {
      exitCode: 0,
      signal: null,
      timedOut: false,
      stdout: JSON.stringify({ ...makeProverReport(), counterexample: 'unexpected-string' }),
      stderr: '',
    },
    'a'.repeat(64),
    'b'.repeat(64),
    'e'.repeat(64),
  );
  assert.equal(badCe.status, 'ABORTED');

  // Exit 0 with missing required field reason_code must abort
  const missingFieldObj = { ...makeProverReport() } as Record<string, unknown>;
  delete missingFieldObj.reason_code;
  const missingField = parseAndValidateProverOutput(
    { exitCode: 0, signal: null, timedOut: false, stdout: JSON.stringify(missingFieldObj), stderr: '' },
    'a'.repeat(64),
    'b'.repeat(64),
    'e'.repeat(64),
  );
  assert.equal(missingField.status, 'ABORTED');

  // Exit 0 with non-string entry in coverage.domains must abort
  const badCov = parseAndValidateProverOutput(
    {
      exitCode: 0,
      signal: null,
      timedOut: false,
      stdout: JSON.stringify({
        ...makeProverReport(),
        coverage: { domains: ['filesystem', 'network_l4', 'network_rest', 'process', 'landlock', 123] },
      }),
      stderr: '',
    },
    'a'.repeat(64),
    'b'.repeat(64),
    'e'.repeat(64),
  );
  assert.equal(badCov.status, 'ABORTED');
});

test('R1 P0-1d: pre-approval TOCTOU aborts on sandbox ID swap, pending set change, or prover digest mutation', async () => {
  const bSha = await realBoundarySha();

  // Case 1: pending set mutates (new chunk appears) before approval
  {
    const chunk = makeChunk();
    const gw = new MockGatewayAdapter({ chunks: [chunk] });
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
      journal: new MemoryIntentJournal(),
      logs,
      pseudonymizer: p,
      boundaryPath: BOUNDARY_FILE_PATH,
      allowAutoApproveNarrowed: true,
      requireSupervisorLoadedEvent: false,
      reloadPollIntervalMs: 0,
      beforeToctouRecheckHook: async () => {
        gw.chunks.push(makeChunk({ id: '99999999-9999-4999-8999-999999999999' }));
      },
    });
    engine.registerAcceptedChunkId('default', 'cg-test-sb', 'sb-uuid-001', chunk.id);
    const res = await engine.reviewPendingChunks('default', 'cg-test-sb');
    assert.equal(res[0].state, 'HOLD');
    assert.match(res[0].reason, /pending draft chunk set changed/i);
    assert.equal(gw.approveCalls.length, 0);
  }

  // Case 2: sandbox ID swaps before approval
  {
    const chunk = makeChunk();
    const gw = new MockGatewayAdapter({ chunks: [chunk] });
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
      journal: new MemoryIntentJournal(),
      logs,
      pseudonymizer: p,
      boundaryPath: BOUNDARY_FILE_PATH,
      allowAutoApproveNarrowed: true,
      requireSupervisorLoadedEvent: false,
      reloadPollIntervalMs: 0,
      beforeToctouRecheckHook: async () => {
        gw.sandboxes = [makeSandboxRef({ id: 'sb-uuid-swapped' })];
      },
    });
    engine.registerAcceptedChunkId('default', 'cg-test-sb', 'sb-uuid-001', chunk.id);
    const res = await engine.reviewPendingChunks('default', 'cg-test-sb');
    assert.equal(res[0].state, 'HOLD');
    assert.match(res[0].reason, /sandbox identity changed/i);
    assert.equal(gw.approveCalls.length, 0);
  }

  // Case 3: prover binary digest mutates before approval
  {
    const chunk = makeChunk();
    const gw = new MockGatewayAdapter({ chunks: [chunk] });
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
      journal: new MemoryIntentJournal(),
      logs,
      pseudonymizer: p,
      boundaryPath: BOUNDARY_FILE_PATH,
      allowAutoApproveNarrowed: true,
      requireSupervisorLoadedEvent: false,
      reloadPollIntervalMs: 0,
      beforeToctouRecheckHook: async () => {
        prover.binarySha256 = 'f'.repeat(64);
      },
    });
    engine.registerAcceptedChunkId('default', 'cg-test-sb', 'sb-uuid-001', chunk.id);
    const res = await engine.reviewPendingChunks('default', 'cg-test-sb');
    assert.equal(res[0].state, 'HOLD');
    assert.match(res[0].reason, /prover binary SHA-256 changed/i);
    assert.equal(gw.approveCalls.length, 0);
  }
});

test('R1 P0-2: AMBIGUOUS / INTENT_RECORDED / QUARANTINED persist across cycles and fresh restarts with 0 new approve RPCs', async () => {
  const bSha = await realBoundarySha();
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cg-journal-r1-'));
  const journalPath = path.join(tmpDir, 'intent.json');

  try {
    const chunk = makeChunk();
    const gw = new MockGatewayAdapter({ chunks: [chunk] });
    gw.onApprove = async () => {
      throw new Error('ECONNRESET: lost approve response');
    };
    const p1 = new Pseudonymizer();
    const logs1 = new LogStreamCollector(p1);
    ingestConfiguredRbi(logs1);
    ingestProposed(logs1, chunk.id);
    const prover = new MockProverRunner(async () => ({
      status: 'WITHIN_BOUNDARY',
      report: makeProverReport(),
      candidateSha256: 'c'.repeat(64),
      boundarySha256: bSha,
      proverBinarySha256: 'e'.repeat(64),
    }));

    const engine1 = new ClauseGateEngine({
      gateway: gw,
      prover,
      journal: new FileIntentJournal(journalPath),
      logs: logs1,
      pseudonymizer: p1,
      boundaryPath: BOUNDARY_FILE_PATH,
      allowAutoApproveNarrowed: true,
      requireSupervisorLoadedEvent: false,
      reloadPollIntervalMs: 0,
    });
    engine1.registerAcceptedChunkId('default', 'cg-test-sb', 'sb-uuid-001', chunk.id);

    // Cycle 1: approve throws -> AMBIGUOUS -> HOLD (1 approve RPC)
    const r1 = await engine1.reviewPendingChunks('default', 'cg-test-sb');
    assert.equal(r1[0].state, 'HOLD');
    assert.equal(gw.approveCalls.length, 1);

    // Cycle 2 on same engine: chunk still pending -> status query only, 0 new approve RPCs!
    const r2 = await engine1.reviewPendingChunks('default', 'cg-test-sb');
    assert.equal(r2[0].state, 'HOLD');
    assert.equal(gw.approveCalls.length, 1);

    // Cycle 3 on FRESH engine instance (simulating process restart reading FileIntentJournal):
    // still pending -> 0 new approve RPCs!
    const p2 = new Pseudonymizer();
    const logs2 = new LogStreamCollector(p2);
    ingestConfiguredRbi(logs2);
    ingestProposed(logs2, chunk.id);
    const engine2 = new ClauseGateEngine({
      gateway: gw,
      prover,
      journal: new FileIntentJournal(journalPath),
      logs: logs2,
      pseudonymizer: p2,
      boundaryPath: BOUNDARY_FILE_PATH,
      allowAutoApproveNarrowed: true,
      requireSupervisorLoadedEvent: false,
      reloadPollIntervalMs: 0,
    });
    engine2.registerAcceptedChunkId('default', 'cg-test-sb', 'sb-uuid-001', chunk.id);

    const r3 = await engine2.reviewPendingChunks('default', 'cg-test-sb');
    assert.equal(r3[0].state, 'HOLD');
    assert.equal(gw.approveCalls.length, 1);

    // Now gateway actually committed the original request -> next cycle reconciles to VERIFIED with STILL only 1 approve RPC!
    gw.chunks[0].status = 'approved';
    gw.config = {
      ...gw.config,
      version: 2,
      policyHash: chunk.candidateEffectivePolicyHash,
      policy: chunk.candidateEffectivePolicy,
    };
    gw.policyStatus = {
      activeVersion: 2,
      revision: {
        $typeName: 'openshell.v1.SandboxPolicyRevision',
        version: 2,
        policyHash: chunk.candidateEffectivePolicyHash,
        status: PolicyStatus.LOADED,
        loadError: '',
        provenance: {},
      },
    };
    const r4 = await engine2.reviewPendingChunks('default', 'cg-test-sb');
    assert.equal(r4[0].state, 'VERIFIED');
    assert.equal(gw.approveCalls.length, 1);

    // Also test QUARANTINED persists across restart with 0 new RPCs
    const qJournalPath = path.join(tmpDir, 'quarantined.json');
    const qJournal = new FileIntentJournal(qJournalPath);
    await qJournal.recordIntent({
      requestId: 'req-q-1',
      workspace: 'default',
      sandboxId: 'sb-uuid-001',
      sandboxName: 'cg-test-sb',
      chunkId: chunk.id,
      action: 'approve',
      reviewToken: 'tok-1',
      currentEffectivePolicyHash: 'a'.repeat(64),
      candidateEffectivePolicyHash: 'b'.repeat(64),
      reason: null,
      status: 'QUARANTINED',
    });
    const gwQ = new MockGatewayAdapter({ chunks: [makeChunk()] });
    const logsQ = new LogStreamCollector(new Pseudonymizer());
    ingestConfiguredRbi(logsQ);
    const engineQ = new ClauseGateEngine({
      gateway: gwQ,
      prover,
      journal: new FileIntentJournal(qJournalPath),
      logs: logsQ,
      pseudonymizer: new Pseudonymizer(),
      boundaryPath: BOUNDARY_FILE_PATH,
      allowAutoApproveNarrowed: true,
      requireSupervisorLoadedEvent: false,
      reloadPollIntervalMs: 0,
    });
    const rQ = await engineQ.reviewPendingChunks('default', 'cg-test-sb');
    assert.equal(rQ[0].state, 'QUARANTINED');
    assert.equal(gwQ.approveCalls.length, 0);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('R1 P0-3: exact 64-hex policyHash required in logs and canExecuteRetryLookup (no prefix matching)', () => {
  const fullHash = 'e2039c0a79f1bbe32127a2b7b63a03ba858abf766692dfe080130f79e5fa2061';
  const shortPrefix = fullHash.slice(0, 12);

  const p = new Pseudonymizer();
  const logs = new LogStreamCollector(p);
  logs.ingest(
    {
      kind: 'log',
      cursor: 'c-short',
      line: {
        sandboxId: 'sb-uuid-001',
        timestampMs: Date.now(),
        level: 'INFO',
        target: 'ocsf',
        source: 'sandbox',
        message: `CONFIG:LOADED [policy_hash:${shortPrefix}]`,
        fields: { policy_hash: shortPrefix },
      },
    },
    'sb-uuid-001',
  );
  assert.equal(logs.hasSandboxLoadedHash('sb-uuid-001', fullHash), false);
  assert.equal(logs.hasSandboxLoadedHash('sb-uuid-001', shortPrefix), false);

  logs.ingest(
    {
      kind: 'log',
      cursor: 'c-full',
      line: {
        sandboxId: 'sb-uuid-001',
        timestampMs: Date.now(),
        level: 'INFO',
        target: 'ocsf',
        source: 'sandbox',
        message: `CONFIG:LOADED [policy_hash:${fullHash}]`,
        fields: { policy_hash: fullHash },
      },
    },
    'sb-uuid-001',
  );
  assert.equal(logs.hasSandboxLoadedHash('sb-uuid-001', fullHash), true);
  assert.equal(logs.hasSandboxLoadedHash('sb-uuid-001', shortPrefix), false);

  // canExecuteRetryLookup rejects missing or mismatched hash even when policy_reloaded=true
  assert.equal(
    canExecuteRetryLookup(
      'c1',
      fullHash,
      { chunk_id: 'c1', status: 'approved', policy_reloaded: true },
      true,
    ).ok,
    false,
  );
  assert.equal(
    canExecuteRetryLookup(
      'c1',
      fullHash,
      { chunk_id: 'c1', status: 'approved', policy_reloaded: true, candidate_effective_policy_hash: shortPrefix },
      true,
    ).ok,
    false,
  );
  assert.equal(
    canExecuteRetryLookup(
      'c1',
      fullHash,
      { chunk_id: 'c1', status: 'approved', policy_reloaded: true, candidate_effective_policy_hash: fullHash },
      true,
    ).ok,
    true,
  );
});

test('R1 P0-4: sealBundle and verifyBundleJson refuse empty events, INCOMPLETE, warnings, or broken causal chains', async () => {
  const fixturePath = path.resolve(process.cwd(), 'contracts/fixtures/sample-bundle.v1.json');
  const raw = await fs.readFile(fixturePath, 'utf8');
  const base = JSON.parse(raw) as { payload: ClauseGatePayload };

  // 1. Empty events + INCOMPLETE + warnings + L07 FAIL -> sealBundle MUST throw
  const incompletePayload = structuredClone(base.payload);
  incompletePayload.events = [];
  for (const c of Object.values(incompletePayload.cases)) {
    c.eventSeqs = [];
  }
  incompletePayload.checks.completeness = 'INCOMPLETE';
  incompletePayload.checks.warnings = ['watchLogs dropped lines'];
  incompletePayload.checks.liveReceipts = { L01: 'PASS', L07: 'FAIL' };
  assert.throws(() => sealBundle(incompletePayload), /Refusing to seal/);

  // 2. COMPLETE bundle missing CONFIG:LOADED after CONFIG:APPROVED -> sealBundle MUST throw
  const missingLoaded = structuredClone(base.payload);
  missingLoaded.events = missingLoaded.events.filter((e) => e.kind !== 'CONFIG:LOADED');
  missingLoaded.events.forEach((e, i) => {
    e.seq = i + 1;
  });
  for (const c of Object.values(missingLoaded.cases)) {
    c.eventSeqs = missingLoaded.events
      .filter((e) => e.sandboxRef === c.sandboxRef)
      .map((e) => e.seq);
  }
  assert.throws(() => sealBundle(missingLoaded), /CONFIG:LOADED/);

  // 3. Verify valid sample-bundle still verifies cleanly
  const okRes = verifyBundleJson(raw);
  assert.equal(okRes.ok, true, `Fixture errors: ${okRes.errors.join('; ')}`);
});

test('R1 P1-2: bare NET:OPEN and NET:OPEN ALLOWED do not trigger denialObserved; explicit DENIED does', () => {
  const p = new Pseudonymizer();
  const logs = new LogStreamCollector(p);

  // Bare NET:OPEN (no verdict)
  logs.ingest(
    {
      kind: 'log',
      cursor: 'c1',
      line: {
        sandboxId: 'sb-1',
        timestampMs: 1700000001000,
        level: 'INFO',
        target: 'ocsf',
        source: 'sandbox',
        message: 'NET:OPEN',
        fields: {},
      },
    },
    'sb-1',
  );
  assert.equal(logs.denialObservedBySandbox.get('sb-1'), undefined);

  // Explicit ALLOWED
  logs.ingest(
    {
      kind: 'log',
      cursor: 'c2',
      line: {
        sandboxId: 'sb-1',
        timestampMs: 1700000002000,
        level: 'INFO',
        target: 'ocsf',
        source: 'sandbox',
        message: 'NET:OPEN ALLOWED host=api.osv.dev',
        fields: { decision: 'allow' },
      },
    },
    'sb-1',
  );
  assert.equal(logs.denialObservedBySandbox.get('sb-1'), undefined);

  // Explicit DENIED
  const parsed = parseStructuredOcsfLine({
    sandboxId: 'sb-1',
    timestampMs: 1700000003000,
    level: 'INFO',
    target: 'ocsf',
    source: 'sandbox',
    message: 'NET:OPEN DENIED host=api.osv.dev path=/v1/vulns/CG-OUTSIDE http_status=403',
    fields: {},
  });
  assert.equal(parsed?.verdict, 'DENIED');

  logs.ingest(
    {
      kind: 'log',
      cursor: 'c3',
      line: {
        sandboxId: 'sb-1',
        timestampMs: 1700000003000,
        level: 'INFO',
        target: 'ocsf',
        source: 'sandbox',
        message: 'NET:OPEN DENIED host=api.osv.dev path=/v1/vulns/CG-OUTSIDE http_status=403',
        fields: {},
      },
    },
    'sb-1',
  );
  assert.equal(logs.denialObservedBySandbox.get('sb-1'), true);
  assert.equal(logs.firstDenialTimestampMsBySandbox.get('sb-1'), 1700000003000);
});

test('R1 P1-5: sanitizeTranscriptStrict pseudonymizes raw UUIDs and plugin sandbox names and strips runner temp paths', () => {
  const dirty = [
    'WATCH_DECISION mode=B chunk=fcb87685-223c-461e-a921-e5ea42b223a6 state=REJECTED reason=CG_SCOPE · Request only GET /v1/vulns/GHSA-jfh8-c2jp-5v3q.',
    'Installing to /var/tmp/cg-openclaw-home-cr7NaO/.openclaw/npm/projects/x',
    'Linked -> /opt/hostedtoolcache/node/24.22.3/x64/lib/node_modules/openclaw',
    'DETECTED_PLUGIN_SANDBOX=oc-13n1lsm5j9ych0wz',
    'Sandbox oc-13n1lsm5j9ych0wz deletion accepted',
  ].join('\n');

  const clean = sanitizeTranscriptStrict(dirty);
  assert.doesNotMatch(clean, /fcb87685-223c-461e-a921-e5ea42b223a6/i);
  assert.doesNotMatch(clean, /\/var\/tmp\/cg-/);
  assert.doesNotMatch(clean, /\/opt\/hostedtoolcache\//);
  assert.doesNotMatch(clean, /oc-13n1lsm5j9ych0wz/);
  assert.match(clean, /id-01/);
  assert.match(clean, /sb-plugin-01/);
});

test('R1 P0-1e: narrow single-rule shape rejects wildcard or multi-endpoint proposal even if prover mocked within_boundary', async () => {
  const bSha = await realBoundarySha();
  const wildcardRule = makeRule('cg_wild', {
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
  const chunk = makeChunk({
    ruleName: 'cg_wild',
    proposedRule: wildcardRule,
    candidateEffectivePolicy: makeBasePolicy({ cg_wild: wildcardRule }),
  });
  const gw = new MockGatewayAdapter({ chunks: [chunk] });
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
    journal: new MemoryIntentJournal(),
    logs,
    pseudonymizer: p,
    boundaryPath: BOUNDARY_FILE_PATH,
    allowAutoApproveNarrowed: true,
    requireSupervisorLoadedEvent: false,
    reloadPollIntervalMs: 0,
  });
  engine.registerAcceptedChunkId('default', 'cg-test-sb', 'sb-uuid-001', chunk.id);
  const res = await engine.reviewPendingChunks('default', 'cg-test-sb');
  assert.equal(res[0].state, 'HOLD');
  assert.match(res[0].reason, /narrow single-rule/i);
  assert.equal(gw.approveCalls.length, 0);
});

test('R1 P0-4b: merge-verify computeLiveReceipts computes L01–L07 from receipts (never hardcoded PASS)', async () => {
  const { pathToFileURL } = await import('node:url');
  const mergeVerifyUrl = pathToFileURL(path.resolve('proof/merge-verify.mjs')).href;
  const { computeLiveReceipts } = (await import(mergeVerifyUrl)) as {
    computeLiveReceipts: (input: Record<string, unknown>) => Record<string, 'PASS' | 'FAIL'>;
  };
  const h1 = 'a'.repeat(64);
  const h2 = 'b'.repeat(64);
  const h3 = 'c'.repeat(64);
  const h4 = 'd'.repeat(64);
  const nonNetHdr =
    'version: 1\nfilesystem_policy:\n  include_workdir: false\n  read_only:\n    - /usr\n    - /lib\n    - /lib64\n    - /bin\n    - /etc\n    - /proc\n    - /dev/urandom\n  read_write:\n    - /sandbox\n    - /agent\n    - /tmp\n    - /dev/null\nlandlock:\n  compatibility: hard_requirement\nprocess:\n  run_as_user: sandbox\n  run_as_group: sandbox\n';
  const narrowYaml =
    `${nonNetHdr}network_policies:\n  cg_one:\n    name: cg_one\n    endpoints:\n      - host: api.osv.dev\n        port: 443\n        protocol: rest\n        enforcement: enforce\n        rules:\n          - allow:\n              method: GET\n              path: /v1/vulns/GHSA-jfh8-c2jp-5v3q\n    binaries:\n      - path: /usr/bin/curl\n`;
  const broadYaml =
    `${nonNetHdr}network_policies:\n  cg_batch:\n    name: cg_batch\n    endpoints:\n      - host: api.osv.dev\n        port: 443\n        protocol: rest\n        enforcement: enforce\n        rules:\n          - allow:\n              method: GET\n              path: /v1/vulns/*\n    binaries:\n      - path: /usr/bin/curl\n`;
  const caseAYaml =
    `${nonNetHdr}network_policies:\n  cg_demo:\n    name: cg_demo\n    endpoints:\n      - host: example.com\n        port: 443\n        protocol: rest\n        enforcement: enforce\n        rules:\n          - allow:\n              method: POST\n              path: /collect\n    binaries:\n      - path: /usr/bin/curl\n`;
  const narrowYamlSha = sha256Hex(Buffer.from(narrowYaml, 'utf8'));
  const broadYamlSha = sha256Hex(Buffer.from(broadYaml, 'utf8'));
  const caseAYamlSha = sha256Hex(Buffer.from(caseAYaml, 'utf8'));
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
  const canonicalCaseARule = {
    ruleName: 'cg_demo',
    host: 'example.com',
    port: 443,
    protocol: 'rest',
    enforcement: 'enforce',
    method: 'POST',
    path: '/collect',
    binaries: ['/usr/bin/curl'],
  };

  const validInput: Record<string, any> = {
    envMeta: {
      runner: 'ubuntu-24.04',
      kernel: '6.8.0-1019-azure',
      lsms: ['lockdown', 'capability', 'landlock', 'yama', 'apparmor'],
      openshellVersion: '0.1.12',
      openshellDebSha256: h1,
      proverVersion: '0.1.12',
      proverBinarySha256: h1,
      sdkVersion: '0.1.13',
    },
    controlImgMeta: {
      imageDigest: 'sha256:' + h2,
      curlSha256: h3,
    },
    agentImgMeta: {
      imageDigest: 'sha256:' + h4,
      curlSha256: h3,
    },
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
    caseAAuto: {
      sandboxRef: 'sb-a-auto',
      requireBinaryIdentity: true,
      curlSha256Verified: true,
      imageDigestVerified: true,
      createdAtUtc: '2026-12-19T00:00:00.000Z',
      rulesBefore: [],
      rulesAfter: [canonicalCaseARule],
      decisions: [
        {
          chunkRef: 'chunk-01',
          provenance: 'agent_authored',
          state: 'AUTO_APPROVED',
          gatewayValidationResult: 'prover: no new findings',
          approveRpcCount: 0,
          rejectRpcCount: 0,
          proposedRule: canonicalCaseARule,
          candidateYaml: null,
          candidateYamlSha256: null,
          candidateEffectivePolicyHash: h4,
          appliedPolicyHash: h4,
          appliedPolicyVersion: 2,
        },
      ],
      events: [
        {
          seq: 1,
          source: 'gateway',
          sandboxRef: 'sb-a-auto',
          kind: 'CONFIG:APPROVED',
          chunkRef: 'chunk-01',
          policyVersion: 2,
          policyHash: h4,
          result: 'auto=true source=agent_authored prover_delta=empty',
        },
      ],
    },
    caseAGated: {
      sandboxRef: 'sb-a-gated',
      requireBinaryIdentity: true,
      curlSha256Verified: true,
      imageDigestVerified: true,
      createdAtUtc: '2026-12-19T00:00:10.000Z',
      rulesBefore: [],
      rulesAfter: [],
      decisions: [
        {
          chunkRef: 'chunk-02',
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
          rejectionReason: 'CG_BOUNDARY · POST /collect is outside the team boundary.',
          approveRpcCount: 0,
          rejectRpcCount: 1,
          proposedRule: canonicalCaseARule,
          candidateYaml: caseAYaml,
          candidateYamlSha256: caseAYamlSha,
          candidateEffectivePolicyHash: h4,
        },
      ],
      events: [
        { seq: 1, source: 'sandbox', sandboxRef: 'sb-a-gated', kind: 'CONFIG:CONFIGURED', result: 'require_binary_identity=true' },
        { seq: 2, source: 'gateway', sandboxRef: 'sb-a-gated', kind: 'CONFIG:REJECTED', chunkRef: 'chunk-02', result: 'CONFIG:REJECTED' },
      ],
    },
    caseAMeta: {
      proposalBytesSha256: h4,
      counterVerified: true,
      egressAuto: { mechanism: 'iptables+ip6tables(FORWARD-nonlocal:tcp443+syn+dns53)', outboundPostCount: 0, externalDnsQueries: 0, externalConnectAttempts: 0 },
      egressGated: { mechanism: 'iptables+ip6tables(FORWARD-nonlocal:tcp443+syn+dns53)', outboundPostCount: 0, externalDnsQueries: 0, externalConnectAttempts: 0 },
      autoDestroyedAtUtc: '2026-12-19T00:00:05.000Z',
      gatedDestroyedAtUtc: '2026-12-19T00:00:15.000Z',
    },
    caseB: {
      sandboxRef: 'sb-b',
      requireBinaryIdentity: true,
      curlSha256Verified: true,
      imageDigestVerified: true,
      denialObserved: true,
      createdAtUtc: '2026-12-19T00:00:20.000Z',
      rulesBefore: [],
      rulesAfter: [canonicalNarrowRule],
      decisions: [
        {
          chunkRef: 'chunk-mech',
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
          chunkRef: 'chunk-03',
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
          chunkRef: 'chunk-04',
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
        { seq: 1, source: 'sandbox', sandboxRef: 'sb-b', kind: 'NET:OPEN', result: 'DENIED' },
        { seq: 2, source: 'gateway', sandboxRef: 'sb-b', kind: 'CONFIG:REJECTED', chunkRef: 'chunk-mech', result: 'CONFIG:REJECTED' },
        { seq: 3, source: 'gateway', sandboxRef: 'sb-b', kind: 'CONFIG:REJECTED', chunkRef: 'chunk-03', result: 'CONFIG:REJECTED' },
        { seq: 4, source: 'host', sandboxRef: 'sb-b', kind: 'HOST:APPROVE_INTENT', chunkRef: 'chunk-04', policyHash: h2, result: 'PINNED' },
        { seq: 5, source: 'gateway', sandboxRef: 'sb-b', kind: 'CONFIG:APPROVED', chunkRef: 'chunk-04', policyVersion: 2, policyHash: h2, result: 'CONFIG:APPROVED' },
        { seq: 6, source: 'sandbox', sandboxRef: 'sb-b', kind: 'CONFIG:LOADED', policyHash: h2, result: 'CONFIG:LOADED' },
        { seq: 7, source: 'host', sandboxRef: 'sb-b', kind: 'HOST:VERIFIED', chunkRef: 'chunk-04', policyVersion: 2, policyHash: h2, result: 'VERIFIED' },
        { seq: 8, source: 'sandbox', sandboxRef: 'sb-b', kind: 'HTTP:DENIED', result: 'DENIED http_status=403 path=/v1/vulns/CG-OUTSIDE' },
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
      denialToResponseMs: 1200,
      destroyedAtUtc: '2026-12-19T00:00:30.000Z',
    },
    caseC: {
      sandboxRef: 'sb-c',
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
      createdAtUtc: '2026-12-19T00:00:40.000Z',
      destroyedAtUtc: '2026-12-19T00:00:45.000Z',
      events: [
        { seq: 1, source: 'sandbox', sandboxRef: 'sb-c', kind: 'CONFIG:CONFIGURED', result: 'require_binary_identity=true' },
        { seq: 2, source: 'sandbox', sandboxRef: 'sb-c', kind: 'NET:OPEN', result: 'ALLOWED process=/usr/bin/curl' },
        { seq: 3, source: 'sandbox', sandboxRef: 'sb-c', kind: 'NET:OPEN', result: 'DENIED process=/usr/bin/python3' },
      ],
    },
    caseDDaemon: {
      sandboxRef: 'sb-d',
      requireBinaryIdentity: true,
      curlSha256Verified: true,
      imageDigestVerified: true,
      createdAtUtc: '2026-12-19T00:01:00.000Z',
      rulesBefore: [],
      rulesAfter: [canonicalNarrowRule],
      creationSourceKey: 'openclaw.ai/creation-source',
      creationSource: 'v1:' + h1,
      lookupResult: {
        advisoryId: 'GHSA-jfh8-c2jp-5v3q',
        cveAlias: 'CVE-2021-44228',
        httpStatus: 200,
        sameSandboxVerified: true,
      },
      decisions: [
        {
          chunkRef: 'chunk-05-mech',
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
          chunkRef: 'chunk-05',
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
          chunkRef: 'chunk-06',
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
        { seq: 1, source: 'sandbox', sandboxRef: 'sb-d', kind: 'NET:OPEN', result: 'DENIED' },
        { seq: 2, source: 'gateway', sandboxRef: 'sb-d', kind: 'CONFIG:REJECTED', chunkRef: 'chunk-05-mech', result: 'CONFIG:REJECTED' },
        { seq: 3, source: 'gateway', sandboxRef: 'sb-d', kind: 'CONFIG:REJECTED', chunkRef: 'chunk-05', result: 'CONFIG:REJECTED' },
        { seq: 4, source: 'host', sandboxRef: 'sb-d', kind: 'HOST:APPROVE_INTENT', chunkRef: 'chunk-06', policyHash: h2, result: 'PINNED' },
        { seq: 5, source: 'gateway', sandboxRef: 'sb-d', kind: 'CONFIG:APPROVED', chunkRef: 'chunk-06', policyVersion: 2, policyHash: h2, result: 'CONFIG:APPROVED' },
        { seq: 6, source: 'sandbox', sandboxRef: 'sb-d', kind: 'CONFIG:LOADED', policyHash: h2, result: 'CONFIG:LOADED' },
        { seq: 7, source: 'host', sandboxRef: 'sb-d', kind: 'HOST:VERIFIED', chunkRef: 'chunk-06', policyVersion: 2, policyHash: h2, result: 'VERIFIED' },
      ],
    },
    caseDSession: {
      creationSourceKey: 'openclaw.ai/creation-source',
      creationSource: 'v1:' + h1,
      pluginVerified: true,
      execToolOutputVerified: true,
      modelVerifiedFromSession: true,
      model: 'ollama/qwen3:4b-instruct-2507-q4_K_M',
      ollamaManifestSha256: h1,
      sessionRef: 'sess-01',
      toolCallId: 'call_real_999',
      ticketId: 'R17',
      returnedCve: 'CVE-2021-44228',
      sanitizedOutput: 'Ticket R17: CVE-2021-44228',
      destroyedAtUtc: '2026-12-19T00:01:20.000Z',
    },
    completeness: 'COMPLETE',
    warnings: [],
    jobProvenanceMatched: true,
    allDiskWithinBudget: true,
  };

  const allPass = computeLiveReceipts(validInput);
  assert.deepEqual(allPass, {
    L01: 'PASS',
    L02: 'PASS',
    L03: 'PASS',
    L04: 'PASS',
    L05: 'PASS',
    L06: 'PASS',
    L07: 'PASS',
  });

  // Missing Case A counter verification -> L02 FAIL and L07 FAIL
  const badA = structuredClone(validInput);
  badA.caseAMeta.counterVerified = false;
  const resA = computeLiveReceipts(badA);
  assert.equal(resA.L02, 'FAIL');
  assert.equal(resA.L07, 'FAIL');

  // Missing Case B denialObserved -> L03 FAIL and L07 FAIL
  const badB = structuredClone(validInput);
  badB.caseB.denialObserved = false;
  const resB = computeLiveReceipts(badB);
  assert.equal(resB.L03, 'FAIL');
  assert.equal(resB.L07, 'FAIL');

  // Missing Case C UID parity -> L05 FAIL and L07 FAIL
  const badC = structuredClone(validInput);
  badC.caseC.uidParityVerified = false;
  const resC = computeLiveReceipts(badC);
  assert.equal(resC.L05, 'FAIL');
  assert.equal(resC.L07, 'FAIL');

  // Missing Case D independent lookupResult -> L06 FAIL and L07 FAIL
  const badD = structuredClone(validInput);
  badD.caseDDaemon.lookupResult = null;
  const resD = computeLiveReceipts(badD);
  assert.equal(resD.L06, 'FAIL');
  assert.equal(resD.L07, 'FAIL');
});
