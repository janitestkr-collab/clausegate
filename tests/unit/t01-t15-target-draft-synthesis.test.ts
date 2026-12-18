import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { ClauseGateEngine } from '../../host/engine.js';
import { MemoryIntentJournal } from '../../host/journal.js';
import { sha256Hex } from '../../host/jcs.js';
import { LogStreamCollector } from '../../host/logs.js';
import { verifyServerCandidateSynthesis } from '../../host/policy.js';
import { Pseudonymizer } from '../../host/sanitizer.js';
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

function makeEngine(
  gw: MockGatewayAdapter,
  prover: MockProverRunner,
  logs: LogStreamCollector,
  pseudonymizer: Pseudonymizer,
  extra: Partial<ConstructorParameters<typeof ClauseGateEngine>[0]> = {},
) {
  ingestConfiguredRbi(logs, gw.sandboxes[0]?.id ?? 'sb-uuid-001');
  return new ClauseGateEngine({
    gateway: gw,
    prover,
    journal: new MemoryIntentJournal(),
    logs,
    pseudonymizer,
    boundaryPath: BOUNDARY_FILE_PATH,
    requireSupervisorLoadedEvent: false,
    reloadPollIntervalMs: 0,
    validationRetryIntervalMs: 0,
    validationRetryAttempts: 1,
    ...extra,
  });
}

test('T01: matching sandbox name and immutable ID in allowed workspace is accepted', async () => {
  const gw = new MockGatewayAdapter();
  const p = new Pseudonymizer();
  const logs = new LogStreamCollector(p);
  const engine = makeEngine(gw, new MockProverRunner(), logs, p);

  const res = await engine.verifyTarget('default', 'cg-test-sb');
  assert.equal(res.ok, true);
  assert.equal(res.disposition, 'READY');
  assert.equal(res.sandbox?.id, 'sb-uuid-001');
});

test('T02: sandbox in a non-allowed workspace is ignored', async () => {
  const gw = new MockGatewayAdapter({
    sandboxes: [makeSandboxRef({ workspace: 'other-ws', name: 'cg-test-sb' })],
  });
  const p = new Pseudonymizer();
  const logs = new LogStreamCollector(p);
  const engine = makeEngine(gw, new MockProverRunner(), logs, p, {
    allowedWorkspaces: ['default'],
  });

  const res = await engine.verifyTarget('other-ws', 'cg-test-sb');
  assert.equal(res.ok, false);
  assert.equal(res.disposition, 'IGNORE');
  assert.equal(gw.approveCalls.length, 0);
});

test('T03: same sandbox name returning a new immutable ID aborts immediately', async () => {
  const gw = new MockGatewayAdapter();
  const p = new Pseudonymizer();
  const logs = new LogStreamCollector(p);
  const engine = makeEngine(gw, new MockProverRunner(), logs, p);

  const first = await engine.verifyTarget('default', 'cg-test-sb');
  assert.equal(first.ok, true);

  gw.sandboxes = [makeSandboxRef({ id: 'sb-uuid-999-replaced', name: 'cg-test-sb' })];
  const second = await engine.verifyTarget('default', 'cg-test-sb');
  assert.equal(second.ok, false);
  assert.equal(second.disposition, 'ABORT');
  assert.equal(gw.approveCalls.length, 0);
});

test('T04: global proposal_approval_mode=auto aborts protected review', async () => {
  const gw = new MockGatewayAdapter({
    config: makeSandboxConfig({
      settings: {
        proposal_approval_mode: {
          scope: 'global',
          value: {
            $typeName: 'openshell.sandbox.v1.SettingValue',
            value: { case: 'stringValue', value: 'auto' },
          },
        },
      },
    }),
  });
  const p = new Pseudonymizer();
  const logs = new LogStreamCollector(p);
  const engine = makeEngine(gw, new MockProverRunner(), logs, p);

  const res = await engine.verifyTarget('default', 'cg-test-sb');
  assert.equal(res.ok, false);
  assert.equal(res.disposition, 'ABORT');
  assert.equal(gw.approveCalls.length, 0);
});

test('T05: global policySource holds approval without calling approve RPC', async () => {
  const gw = new MockGatewayAdapter({
    config: makeSandboxConfig({ policySource: 'global' }),
  });
  const p = new Pseudonymizer();
  const logs = new LogStreamCollector(p);
  const engine = makeEngine(gw, new MockProverRunner(), logs, p);

  const res = await engine.verifyTarget('default', 'cg-test-sb');
  assert.equal(res.ok, false);
  assert.equal(res.disposition, 'HOLD');
  assert.equal(gw.approveCalls.length, 0);
});

test('T06: agent_authored chunk correlated via CONFIG:PROPOSED + accepted_chunk_ids is processed and verified', async () => {
  const bSha = await realBoundarySha();
  const chunk = makeChunk();
  const gw = new MockGatewayAdapter({ chunks: [chunk] });
  const p = new Pseudonymizer();
  const logs = new LogStreamCollector(p);
  logs.ingest(
    {
      kind: 'log',
      cursor: 'c1',
      line: {
        sandboxId: 'sb-uuid-001',
        timestampMs: Date.now(),
        level: 'INFO',
        target: 'ocsf',
        source: 'gateway',
        message: `CONFIG:PROPOSED chunk ${chunk.id}`,
        fields: { chunk_id: chunk.id },
      },
    },
    'sb-uuid-001',
  );
  const prover = new MockProverRunner(async () => ({
    status: 'WITHIN_BOUNDARY',
    report: makeProverReport(),
    candidateSha256: 'c'.repeat(64),
    boundarySha256: bSha,
    proverBinarySha256: 'e'.repeat(64),
  }));
  const engine = makeEngine(gw, prover, logs, p, { allowAutoApproveNarrowed: true });
  engine.registerAcceptedChunkId('default', 'cg-test-sb', 'sb-uuid-001', chunk.id);

  const results = await engine.reviewPendingChunks('default', 'cg-test-sb');
  assert.equal(results.length, 1);
  assert.equal(results[0].provenance, 'agent_authored');
  assert.equal(results[0].state, 'VERIFIED');
  assert.equal(gw.approveCalls.length, 1);
  assert.equal(gw.approveCalls[0].reviewToken, chunk.reviewToken);
});

test('T07: mechanistic (inferred) draft is inspected but NEVER auto-approved', async () => {
  const bSha = await realBoundarySha();
  const chunk = makeChunk({ id: '22222222-2222-4222-8222-222222222222' });
  const gw = new MockGatewayAdapter({ chunks: [chunk] });
  const p = new Pseudonymizer();
  const logs = new LogStreamCollector(p);
  logs.ingest(
    {
      kind: 'log',
      cursor: 'c-deny',
      line: {
        sandboxId: 'sb-uuid-001',
        timestampMs: Date.now(),
        level: 'INFO',
        target: 'ocsf',
        source: 'sandbox',
        message: 'NET:OPEN DENIED api.osv.dev:443',
        fields: { event_kind: 'NET:OPEN' },
      },
    },
    'sb-uuid-001',
  );
  const prover = new MockProverRunner(async () => ({
    status: 'WITHIN_BOUNDARY',
    report: makeProverReport(),
    candidateSha256: 'c'.repeat(64),
    boundarySha256: bSha,
    proverBinarySha256: 'e'.repeat(64),
  }));
  const engine = makeEngine(gw, prover, logs, p, { allowAutoApproveNarrowed: true });
  engine.setMechanisticNoProposalWindow('default', 'cg-test-sb', 'sb-uuid-001', true);

  const results = await engine.reviewPendingChunks('default', 'cg-test-sb');
  assert.equal(results.length, 1);
  assert.equal(results[0].provenance, 'mechanistic (inferred)');
  assert.equal(results[0].state, 'HOLD');
  assert.equal(prover.calls, 1);
  assert.equal(gw.approveCalls.length, 0);
});

test('T08: chunk with unknown provenance is held with 0 approve RPCs', async () => {
  const chunk = makeChunk({ id: '33333333-3333-4333-8333-333333333333' });
  const gw = new MockGatewayAdapter({ chunks: [chunk] });
  const p = new Pseudonymizer();
  const logs = new LogStreamCollector(p);
  const engine = makeEngine(gw, new MockProverRunner(), logs, p, { allowAutoApproveNarrowed: true });

  const results = await engine.reviewPendingChunks('default', 'cg-test-sb');
  assert.equal(results.length, 1);
  assert.equal(results[0].provenance, 'unknown');
  assert.equal(results[0].state, 'HOLD');
  assert.equal(gw.approveCalls.length, 0);
});

test('T09: same chunk ID received twice is processed only once', async () => {
  const bSha = await realBoundarySha();
  const chunk = makeChunk({ id: '44444444-4444-4444-8444-444444444444' });
  const gw = new MockGatewayAdapter({ chunks: [chunk] });
  const p = new Pseudonymizer();
  const logs = new LogStreamCollector(p);
  logs.ingest(
    {
      kind: 'log',
      cursor: 'c9',
      line: {
        sandboxId: 'sb-uuid-001',
        timestampMs: Date.now(),
        level: 'INFO',
        target: 'ocsf',
        source: 'gateway',
        message: `CONFIG:PROPOSED chunk ${chunk.id}`,
        fields: { chunk_id: chunk.id },
      },
    },
    'sb-uuid-001',
  );
  const prover = new MockProverRunner(async () => ({
    status: 'WITHIN_BOUNDARY',
    report: makeProverReport(),
    candidateSha256: 'c'.repeat(64),
    boundarySha256: bSha,
    proverBinarySha256: 'e'.repeat(64),
  }));
  const engine = makeEngine(gw, prover, logs, p, { allowAutoApproveNarrowed: true });
  engine.registerAcceptedChunkId('default', 'cg-test-sb', 'sb-uuid-001', chunk.id);

  const r1 = await engine.reviewPendingChunks('default', 'cg-test-sb');
  assert.equal(r1[0].state, 'VERIFIED');
  // Re-inject same chunk ID as pending to simulate duplicate delivery
  gw.chunks = [makeChunk({ id: chunk.id, status: 'pending' })];
  const r2 = await engine.reviewPendingChunks('default', 'cg-test-sb');
  assert.equal(r2[0].approveRpcCalled, false);
  assert.equal(gw.approveCalls.length, 1);
});

test('T10: superseded chunk is marked terminal and never reused', async () => {
  const oldId = '55555555-5555-4555-8555-555555555551';
  const newId = '55555555-5555-4555-8555-555555555552';
  const oldChunk = makeChunk({ id: oldId, status: 'pending' });
  const superseding = makeChunk({ id: newId, status: 'pending', supersedesChunkId: oldId });
  const gw = new MockGatewayAdapter({ chunks: [oldChunk, superseding] });
  const p = new Pseudonymizer();
  const logs = new LogStreamCollector(p);
  const engine = makeEngine(gw, new MockProverRunner(), logs, p, { allowAutoApproveNarrowed: true });

  const results = await engine.reviewPendingChunks('default', 'cg-test-sb');
  assert.equal(results[0].chunkId, oldId);
  assert.equal(results[0].state, 'HOLD');
  assert.match(results[0].reason, /superseded/i);
  assert.equal(gw.approveCalls.length, 0);
});

test('T11: local synthesis adding one unused ruleName matches server candidate', () => {
  const current = makeBasePolicy();
  const rule = makeRule('cg_one');
  const candidate = makeBasePolicy({ cg_one: rule });
  const res = verifyServerCandidateSynthesis(current, candidate, 'cg_one', rule);
  assert.equal(res.ok, true);
});

test('T12: colliding with an existing ruleName key aborts synthesis', () => {
  const existingRule = makeRule('cg_one');
  const current = makeBasePolicy({ cg_one: existingRule });
  const candidate = makeBasePolicy({ cg_one: existingRule });
  const res = verifyServerCandidateSynthesis(current, candidate, 'cg_one', existingRule);
  assert.equal(res.ok, false);
  if (!res.ok) {
    assert.equal(res.disposition, 'ABORT');
    assert.equal(res.code, 'EXISTING_RULE_KEY_COLLISION');
  }
});

test('T13: mutation of any non-network or extra field in server candidate aborts', () => {
  const current = makeBasePolicy();
  const rule = makeRule('cg_one');
  const mutatedCandidate = makeBasePolicy({ cg_one: rule });
  mutatedCandidate.landlock = {
    $typeName: 'openshell.sandbox.v1.LandlockPolicy',
    compatibility: 'best_effort',
  };
  const res = verifyServerCandidateSynthesis(current, mutatedCandidate, 'cg_one', rule);
  assert.equal(res.ok, false);
  if (!res.ok) {
    assert.equal(res.disposition, 'ABORT');
    assert.equal(res.code, 'CANDIDATE_MISMATCH');
  }
});

test('T14: missing server candidateEffectivePolicy holds without approval', () => {
  const current = makeBasePolicy();
  const rule = makeRule('cg_one');
  const res = verifyServerCandidateSynthesis(current, undefined, 'cg_one', rule);
  assert.equal(res.ok, false);
  if (!res.ok) {
    assert.equal(res.disposition, 'HOLD');
    assert.equal(res.code, 'MISSING_CANDIDATE_POLICY');
  }
});

test('T15: different map insertion order in networkPolicies is equivalent', () => {
  const ruleA = makeRule('alpha_rule');
  const ruleB = makeRule('beta_rule');
  const current = makeBasePolicy({ alpha_rule: ruleA });
  const candidateReversed = makeBasePolicy();
  candidateReversed.networkPolicies = {
    beta_rule: ruleB,
    alpha_rule: ruleA,
  };
  const res = verifyServerCandidateSynthesis(current, candidateReversed, 'beta_rule', ruleB);
  assert.equal(res.ok, true);
});
