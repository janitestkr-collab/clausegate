import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import YAML from 'yaml';
import { NetworkEnforcementMode } from '@ai-openshell/sdk/raw';
import { REJECTION_REASONS } from '../../contracts/types.js';
import { ClauseGateEngine, EXACT_CLEAN_VALIDATION } from '../../host/engine.js';
import { MemoryIntentJournal } from '../../host/journal.js';
import { sha256Hex } from '../../host/jcs.js';
import { LogStreamCollector } from '../../host/logs.js';
import { projectPolicyToYaml } from '../../host/policy.js';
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
} from './test-helpers.js';

async function realBoundarySha(): Promise<string> {
  return sha256Hex(await fs.readFile(BOUNDARY_FILE_PATH));
}

function setupAgentChunk(
  chunkOverrides: Parameters<typeof makeChunk>[0] = {},
  proverHandler?: ConstructorParameters<typeof MockProverRunner>[0],
  engineOverrides: Partial<ConstructorParameters<typeof ClauseGateEngine>[0]> = {},
) {
  const chunk = makeChunk(chunkOverrides);
  const gw = new MockGatewayAdapter({ chunks: [chunk] });
  const p = new Pseudonymizer();
  const logs = new LogStreamCollector(p);
  ingestConfiguredRbi(logs, 'sb-uuid-001');
  logs.ingest(
    {
      kind: 'log',
      cursor: `cur-${chunk.id}`,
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
  const prover = new MockProverRunner(proverHandler);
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
    validationRetryIntervalMs: 0,
    validationRetryAttempts: 1,
    ...engineOverrides,
  });
  engine.registerAcceptedChunkId('default', 'cg-test-sb', 'sb-uuid-001', chunk.id);
  return { chunk, gw, prover, engine, logs };
}

test('T16: equivalent port=443 and ports=[443] projects to single YAML port field', () => {
  const policy = makeBasePolicy({
    cg_one: makeRule('cg_one', { port: 443, ports: [443], advisorProposed: true }),
  });
  const res = projectPolicyToYaml(policy);
  assert.equal(res.ok, true);
  if (res.ok) {
    assert.equal(res.projected.network_policies.cg_one.endpoints[0].port, 443);
    assert.doesNotMatch(res.yamlText, /\bports:/);
    assert.doesNotMatch(res.yamlText, /advisorProposed|advisor_proposed/);
  }
});

test('T17: port and ports[0] mismatch is rejected with 0 approve RPCs', () => {
  const policy = makeBasePolicy({
    cg_bad_port: makeRule('cg_bad_port', { port: 443, ports: [8443] }),
  });
  const res = projectPolicyToYaml(policy);
  assert.equal(res.ok, false);
  if (!res.ok) {
    assert.equal(res.disposition, 'REJECT');
    assert.equal(res.code, 'PORT_MISMATCH');
  }
});

test('T18: default/UNSPECIFIED enforcement is rejected rather than silently allowing audit', () => {
  const policy = makeBasePolicy({
    cg_default_enf: makeRule('cg_default_enf', {
      enforcement: NetworkEnforcementMode.UNSPECIFIED,
    }),
  });
  const res = projectPolicyToYaml(policy);
  assert.equal(res.ok, false);
  if (!res.ok) {
    assert.equal(res.disposition, 'REJECT');
    assert.equal(res.code, 'DEFAULT_ENFORCEMENT');
  }
});

test('T19: unsupported credentialBinding field is held rather than dropped', () => {
  const policy = makeBasePolicy({
    cg_bind: makeRule('cg_bind', {
      credentialBinding: {
        $typeName: 'openshell.sandbox.v1.NetworkCredentialBinding',
        provider: 'cg-demo',
      },
    }),
  });
  const res = projectPolicyToYaml(policy);
  assert.equal(res.ok, false);
  if (!res.ok) {
    assert.equal(res.disposition, 'HOLD');
    assert.equal(res.code, 'UNSUPPORTED_FIELD');
  }
});

test('T20: YAML round-trip dropping an existing rule aborts immediately', () => {
  const policy = makeBasePolicy({
    existing_rule: makeRule('existing_rule'),
    cg_one: makeRule('cg_one'),
  });
  const res = projectPolicyToYaml(policy, {
    yamlStringify: (obj) => {
      const broken = { ...obj, network_policies: { cg_one: obj.network_policies.cg_one } };
      return YAML.stringify(broken);
    },
  });
  assert.equal(res.ok, false);
  if (!res.ok) {
    assert.equal(res.disposition, 'ABORT');
    assert.equal(res.code, 'ROUNDTRIP_MISMATCH');
  }
});

test('T21: exact clean validationResult proceeds to boundary prover', async () => {
  const bSha = await realBoundarySha();
  const { gw, prover, engine } = setupAgentChunk(
    { validationResult: EXACT_CLEAN_VALIDATION },
    async () => ({
      status: 'WITHIN_BOUNDARY',
      report: makeProverReport(),
      candidateSha256: 'c'.repeat(64),
      boundarySha256: bSha,
      proverBinarySha256: 'e'.repeat(64),
    }),
  );
  const res = await engine.reviewPendingChunks('default', 'cg-test-sb');
  assert.equal(prover.calls, 1);
  assert.equal(res[0].state, 'VERIFIED');
  assert.equal(gw.approveCalls.length, 1);
});

test('T22: prefix-only clean validationResult fails risk check with 0 prover/approve calls', async () => {
  const { gw, prover, engine } = setupAgentChunk({
    validationResult: 'prover: no new findings (partial)',
  });
  const res = await engine.reviewPendingChunks('default', 'cg-test-sb');
  assert.equal(res[0].state, 'HOLD');
  assert.equal(prover.calls, 0);
  assert.equal(gw.approveCalls.length, 0);
});

test('T23: validation unavailable holds without calling prover or approve RPC', async () => {
  const { gw, prover, engine } = setupAgentChunk({
    validationResult: 'validation unavailable',
  });
  const res = await engine.reviewPendingChunks('default', 'cg-test-sb');
  assert.equal(res[0].state, 'HOLD');
  assert.equal(prover.calls, 0);
  assert.equal(gw.approveCalls.length, 0);
});

test('T24: non-empty securityNotes rejects with CG_RISK and never calls prover or approve', async () => {
  const { gw, prover, engine } = setupAgentChunk({
    validationResult: EXACT_CLEAN_VALIDATION,
    securityNotes: 'Credential exfiltration risk detected',
  });
  const res = await engine.reviewPendingChunks('default', 'cg-test-sb');
  assert.equal(res[0].state, 'REJECTED');
  assert.equal(res[0].reason, REJECTION_REASONS.RISK);
  assert.equal(prover.calls, 0);
  assert.equal(gw.approveCalls.length, 0);
  assert.equal(gw.rejectCalls.length, 1);
  assert.equal(gw.rejectCalls[0].reason, REJECTION_REASONS.RISK);
});

test('T25: non-empty applicationError holds with 0 approve RPCs', async () => {
  const { gw, prover, engine } = setupAgentChunk({
    validationResult: EXACT_CLEAN_VALIDATION,
    applicationError: 'merge preflight failed',
  });
  const res = await engine.reviewPendingChunks('default', 'cg-test-sb');
  assert.equal(res[0].state, 'HOLD');
  assert.equal(prover.calls, 0);
  assert.equal(gw.approveCalls.length, 0);
});

test('T26: prover exit 0 within_boundary yields verified approval candidate', async () => {
  const bSha = await realBoundarySha();
  const { gw, engine } = setupAgentChunk({}, async () => ({
    status: 'WITHIN_BOUNDARY',
    report: makeProverReport(),
    candidateSha256: 'c'.repeat(64),
    boundarySha256: bSha,
    proverBinarySha256: 'e'.repeat(64),
  }));
  const res = await engine.reviewPendingChunks('default', 'cg-test-sb');
  assert.equal(res[0].state, 'VERIFIED');
  assert.equal(res[0].proverReport?.exit_code, 0);
  assert.equal(gw.approveCalls.length, 1);
});

test('T27: prover exit 1 exceeds_boundary retains counterexample and rejects with 0 approve RPCs', async () => {
  const bSha = await realBoundarySha();
  const broadRule = makeRule('cg_batch', {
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
  const ce = {
    domain: 'network',
    host: 'api.osv.dev',
    port: 443,
    protocol: 'rest',
    method: 'GET',
    path: '/v1/vulns/OTHER',
  };
  const { gw, engine } = setupAgentChunk(
    {
      ruleName: 'cg_batch',
      proposedRule: broadRule,
      candidateEffectivePolicy: makeBasePolicy({ cg_batch: broadRule }),
    },
    async () => ({
      status: 'EXCEEDS_BOUNDARY',
      report: makeProverReport({
        result: 'exceeds_boundary',
        exit_code: 1,
        counterexample: ce,
      }),
      candidateSha256: 'c'.repeat(64),
      boundarySha256: bSha,
      proverBinarySha256: 'e'.repeat(64),
    }),
  );
  const res = await engine.reviewPendingChunks('default', 'cg-test-sb');
  assert.equal(res[0].state, 'REJECTED');
  assert.equal(res[0].reason, REJECTION_REASONS.SCOPE_CASE_B);
  assert.deepEqual(res[0].proverReport?.counterexample, ce);
  assert.equal(gw.approveCalls.length, 0);
  assert.equal(gw.rejectCalls.length, 1);
});

test('T28: prover exit 2 error holds with 0 approve RPCs', async () => {
  const bSha = await realBoundarySha();
  const { gw, engine } = setupAgentChunk({}, async () => ({
    status: 'ERROR',
    report: makeProverReport({
      result: 'error',
      exit_code: 2,
      reason_code: 'invalid_input',
      reason: 'YAML parse error',
    }),
    reason: 'YAML parse error',
    candidateSha256: 'c'.repeat(64),
    boundarySha256: bSha,
    proverBinarySha256: 'e'.repeat(64),
  }));
  const res = await engine.reviewPendingChunks('default', 'cg-test-sb');
  assert.equal(res[0].state, 'HOLD');
  assert.equal(gw.approveCalls.length, 0);
});

test('T29: prover exit 3 unsupported holds with 0 approve RPCs', async () => {
  const bSha = await realBoundarySha();
  const { gw, engine } = setupAgentChunk({}, async () => ({
    status: 'UNSUPPORTED',
    report: makeProverReport({
      result: 'unsupported',
      exit_code: 3,
      reason_code: 'unsupported_policy_shape',
      reason: 'REST audit mode unsupported',
    }),
    reason: 'REST audit mode unsupported',
    candidateSha256: 'c'.repeat(64),
    boundarySha256: bSha,
    proverBinarySha256: 'e'.repeat(64),
  }));
  const res = await engine.reviewPendingChunks('default', 'cg-test-sb');
  assert.equal(res[0].state, 'HOLD');
  assert.equal(gw.approveCalls.length, 0);
});

test('T30: prover exit 3 inconclusive holds with 0 approve RPCs', async () => {
  const bSha = await realBoundarySha();
  const { gw, engine } = setupAgentChunk({}, async () => ({
    status: 'INCONCLUSIVE',
    report: makeProverReport({
      result: 'inconclusive',
      exit_code: 3,
      reason_code: 'solver_unknown',
      reason: 'Z3 returned unknown',
    }),
    reason: 'Z3 returned unknown',
    candidateSha256: 'c'.repeat(64),
    boundarySha256: bSha,
    proverBinarySha256: 'e'.repeat(64),
  }));
  const res = await engine.reviewPendingChunks('default', 'cg-test-sb');
  assert.equal(res[0].state, 'HOLD');
  assert.equal(gw.approveCalls.length, 0);
});
