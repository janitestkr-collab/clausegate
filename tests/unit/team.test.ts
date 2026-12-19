import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import YAML from 'yaml';
import { compile } from '../../contracts/team.js';
import { example, presets, releaseImpact, releasePreset } from '../../contracts/presets.js';
import { readBoundary } from '../../host/team-boundary.js';
import { ClauseGateEngine } from '../../host/engine.js';
import { MemoryIntentJournal } from '../../host/journal.js';
import { sha256Hex } from '../../host/jcs.js';
import { LogStreamCollector } from '../../host/logs.js';
import { Pseudonymizer } from '../../host/sanitizer.js';
import { makeChunk, makeProverReport, MockGatewayAdapter, MockProverRunner, ingestConfiguredRbi } from './test-helpers.js';

const file = 'contracts/team-boundary.yaml';
const source = readFileSync(file, 'utf8');
const team = readBoundary(source);

test('Studio Test keeps the selected role on an auditor-only rule', () => {
  const request = example(releasePreset.rules[0], 'guest');
  assert.deepEqual(request, { method: 'GET', host: 'registry.npmjs.org', path: '/express/5.1.0', role: 'guest' });
  assert.equal(team.decide(request).action, 'deny');
  assert.equal(team.decide({ ...request, role: 'auditor' }).action, 'allow');
});

test('Studio exports an empty network map for guest and counts auditor grants', () => {
  const { allowed, yaml } = team.exportPolicy('guest');
  assert.equal(allowed, 0);
  assert.deepEqual(YAML.parse(yaml).network_policies, {});
  assert.equal(readBoundary(yaml).decide(example(releasePreset.rules[0], 'auditor')).action, 'deny');
  assert.equal(team.exportPolicy('auditor').allowed, 3);
});

test('Six release requests isolate the required lookup lost when npm is disabled', () => {
  const rules = structuredClone(releasePreset.rules);
  rules.find(rule => rule.name === 'npm_metadata')!.enabled = false;
  assert.deepEqual(releaseImpact(compile(rules), 'auditor'), {
    before: { allow: 3, escalate: 1, deny: 2, lookups: '3/3', missing: [] },
    after: { allow: 2, escalate: 1, deny: 3, lookups: '2/3', missing: ['Express 5.1.0'] },
  });
});

test('Case E: Studio and host agree on the same three metadata reads and policy exceptions', () => {
  assert.deepEqual(YAML.parse(source).rules, presets[1].rules);
  const native = readBoundary(team.exportYaml(team.role));
  for (const [host, path, action] of [
    ['registry.npmjs.org', '/express/5.1.0', 'allow'],
    ['pypi.org', '/pypi/flask/3.1.0/json', 'allow'],
    ['api.github.com', '/repos/pallets/flask/releases/tags/3.1.0', 'allow'],
    ['api.github.com', '/repos/pallets/flask/releases/tags-old/3.1.0', 'deny'],
    ['registry.npmjs.org', '/express/-/express-5.1.0.tgz', 'escalate'],
  ]) {
    const q = { host, path, method: 'GET', role: 'auditor' };
    assert.equal(team.decide(q).action, action);
    assert.equal(native.decide(q).action, action === 'allow' ? 'allow' : 'deny');
    assert.equal(team.decide({ ...q, role: 'guest' }).action === 'allow', false);
  }
});

test('Conflicts are order independent, surface full shadows and survive role-specific export', () => {
  const allow = presets[1].rules[2];
  const review = { ...allow, action: 'escalate' as const, name: 'review', path: allow.path + 'dev/' };
  const deny = { ...review, action: 'deny' as const, name: 'stop' };
  const rules = [allow, review, deny];
  const q = { ...review, path: review.path + 'test' };
  const policy = compile(rules);
  assert.ok(policy.diagnostics.some(d => d.includes('stop shadows review')));
  assert.equal(policy.decide(q).clause, 'stop');
  assert.deepEqual(policy.decide(q), compile([...rules].reverse()).decide(q));
  assert.equal(readBoundary(policy.exportYaml('auditor')).decide(q).action, 'deny');
  assert.equal(compile([allow, review, { ...deny, enabled: false }]).decide(q).action, 'escalate');
  assert.throws(() => compile([allow, allow]), /unique/);
});

test('Gateway flow uses the compiled boundary for an exact PyPI proposal and holds archive review', async () => {
  for (const review of [false, true]) {
    const chunk = makeChunk();
    const ep = chunk.proposedRule!.endpoints[0];
    ep.host = review ? 'registry.npmjs.org' : 'pypi.org';
    ep.rules[0].allow!.path = review ? '/express/-/express-5.1.0.tgz' : '/pypi/flask/3.1.0/json';
    const gateway = new MockGatewayAdapter({ chunks: [chunk] });
    const pseudonymizer = new Pseudonymizer();
    const logs = new LogStreamCollector(pseudonymizer);
    ingestConfiguredRbi(logs);
    logs.seenProposedChunkIds.add(chunk.id);
    const prover = new MockProverRunner(async (_, path) => ({
      status: 'WITHIN_BOUNDARY', report: makeProverReport(), candidateSha256: 'c'.repeat(64),
      boundarySha256: sha256Hex(readFileSync(path)), proverBinarySha256: 'e'.repeat(64),
    }));
    const engine = new ClauseGateEngine({ gateway, prover, logs, pseudonymizer, journal: new MemoryIntentJournal(),
      boundaryPath: file, allowAutoApproveNarrowed: true, requireSupervisorLoadedEvent: false, reloadPollIntervalMs: 0 });
    engine.registerAcceptedChunkId('default', 'cg-test-sb', 'sb-uuid-001', chunk.id);
    const [result] = await engine.reviewPendingChunks('default', 'cg-test-sb');
    assert.equal(result.state, review ? 'HOLD' : 'VERIFIED', result.reason);
    if (review) assert.match(result.reason, /review_archive/);
    assert.equal(gateway.approveCalls.length, review ? 0 : 1);
  }
});
