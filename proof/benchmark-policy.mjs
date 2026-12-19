import { compile } from '../dist/contracts/team.js';
import { presets } from '../dist/contracts/presets.js';
import { triage, releases, replay } from './workloads.mjs';

console.log('LOCAL policy-only replay · no gateway, prover, network or human timing · separate from CI 50411439386');
console.log('Manual model: one intervention per request. Completion = final allow/deny before operator input.');
console.log('Saved = manual turns minus escalations. Required reads = allowed / expected GETs. Latency = warmed mean per decision.');
for (const [index, trace] of [triage, releases].entries()) {
  const { title, rules, role } = presets[index];
  const policy = compile(rules);
  const rows = replay(policy, trace, role);
  const turns = rows.filter(r => r.action === 'escalate').length;
  const n = rows.length;
  const reads = trace.filter(t => t[3] === 'allow').length;
  const completed = rows.filter(r => r.action === 'allow').length;
  const run = () => { for (const row of rows) policy.decide(row.request); };
  for (let i = 0; i < 1000; i++) run();
  const start = performance.now();
  for (let i = 0; i < 10000; i++) run();
  const us = (performance.now() - start) * 1000 / (10000 * n);
  console.log(title, '·', n, 'requests ·', completed + '/' + reads, 'required reads allowed');
  console.table([
    { mode: 'Manual (modeled)', turns: n, saved: 0, completion: '0%', mean_us: 'unmeasured' },
    { mode: 'ClauseGate', turns, saved: n - turns, completion: ((n-turns)*100/n).toFixed(1)+'%', mean_us: us.toFixed(3) },
  ]);
}
