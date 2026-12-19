import { readFileSync } from 'node:fs';
import { readBoundary } from '../dist/host/team-boundary.js';
import { releases, replay } from './workloads.mjs';

const policy = readBoundary(readFileSync(new URL('../contracts/team-boundary.yaml', import.meta.url), 'utf8'));
const rows = replay(policy, releases, policy.role);
console.table(rows.map(({ request, action, clause }) => ({ ...request, action, clause })));
if (!process.argv.includes('--live')) {
  console.log('Local policy replay only. Add --live for the three public metadata GETs.');
} else {
  const checks = [
    data => data.name === 'express' && data.version === '5.1.0' && !!data.dist?.integrity,
    data => data.info?.name?.toLowerCase() === 'flask' && data.info.version === '3.1.0' &&
      data.urls?.some(file => !file.yanked && file.digests?.sha256),
    data => data.tag_name === '3.1.0' && data.draft === false && data.prerelease === false,
  ];
  for (const [i, { request, action }] of rows.entries()) {
    if (action !== 'allow' || request.method !== 'GET') continue;
    const response = await fetch('https://' + request.host + request.path, {
      redirect: 'error', signal: AbortSignal.timeout(15000),
      headers: { 'User-Agent': 'ClauseGate-release-audit', Accept: 'application/json' },
    });
    if (!response.ok || !checks[i](await response.json())) {
      throw Error(request.host + ' failed release metadata check, HTTP ' + response.status);
    }
    console.log(request.host, request.path, response.status, 'metadata matched');
  }
}
