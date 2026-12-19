// Offline by default. Only --run creates a disposable sandbox and sends GETs.
import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { mkdtempSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { releasePreset } from '../dist/contracts/presets.js';
import { compile } from '../dist/contracts/team.js';
import { releases, replay } from './workloads.mjs';

const policy = compile(releasePreset.rules);
const rows = replay(policy, releases, releasePreset.role);
const yaml = policy.exportYaml(releasePreset.role);
if (process.argv.length === 2) {
  process.stdout.write(yaml);
} else if (process.argv.length === 3 && process.argv[2] === '--run' && process.platform === 'linux') {
  const name = 'cg-e-' + randomUUID();
  const dir = mkdtempSync(join(tmpdir(), 'clausegate-e-'));
  const file = join(dir, 'policy.yaml');
  const sandbox = (...args) => execFileSync('openshell', ['sandbox', ...args],
    { encoding: 'utf8', timeout: 120000, stdio: ['ignore', 'pipe', 'inherit'] });
  console.error('Case E sandbox', name);
  try {
    writeFileSync(file, yaml, { mode: 0o600 });
    sandbox('create', '--name', name, '--from', 'cg-sandbox:latest', '--policy', file,
      '--no-auto-providers', '--detach');
    try {
      for (const { request, action } of rows) {
        const url = 'https://' + request.host + request.path;
        if (action !== 'allow' || request.method !== 'GET') {
          console.log('Local only', action, request.method, url);
          continue;
        }
        const status = sandbox('exec', name, '--', '/usr/bin/curl', '-q', '-sS', '--no-location',
          '--max-time', '15', '-o', '/dev/null', '-w', '%{http_code}', url).trim();
        console.log(name, 'GET', url, 'HTTP', status);
        if (status !== '200') throw Error('Expected HTTP 200 from ' + request.host);
      }
    } finally {
      sandbox('delete', name);
    }
  } finally {
    unlinkSync(file);
    rmdirSync(dir);
  }
} else {
  throw Error('Usage: node proof/case-e-openshell.mjs [--run (Linux only)]');
}
