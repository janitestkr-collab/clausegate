import { readFileSync } from 'node:fs';
import { readBoundary } from './team-boundary.js';

const [file, method, host, path, role] = process.argv.slice(2);
if (!file || (method && (!host || !path))) {
  console.error('Usage: node dist/host/team-cli.js boundary.yaml [METHOD HOST PATH [ROLE]]');
  process.exit(2);
}
try {
  const policy = readBoundary(readFileSync(file, 'utf8'));
  for (const note of policy.diagnostics) console.error(note);
  if (!method) process.stdout.write(policy.exportYaml(policy.role));
  else console.log(JSON.stringify(policy.decide({ method, host, path, role: role ?? policy.role })));
} catch (err) {
  console.error((err as Error).message);
  process.exitCode = 1;
}
