import YAML from 'yaml';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { compile, type Clause } from '../contracts/team.js';
import type { ProverRunner } from './prover.js';

type NativePath = { method: string; path: string };
type NativeRule = {
  binaries: { path: string }[];
  endpoints: {
    port: number; host: string; protocol: string; enforcement: string;
    rules: { allow: NativePath }[]; deny_rules?: NativePath[];
  }[];
};

// Read the legacy curl/443 boundary and the same OpenShell subset written by Studio.
function fromNative(network: Record<string, NativeRule>): Clause[] {
  const clauses: Clause[] = [];
  for (const [name, rule] of Object.entries(network)) {
    if (rule.binaries.length !== 1 || rule.binaries[0].path !== '/usr/bin/curl')
      throw Error('Expected a curl boundary');
    let ordinal = 0;
    for (const ep of rule.endpoints) {
      if (ep.port !== 443 || ep.protocol !== 'rest' || ep.enforcement !== 'enforce')
        throw Error('Expected REST enforce on port 443');
      function add(action: 'allow' | 'deny', scope: NativePath) {
        const prefix = scope.path.endsWith('/**');
        clauses.push({
          name: ordinal++ ? name + '_' + ordinal : name,
          action, enabled: true, role: '*', host: ep.host, method: scope.method,
          match: prefix ? 'prefix' : 'exact', path: prefix ? scope.path.slice(0,-2) : scope.path,
        });
      }
      for (const item of ep.rules) add('allow', item.allow);
      for (const block of ep.deny_rules ?? []) add('deny', block);
    }
  }
  return clauses;
}

export function readBoundary(source: string) {
  const doc = YAML.parse(source, { maxAliasCount: 0 });
  if (doc?.version === 2 && Object.keys(doc).every(k => ['version','role','rules'].includes(k))) {
    const policy = compile(doc.rules);
    const role: string = doc.role;
    const native = policy.exportYaml(role);
    return { ...policy, role, native };
  }
  if (doc?.version !== 1 || !doc.network_policies) throw Error('Expected a team v2 or OpenShell v1 boundary');
  return { ...compile(fromNative(doc.network_policies)), role: 'sandbox', native: null };
}

// Keep the prover on native OpenShell bytes. The caller pins the source separately.
export async function proveBoundary(prover: ProverRunner, candidate: string, sourcePath: string, native: string | null) {
  if (!native) return prover.checkBoundary(candidate, sourcePath);
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'clausegate-team-'));
  const file = path.join(dir, 'policy.yaml');
  try {
    await fs.writeFile(file, native, { flag: 'wx', mode: 0o600 });
    return await prover.checkBoundary(candidate, file);
  } finally {
    await fs.rm(file, { force: true });
    await fs.rmdir(dir);
  }
}
