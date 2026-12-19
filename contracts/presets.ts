import { compile, type Action, type Clause, type RequestScope } from './team.js';

function rule(name: string, host: string, path: string, action: Action = 'allow', method = 'GET', role = '*'): Clause {
  return { name, host, path, action, method, role, enabled: true, match: path.endsWith('/') ? 'prefix' : 'exact' };
}

const osv = 'api.osv.dev';
const gh = 'api.github.com';
const npm = 'registry.npmjs.org';
const pypi = 'pypi.org';

export const presets = [
  {
    title: 'OSV Security Triage', role: 'analyst',
    rules: [
      rule('read_advisory', osv, '/v1/vulns/GHSA-jfh8-c2jp-5v3q', 'allow', 'GET', 'analyst'),
      rule('read_cve', osv, '/v1/vulns/CVE-2021-44228'),
      rule('review_batch', osv, '/v1/querybatch', 'escalate', 'POST'),
      rule('block_upload', 'example.com', '/collect', 'deny', 'POST'),
    ],
  },
  {
    title: 'Package Release Audit', role: 'auditor',
    rules: [
      rule('npm_metadata', npm, '/express/5.1.0', 'allow', 'GET', 'auditor'),
      rule('pypi_metadata', pypi, '/pypi/flask/3.1.0/json', 'allow', 'GET', 'auditor'),
      rule('github_releases', gh, '/repos/pallets/flask/releases/tags/', 'allow', 'GET', 'auditor'),
      rule('review_archive', npm, '/express/-/', 'escalate'),
      rule('block_publish', npm, '/express', 'deny', 'PUT'),
    ],
  },
  {
    title: 'Multi-Service Incident Ops', role: 'responder',
    rules: [
      rule('incident_status', 'www.githubstatus.com', '/api/v2/summary.json'),
      rule('release_notes', gh, '/repos/pallets/flask/releases/'),
      rule('review_rollback', gh, '/repos/pallets/flask/actions/workflows/', 'escalate', 'POST'),
      rule('block_issue_write', gh, '/repos/pallets/flask/issues', 'deny', 'POST'),
    ],
  },
];

export function example(r: Clause, role: string): RequestScope {
  return { host: r.host, method: r.method, role,
    path: r.path + (r.match === 'prefix' ? (r.name === 'github_releases' ? '3.1.0' : 'sample') : '') };
}

// Fixed Case E requests stay independent of editable paths and rule names.
export const releasePreset = presets[1];
export const releaseTrace = [
  ['GET', npm, '/express/5.1.0', 'allow', 'Express 5.1.0'],
  ['GET', pypi, '/pypi/flask/3.1.0/json', 'allow', 'Flask 3.1.0 on PyPI'],
  ['GET', gh, '/repos/pallets/flask/releases/tags/3.1.0', 'allow', 'Flask 3.1.0 on GitHub'],
  ['GET', npm, '/express/-/express-5.1.0.tgz', 'escalate', 'Express archive'],
  ['PUT', npm, '/express', 'deny', 'Publish Express'],
  ['GET', gh, '/repos/pallets/flask/issues', 'deny', 'Flask issues'],
] as const;

const baseline = compile(releasePreset.rules);
export function releaseImpact(policy: ReturnType<typeof compile>, role: string) {
  function assess(current: typeof policy) {
    const counts = { allow: 0, escalate: 0, deny: 0 };
    const missing: string[] = [];
    let required = 0;
    for (const [method, host, path, expected, label] of releaseTrace) {
      const { action } = current.decide({ method, host, path, role });
      counts[action]++;
      if (expected === 'allow') {
        required++;
        if (action !== 'allow') missing.push(label);
      }
    }
    return { ...counts, lookups: (required - missing.length) + '/' + required, missing };
  }
  return { before: assess(baseline), after: assess(policy) };
}
