/** Pure policy logic shared by the host and the offline Inspector. */
export const methods = ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'];
export const actions = ['deny', 'escalate', 'allow'] as const;
export type Action = typeof actions[number];
export type RequestScope = { host: string; method: string; path: string; role: string };
export interface Clause extends RequestScope {
  name: string;
  action: Action;
  match: 'exact' | 'prefix';
  enabled: boolean;
}

const identifier = /^[a-zA-Z][a-zA-Z0-9_-]{0,62}$/;
const fields = ['name', 'action', 'host', 'method', 'path', 'role', 'enabled', 'match'];
function checkScope(q: RequestScope, rule = false) {
  if (![q.method, q.host, q.path, q.role].every(v => typeof v === 'string')) throw Error('Incomplete request');
  if (!(rule && q.role === '*') && !identifier.test(q.role)) throw Error('Enter a role such as analyst');
  if (!methods.includes(q.method)) throw Error('Choose an HTTP method');
  if (q.host.length > 253 || !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$/i.test(q.host))
    throw Error('Enter a DNS host without protocol or port');
  if (!/^\/[a-zA-Z0-9._~@+/-]*$/.test(q.path) || q.path.includes('//') || /\/\.{1,2}(\/|$)/.test(q.path))
    throw Error('Use an absolute path without query, escapes or dot segments');
}

function covers(a: Clause, b: RequestScope, prefix = false) {
  return a.host.toLowerCase() === b.host.toLowerCase() && a.method === b.method &&
    (a.role === '*' || a.role === b.role) &&
    (a.match === 'prefix' ? b.path.startsWith(a.path) : !prefix && a.path === b.path);
}

function intersects(a: Clause, b: Clause) {
  if (a.role !== '*' && b.role !== '*' && a.role !== b.role) return false;
  const role = a.role === '*' ? b.role : a.role;
  return covers(a, { ...b, role }, b.match === 'prefix') || covers(b, { ...a, role }, a.match === 'prefix');
}

export function compile(rules: Clause[]) {
  if (!Array.isArray(rules)) throw Error('Expected a list of rules');
  const names = new Set<string>();
  for (const [index, r] of rules.entries()) {
    if (!r || typeof r.name !== 'string' || !identifier.test(r.name) || names.has(r.name))
      throw Error('Rule ' + (index + 1) + ' needs a unique name starting with a letter');
    names.add(r.name);
    if (Object.keys(r).some(key => !fields.includes(key)) || typeof r.enabled !== 'boolean' ||
        !actions.includes(r.action) || !['exact', 'prefix'].includes(r.match))
      throw Error(r.name + ' has invalid rule fields');
    try { checkScope(r, true); } catch (e) { throw Error(r.name + ' · ' + (e as Error).message); }
    if (r.match === 'prefix' && !r.path.endsWith('/')) throw Error(r.name + ' · End a prefix with /');
  }
  const ordered = rules.filter(r => r.enabled).map(r => ({ ...r, host: r.host.toLowerCase() })).sort((a,b) =>
    actions.indexOf(a.action) - actions.indexOf(b.action) ||
    Number(a.match === 'prefix') - Number(b.match === 'prefix') || b.path.length - a.path.length ||
    Number(a.role === '*') - Number(b.role === '*') || (a.name < b.name ? -1 : 1));
  const diagnostics: string[] = [];
  ordered.forEach((r, i) => {
    for (const first of ordered.slice(0, i)) {
      if (!intersects(first, r)) continue;
      const shadow = covers(first, r, r.match === 'prefix');
      if (shadow || first.action !== r.action)
        diagnostics.push((first.action !== r.action ? 'Conflict · ' : '') + first.name +
          (shadow ? ' shadows ' : ' overrides part of ') + r.name);
    }
  });
  function decide(q: RequestScope) {
    checkScope(q);
    const matches = ordered.filter(r => covers(r, q));
    const winner = matches[0];
    return {
      action: winner?.action ?? 'deny', clause: winner?.name ?? null,
      reason: winner ? (winner.match === 'exact' ? 'Exact path' : 'Prefix ' + winner.path) +
        ' · ' + (winner.role === '*' ? 'all roles' : winner.role) +
        (matches.length > 1 ? ' · precedes ' + matches.slice(1).map(r => r.name).join(', ') : '') :
        'No active clause matches this role, method, host and path. Default deny.',
    };
  }
  function exportPolicy(role: string) {
    if (!identifier.test(role)) throw Error('Choose one concrete role to export');
    const scoped = ordered.filter(r => r.role === '*' || r.role === role);
    const lines = [
      '# ClauseGate role ' + role + ' · /usr/bin/curl only · review requests stay blocked',
      'version: 1', 'filesystem_policy:', '  include_workdir: false',
      '  read_only: [/usr, /lib, /lib64, /bin, /etc, /proc, /dev/urandom]',
      '  read_write: [/sandbox, /agent, /tmp, /dev/null]',
      'landlock: { compatibility: hard_requirement }',
      'process: { run_as_user: sandbox, run_as_group: sandbox }',
      'network_policies:',
    ];
    const pattern = (r: Clause) => JSON.stringify(r.path + (r.match === 'prefix' ? '**' : ''));
    let allowed = 0;
    for (const r of scoped.filter(r => r.action === 'allow')) {
      const blocks = scoped.filter(b => b.action !== 'allow' && intersects(b, r));
      if (blocks.some(b => covers(b, { ...r, role }, r.match === 'prefix'))) continue;
      allowed++;
      const key = JSON.stringify(r.name);
      lines.push('  ' + key + ':', '    name: ' + key, '    binaries: [{ path: /usr/bin/curl }]',
        '    endpoints:', '      - host: ' + JSON.stringify(r.host), '        port: 443',
        '        protocol: rest', '        enforcement: enforce', '        rules:',
        '          - allow: { method: ' + r.method + ', path: ' + pattern(r) + ' }');
      if (blocks.length) lines.push('        deny_rules:', ...blocks.map(b =>
        '          - { method: ' + b.method + ', path: ' + pattern(b) + ' }'));
    }
    if (!allowed) lines[lines.length - 1] += ' {}';
    return { yaml: lines.join('\n') + '\n', allowed };
  }
  return { decide, diagnostics, exportPolicy, exportYaml: (role: string) => exportPolicy(role).yaml };
}
