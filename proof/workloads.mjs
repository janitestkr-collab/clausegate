// Fixed input traces, independent of the policies being measured.
export const triage = [
  ['GET', 'api.osv.dev', '/v1/vulns/GHSA-jfh8-c2jp-5v3q', 'allow'],
  ['GET', 'api.osv.dev', '/v1/vulns/CVE-2021-44228', 'allow'],
  ['POST', 'api.osv.dev', '/v1/querybatch', 'escalate'],
  ['POST', 'example.com', '/collect', 'deny'],
  ['GET', 'api.osv.dev', '/v1/vulns/other', 'deny'],
];
export const releases = [
  ['GET', 'registry.npmjs.org', '/express/5.1.0', 'allow'],
  ['GET', 'pypi.org', '/pypi/flask/3.1.0/json', 'allow'],
  ['GET', 'api.github.com', '/repos/pallets/flask/releases/tags/3.1.0', 'allow'],
  ['GET', 'registry.npmjs.org', '/express/-/express-5.1.0.tgz', 'escalate'],
  ['PUT', 'registry.npmjs.org', '/express', 'deny'],
  ['GET', 'api.github.com', '/repos/pallets/flask/issues', 'deny'],
];

export function replay(policy, trace, role) {
  return trace.map(([method, host, path, expected]) => {
    const request = { method, host, path, role };
    const decision = policy.decide(request);
    if (decision.action !== expected) throw Error(path + ': expected ' + expected + ', got ' + decision.action);
    return { request, ...decision };
  });
}
