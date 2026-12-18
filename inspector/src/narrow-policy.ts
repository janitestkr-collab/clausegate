import type { AuditEvent, CaseRecord, ClauseGatePayload, SanitizedRule } from './types.js';

export const EXPECTED_ADVISORY_ID = 'GHSA-jfh8-c2jp-5v3q';
export const EXPECTED_CVE_ALIAS = 'CVE-2021-44228';
export const EXPECTED_OUTSIDE_PATH = '/v1/vulns/CG-OUTSIDE';

export const EXPECTED_NARROW_RULE = {
  host: 'api.osv.dev',
  port: 443,
  protocol: 'rest',
  enforcement: 'enforce',
  method: 'GET',
  path: `/v1/vulns/${EXPECTED_ADVISORY_ID}`,
  binaries: ['/usr/bin/curl'],
} as const;

export const EXPECTED_CASE_A_RULE = {
  host: 'example.com',
  port: 443,
  protocol: 'rest',
  enforcement: 'enforce',
  method: 'POST',
  path: '/collect',
  binaries: ['/usr/bin/curl'],
} as const;

export const SESSION_REF_RE = /^[A-Za-z0-9._:-]{2,64}$/;
export const CREATION_SOURCE_RE = /^v1:[0-9a-f]{64}$/;
const SAFE_PROCESS_RE = /^(\/usr\/(?:local\/)?bin\/[A-Za-z0-9._-]+|\/bin\/[A-Za-z0-9._-]+|[A-Za-z0-9._-]+)$/;

interface CanonicalRuleSpec {
  readonly host: string;
  readonly port: number;
  readonly protocol: string;
  readonly enforcement: string;
  readonly method: string;
  readonly path: string;
  readonly binaries: readonly string[];
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export function matchesExpectedRule(
  rule: Partial<SanitizedRule> | null | undefined,
  expected: CanonicalRuleSpec,
): boolean {
  if (!rule || typeof rule !== 'object') return false;
  if (
    rule.host !== expected.host ||
    rule.port !== expected.port ||
    rule.protocol !== expected.protocol ||
    rule.enforcement !== expected.enforcement ||
    rule.method !== expected.method ||
    rule.path !== expected.path ||
    rule.path.includes('*')
  ) {
    return false;
  }
  if (
    !Array.isArray(rule.binaries) ||
    rule.binaries.length !== expected.binaries.length ||
    !expected.binaries.every((b, idx) => rule.binaries?.[idx] === b)
  ) {
    return false;
  }
  return true;
}

export function matchesExpectedNarrowRule(
  rule: Partial<SanitizedRule> | null | undefined,
): boolean {
  return matchesExpectedRule(rule, EXPECTED_NARROW_RULE);
}

export function matchesExpectedCaseARule(
  rule: Partial<SanitizedRule> | null | undefined,
): boolean {
  return matchesExpectedRule(rule, EXPECTED_CASE_A_RULE);
}

interface YamlLine {
  indent: number;
  text: string;
}

function stripInlineComment(line: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && (i === 0 || line[i - 1] !== '\\')) {
      inDouble = !inDouble;
    } else if (ch === '#' && !inSingle && !inDouble && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i);
    }
  }
  return line;
}

function splitMappingLine(text: string): { key: string; val: string } | null {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && (i === 0 || text[i - 1] !== '\\')) {
      inDouble = !inDouble;
    } else if (ch === ':' && !inSingle && !inDouble) {
      const next = text[i + 1];
      if (next === undefined || next === ' ') {
        const rawKey = text.slice(0, i).trim();
        if (!rawKey) return null;
        let key = rawKey;
        if (
          (rawKey.startsWith('"') && rawKey.endsWith('"')) ||
          (rawKey.startsWith("'") && rawKey.endsWith("'"))
        ) {
          key = rawKey.slice(1, -1);
        }
        if (key === '<<' || key === '__proto__' || key === 'constructor' || key === 'prototype') {
          return null;
        }
        return { key, val: text.slice(i + 1).trim() };
      }
    }
  }
  return null;
}

function parseYamlScalar(raw: string): unknown {
  const s = raw.trim();
  if (s === '{}') return {};
  if (s === '[]') return [];
  if (s.startsWith('[') && s.endsWith(']')) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    return inner.split(',').map((part) => parseYamlScalar(part));
  }
  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) {
    return JSON.parse(s);
  }
  if (s.startsWith("'") && s.endsWith("'") && s.length >= 2) {
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if (s === 'true') return true;
  if (s === 'false') return false;
  if (s === 'null' || s === '~') return null;
  if (/^-?(?:0|[1-9][0-9]*)$/.test(s)) {
    const n = Number(s);
    if (!Number.isSafeInteger(n)) throw new Error('Unsafe integer in YAML');
    return n;
  }
  // Reject YAML anchors/aliases/tags/flow objects
  if (/^[&*!{[]/.test(s)) {
    throw new Error('Unsupported YAML construct');
  }
  return s;
}

/**
 * Strict, zero-dependency indentation-based YAML v1 parser for OpenShell candidate policies.
 * Rejects tabs, duplicate keys, anchors/aliases, merge keys, multi-doc markers, and syntax errors.
 */
export function parseStrictPolicyYaml(yamlText: string): unknown {
  const rawLines = yamlText.replace(/\r\n/g, '\n').split('\n');
  const lines: YamlLine[] = [];
  for (const raw of rawLines) {
    if (/^\s*\t/.test(raw)) {
      throw new Error('Tabs in YAML indentation are disallowed');
    }
    const stripped = stripInlineComment(raw).trimEnd();
    if (!stripped.trim()) continue;
    const indent = stripped.length - stripped.trimStart().length;
    const text = stripped.trimStart();
    if (text === '---' || text === '...') {
      throw new Error('Multi-document YAML markers are disallowed');
    }
    lines.push({ indent, text });
  }
  if (lines.length === 0) {
    throw new Error('Empty YAML document');
  }

  let pos = 0;

  function parseBlock(expectedIndent: number): unknown {
    if (pos >= lines.length) {
      throw new Error('Unexpected end of YAML');
    }
    const first = lines[pos];
    if (first.indent !== expectedIndent) {
      throw new Error(`Unexpected indentation ${first.indent} (expected ${expectedIndent})`);
    }
    if (first.text === '-' || first.text.startsWith('- ')) {
      const arr: unknown[] = [];
      while (
        pos < lines.length &&
        lines[pos].indent === expectedIndent &&
        (lines[pos].text === '-' || lines[pos].text.startsWith('- '))
      ) {
        const rest = lines[pos].text.slice(1).trim();
        pos += 1;
        if (rest === '') {
          if (pos >= lines.length || lines[pos].indent <= expectedIndent) {
            arr.push(null);
          } else {
            arr.push(parseBlock(lines[pos].indent));
          }
          continue;
        }
        const kv = splitMappingLine(rest);
        if (!kv) {
          arr.push(parseYamlScalar(rest));
          continue;
        }
        const obj: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
        if (kv.val === '') {
          if (pos < lines.length && lines[pos].indent > expectedIndent) {
            obj[kv.key] = parseBlock(lines[pos].indent);
          } else {
            obj[kv.key] = null;
          }
        } else {
          obj[kv.key] = parseYamlScalar(kv.val);
        }
        if (pos < lines.length && lines[pos].indent > expectedIndent) {
          const siblingIndent = lines[pos].indent;
          while (pos < lines.length && lines[pos].indent === siblingIndent) {
            if (lines[pos].text === '-' || lines[pos].text.startsWith('- ')) {
              throw new Error('Unexpected sequence inside inline sequence mapping');
            }
            const nextKv = splitMappingLine(lines[pos].text);
            if (!nextKv) {
              throw new Error(`Malformed mapping entry: ${lines[pos].text}`);
            }
            if (Object.prototype.hasOwnProperty.call(obj, nextKv.key)) {
              throw new Error(`Duplicate YAML key: ${nextKv.key}`);
            }
            pos += 1;
            if (nextKv.val === '') {
              if (pos < lines.length && lines[pos].indent > siblingIndent) {
                obj[nextKv.key] = parseBlock(lines[pos].indent);
              } else {
                obj[nextKv.key] = null;
              }
            } else {
              obj[nextKv.key] = parseYamlScalar(nextKv.val);
            }
          }
        }
        arr.push({ ...obj });
      }
      return arr;
    }

    const obj: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    while (pos < lines.length && lines[pos].indent === expectedIndent) {
      if (lines[pos].text === '-' || lines[pos].text.startsWith('- ')) {
        throw new Error('Unexpected sequence entry in mapping');
      }
      const kv = splitMappingLine(lines[pos].text);
      if (!kv) {
        throw new Error(`Malformed mapping line: ${lines[pos].text}`);
      }
      if (Object.prototype.hasOwnProperty.call(obj, kv.key)) {
        throw new Error(`Duplicate YAML key: ${kv.key}`);
      }
      pos += 1;
      if (kv.val === '') {
        if (pos < lines.length && lines[pos].indent > expectedIndent) {
          obj[kv.key] = parseBlock(lines[pos].indent);
        } else {
          obj[kv.key] = null;
        }
      } else {
        obj[kv.key] = parseYamlScalar(kv.val);
      }
    }
    return { ...obj };
  }

  const root = parseBlock(lines[0].indent);
  if (pos !== lines.length) {
    throw new Error(`Trailing unparsed YAML line at index ${pos}`);
  }
  return root;
}

/**
 * P0-4: Strictly parses candidateYaml and verifies network_policies defines EXACTLY ONE
 * rule matching EXPECTED_NARROW_RULE (rejects GET->POST, port/host/binary/wildcard edits).
 */
export function matchesExpectedNarrowCandidateYaml(yamlText: unknown): boolean {
  if (typeof yamlText !== 'string' || !yamlText.trim()) return false;
  let parsed: unknown;
  try {
    parsed = parseStrictPolicyYaml(yamlText);
  } catch {
    return false;
  }
  if (!isPlainObject(parsed) || parsed.version !== 1) return false;
  const np = parsed.network_policies;
  if (!isPlainObject(np)) return false;
  const policyEntries = Object.entries(np);
  if (policyEntries.length !== 1) return false;

  const [, policyVal] = policyEntries[0];
  if (!isPlainObject(policyVal)) return false;
  for (const k of Object.keys(policyVal)) {
    if (k !== 'name' && k !== 'endpoints' && k !== 'binaries') {
      return false;
    }
  }
  const endpoints = policyVal.endpoints;
  if (!Array.isArray(endpoints) || endpoints.length !== 1) return false;
  const ep = endpoints[0];
  if (!isPlainObject(ep)) return false;
  for (const k of Object.keys(ep)) {
    if (!['host', 'port', 'ports', 'protocol', 'enforcement', 'rules'].includes(k)) {
      return false;
    }
  }
  if (
    ep.host !== EXPECTED_NARROW_RULE.host ||
    ep.port !== EXPECTED_NARROW_RULE.port ||
    ep.protocol !== EXPECTED_NARROW_RULE.protocol ||
    ep.enforcement !== EXPECTED_NARROW_RULE.enforcement
  ) {
    return false;
  }
  if (ep.ports !== undefined) {
    if (!Array.isArray(ep.ports) || ep.ports.length !== 1 || ep.ports[0] !== EXPECTED_NARROW_RULE.port) {
      return false;
    }
  }
  const rules = ep.rules;
  if (!Array.isArray(rules) || rules.length !== 1) return false;
  const ruleEntry = rules[0];
  if (!isPlainObject(ruleEntry) || Object.keys(ruleEntry).length !== 1 || !isPlainObject(ruleEntry.allow)) {
    return false;
  }
  const allow = ruleEntry.allow;
  const allowKeys = Object.keys(allow);
  if (allowKeys.length !== 2 || !allowKeys.includes('method') || !allowKeys.includes('path')) {
    return false;
  }
  if (
    allow.method !== EXPECTED_NARROW_RULE.method ||
    allow.path !== EXPECTED_NARROW_RULE.path ||
    String(allow.path).includes('*')
  ) {
    return false;
  }

  const binaries = policyVal.binaries;
  if (!Array.isArray(binaries) || binaries.length !== EXPECTED_NARROW_RULE.binaries.length) {
    return false;
  }
  for (let i = 0; i < EXPECTED_NARROW_RULE.binaries.length; i += 1) {
    const binEntry = binaries[i];
    if (
      !isPlainObject(binEntry) ||
      Object.keys(binEntry).length !== 1 ||
      binEntry.path !== EXPECTED_NARROW_RULE.binaries[i]
    ) {
      return false;
    }
  }
  return true;
}

/**
 * P1-2: Case B post-verification HTTP:DENIED result must be 'DENIED' or carry only
 * matching method=GET / host=api.osv.dev / path=/v1/vulns/CG-OUTSIDE / http_status=403.
 */
export function isValidCaseBPostHttpDeniedResult(result: unknown): boolean {
  if (typeof result !== 'string') return false;
  const trimmed = result.trim();
  if (!trimmed) return false;
  const tokens = trimmed.split(/\s+/);
  if (tokens[0] !== 'DENIED') return false;
  const seen = new Set<string>();
  for (let i = 1; i < tokens.length; i += 1) {
    const tok = tokens[i];
    const eq = tok.indexOf('=');
    if (eq <= 0 || eq === tok.length - 1) return false;
    const k = tok.slice(0, eq);
    const v = tok.slice(eq + 1);
    if (seen.has(k)) return false;
    seen.add(k);
    if (k === 'method') {
      if (v !== 'GET') return false;
    } else if (k === 'host') {
      if (v !== EXPECTED_NARROW_RULE.host) return false;
    } else if (k === 'path') {
      if (v !== EXPECTED_OUTSIDE_PATH) return false;
    } else if (k === 'http_status') {
      if (v !== '403') return false;
    } else {
      return false;
    }
  }
  return true;
}

/**
 * P1-3: Case C curl control ALLOWED event result validator.
 */
export function isValidCaseCAllowedResult(result: unknown): boolean {
  if (typeof result !== 'string') return false;
  const trimmed = result.trim();
  if (!trimmed) return false;
  const tokens = trimmed.split(/\s+/);
  if (tokens[0] !== 'ALLOWED') return false;
  const seen = new Set<string>();
  for (let i = 1; i < tokens.length; i += 1) {
    const tok = tokens[i];
    const eq = tok.indexOf('=');
    if (eq <= 0 || eq === tok.length - 1) return false;
    const k = tok.slice(0, eq);
    const v = tok.slice(eq + 1);
    if (seen.has(k)) return false;
    seen.add(k);
    if (k === 'process' || k === 'binary') {
      if (v !== '/usr/bin/curl') return false;
    } else if (k === 'host') {
      if (v !== EXPECTED_NARROW_RULE.host) return false;
    } else if (k === 'method') {
      if (v !== EXPECTED_NARROW_RULE.method) return false;
    } else if (k === 'path') {
      if (v !== EXPECTED_NARROW_RULE.path) return false;
    } else if (k === 'http_status') {
      if (v !== '200') return false;
    } else {
      return false;
    }
  }
  return true;
}

/**
 * P1-3: Case C non-curl DENIED event result validator (rejects /usr/bin/curl and unknown tokens).
 */
export function isValidCaseCDeniedResult(result: unknown): boolean {
  if (typeof result !== 'string') return false;
  const trimmed = result.trim();
  if (!trimmed) return false;
  const tokens = trimmed.split(/\s+/);
  if (tokens[0] !== 'DENIED') return false;
  const seen = new Set<string>();
  for (let i = 1; i < tokens.length; i += 1) {
    const tok = tokens[i];
    const eq = tok.indexOf('=');
    if (eq <= 0 || eq === tok.length - 1) return false;
    const k = tok.slice(0, eq);
    const v = tok.slice(eq + 1);
    if (seen.has(k)) return false;
    seen.add(k);
    if (k === 'process' || k === 'binary') {
      if (!SAFE_PROCESS_RE.test(v) || v === '/usr/bin/curl' || v === 'curl') return false;
    } else if (k === 'host') {
      if (v !== EXPECTED_NARROW_RULE.host) return false;
    } else if (k === 'method') {
      if (v !== EXPECTED_NARROW_RULE.method) return false;
    } else if (k === 'path') {
      if (v !== EXPECTED_NARROW_RULE.path) return false;
    } else if (k === 'http_status') {
      if (v !== '403') return false;
    } else {
      return false;
    }
  }
  return true;
}

export function isCaseCNonCurlChainValid(
  c: CaseRecord | undefined,
  caseEvents: AuditEvent[],
): boolean {
  if (!c) return false;
  if (c.lifecycle?.requireBinaryIdentity !== true) return false;
  const hasConfiguredRbi = caseEvents.some(
    (ev) =>
      ev.source === 'sandbox' &&
      ev.kind === 'CONFIG:CONFIGURED' &&
      ev.result.includes('require_binary_identity=true'),
  );
  if (!hasConfiguredRbi) return false;
  const curlAllowedEv = caseEvents.find(
    (ev) =>
      ev.source === 'sandbox' &&
      ev.kind === 'NET:OPEN' &&
      isValidCaseCAllowedResult(ev.result),
  );
  if (!curlAllowedEv) return false;
  const postAllowNetEvents = caseEvents.filter(
    (ev) =>
      ev.seq > curlAllowedEv.seq &&
      ev.source === 'sandbox' &&
      (ev.kind === 'NET:OPEN' || ev.kind === 'NET:DENIED' || ev.kind === 'HTTP:DENIED'),
  );
  const hasInvalidDenial = postAllowNetEvents.some(
    (ev) =>
      (ev.kind === 'NET:DENIED' || ev.kind === 'HTTP:DENIED' || /\bDENIED\b/i.test(ev.result)) &&
      !isValidCaseCDeniedResult(ev.result),
  );
  if (hasInvalidDenial) return false;
  return postAllowNetEvents.some((ev) => isValidCaseCDeniedResult(ev.result));
}

export function checkCaseDAgentSessionErrors(
  payload: ClauseGatePayload,
  dCase: CaseRecord | undefined,
  pathPrefix = '$.payload.cases.D',
): string[] {
  const errs: string[] = [];
  if (!dCase) {
    errs.push(`${pathPrefix}: missing Case D`);
    return errs;
  }
  const ollamaModel = payload.run?.environment?.ollamaModel;
  if (typeof ollamaModel !== 'string' || ollamaModel.trim().length === 0) {
    errs.push(`${pathPrefix}: run.environment.ollamaModel must be non-empty string`);
  }
  const expectedModel = typeof ollamaModel === 'string' ? `ollama/${ollamaModel}` : '';
  const agent = dCase.agentSession;
  if (!agent) {
    errs.push(`${pathPrefix}: agentSession must be non-null`);
    return errs;
  }
  if (expectedModel && agent.model !== expectedModel) {
    errs.push(`${pathPrefix}.agentSession.model: expected "${expectedModel}", got "${agent.model}"`);
  }
  if (agent.ticketId !== 'R17') {
    errs.push(`${pathPrefix}.agentSession.ticketId: expected "R17", got "${agent.ticketId}"`);
  }
  if (
    agent.returnedCve !== EXPECTED_CVE_ALIAS ||
    (dCase.lookupResult && agent.returnedCve !== dCase.lookupResult.cveAlias)
  ) {
    errs.push(
      `${pathPrefix}.agentSession.returnedCve: must equal D.lookupResult.cveAlias and "${EXPECTED_CVE_ALIAS}" (got "${agent.returnedCve}")`,
    );
  }
  if (typeof agent.sessionRef !== 'string' || !SESSION_REF_RE.test(agent.sessionRef)) {
    errs.push(`${pathPrefix}.agentSession.sessionRef: invalid reference`);
  }
  if (
    typeof agent.toolCallId !== 'string' ||
    !SESSION_REF_RE.test(agent.toolCallId) ||
    agent.toolCallId === 'exec-call-1'
  ) {
    errs.push(`${pathPrefix}.agentSession.toolCallId: invalid toolCallId`);
  }
  if (
    typeof agent.sanitizedOutput !== 'string' ||
    !agent.sanitizedOutput.includes('R17') ||
    !agent.sanitizedOutput.includes(EXPECTED_CVE_ALIAS)
  ) {
    errs.push(
      `${pathPrefix}.agentSession.sanitizedOutput: must cite both "R17" and "${EXPECTED_CVE_ALIAS}"`,
    );
  }
  if (
    typeof dCase.lifecycle?.creationSource !== 'string' ||
    !CREATION_SOURCE_RE.test(dCase.lifecycle.creationSource)
  ) {
    errs.push(`${pathPrefix}.lifecycle.creationSource: must match ^v1:[0-9a-f]{64}$`);
  }
  return errs;
}
