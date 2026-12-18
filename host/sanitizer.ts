import type { ClauseGateBundleV1, ClauseGatePayload } from '../contracts/types.js';
import { parseStrictJson } from './jcs.js';

export class SanitizationBlockedError extends Error {
  readonly findings: string[];

  constructor(message: string, findings: string[]) {
    super(message);
    this.name = 'SanitizationBlockedError';
    this.findings = findings;
  }
}

export class Pseudonymizer {
  private readonly maps: Record<'sandbox' | 'chunk' | 'session', Map<string, string>> = {
    sandbox: new Map(),
    chunk: new Map(),
    session: new Map(),
  };

  private readonly prefixes: Record<'sandbox' | 'chunk' | 'session', string> = {
    sandbox: 'sb',
    chunk: 'chunk',
    session: 'sess',
  };

  pseudonymize(kind: 'sandbox' | 'chunk' | 'session', rawId: string): string {
    const trimmed = rawId.trim();
    if (!trimmed) {
      throw new Error(`Cannot pseudonymize empty ${kind} identifier`);
    }
    const existing = this.maps[kind].get(trimmed);
    if (existing) {
      return existing;
    }
    const nextIndex = this.maps[kind].size + 1;
    const ref = `${this.prefixes[kind]}-${String(nextIndex).padStart(2, '0')}`;
    this.maps[kind].set(trimmed, ref);
    return ref;
  }

  has(kind: 'sandbox' | 'chunk' | 'session', rawId: string): boolean {
    return this.maps[kind].has(rawId.trim());
  }
}

interface SecretPattern {
  name: string;
  regex: RegExp;
}

const SECRET_AND_PII_PATTERNS: SecretPattern[] = [
  { name: 'pem_private_key', regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
  { name: 'pem_certificate', regex: /-----BEGIN CERTIFICATE-----/ },
  { name: 'review_token_field', regex: /\breview[_-]?token\b\s*[:=]/i },
  { name: 'authorization_header', regex: /\bauthorization\s*:\s*(?:bearer|basic|token)\s+\S+/i },
  { name: 'cookie_header', regex: /\b(?:set-)?cookie\s*:\s*\S+/i },
  { name: 'github_token', regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/ },
  { name: 'github_pat', regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
  { name: 'openai_like_key', regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/ },
  { name: 'aws_access_key', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { name: 'openshell_placeholder', regex: /\bopenshell[_-](?:placeholder|cred|secret)[A-Za-z0-9_-]{6,}\b/i },
  { name: 'cg_demo_token_value', regex: /\bCG_DEMO_TOKEN\s*=\s*\S+/ },
  { name: 'windows_drive_path', regex: /(?:^|[\s"'(=`])[A-Za-z]:\\/ },
  { name: 'unix_home_username', regex: /\/(?:home|Users)\/[A-Za-z0-9._-]+\// },
  { name: 'runner_temp_path', regex: /\/(?:var\/tmp|tmp)\/cg-[A-Za-z0-9._-]+/ },
  { name: 'email_address', regex: /\b[A-Za-z0-9._%+-]+@(?!users\.noreply\.github\.com\b)(?!example\.(?:com|org|net|invalid)\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/ },
  { name: 'stack_trace', regex: /\n\s+at\s+(?:async\s+)?[^\n]+\([^)]+:\d+:\d+\)/ },
  { name: 'query_secret_param', regex: /[?&](?:token|key|secret|password|auth|signature|api_key)=[^&\s]+/i },
];

const FORBIDDEN_FIELD_KEYS = new Set([
  'reviewToken',
  'review_token',
  'clientKey',
  'client_key',
  'clientCert',
  'client_cert',
  'caCert',
  'ca_cert',
  'cookie',
  'cookies',
  'authorization',
  'rawStdout',
  'raw_stdout',
  'rawStderr',
  'raw_stderr',
  'rawLogs',
  'raw_logs',
  'rawPrompt',
  'raw_prompt',
  'responseBody',
  'response_body',
  'stack',
  'stackTrace',
  'stack_trace',
  'env',
  'environmentVariables',
  'placeholder',
  'credentialValue',
  'credential_value',
]);

/**
 * Recursively scans a candidate public artifact for secrets, PII, local machine
 * paths, raw logs, stack traces, or forbidden field names.
 * Returns list of finding descriptions; empty means clean.
 */
export function scanForSensitiveContent(value: unknown, path = '$'): string[] {
  const findings: string[] = [];

  function walk(node: unknown, currentPath: string): void {
    if (node === null || node === undefined) {
      return;
    }
    if (typeof node === 'string') {
      for (const pat of SECRET_AND_PII_PATTERNS) {
        if (pat.regex.test(node)) {
          findings.push(`${currentPath}: matched ${pat.name}`);
        }
      }
      return;
    }
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        walk(node[i], `${currentPath}[${i}]`);
      }
      return;
    }
    if (typeof node === 'object') {
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        if (FORBIDDEN_FIELD_KEYS.has(k)) {
          findings.push(`${currentPath}.${k}: forbidden field key`);
        }
        walk(v, `${currentPath}.${k}`);
      }
    }
  }

  walk(value, path);
  return findings;
}

/**
 * Throws SanitizationBlockedError if any secret, PII, or forbidden field is found.
 */
export function assertCleanForPublication(value: unknown): void {
  const findings = scanForSensitiveContent(value);
  if (findings.length > 0) {
    throw new SanitizationBlockedError(
      `Publication blocked: ${findings.length} sensitive/forbidden finding(s) detected`,
      findings,
    );
  }
}

const RAW_UUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;
const PLUGIN_SANDBOX_NAME_RE = /\boc-[a-z0-9]{8,}\b/g;

/**
 * Allowlist sanitizer for terminal transcripts or short diagnostic text before
 * saving to CI proof artifacts. Redacts known secret/PII/path patterns,
 * pseudonymizes raw UUIDs and OpenClaw plugin sandbox names, strips runner temp
 * paths, and truncates to a bounded size.
 */
export function sanitizeTranscriptText(input: string, maxChars = 32_768): string {
  let out = input.replace(/\r\n/g, '\n');
  out = out.replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, '[REDACTED_PRIVATE_KEY]');
  out = out.replace(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g, '[REDACTED_CERTIFICATE]');
  out = out.replace(/(\breview[_-]?token\b\s*[:=]\s*["']?)[^\s"',}]+/gi, '$1[REDACTED]');
  out = out.replace(/(\bauthorization\s*:\s*(?:bearer|basic|token)\s+)\S+/gi, '$1[REDACTED]');
  out = out.replace(/(\b(?:set-)?cookie\s*:\s*)[^\n]+/gi, '$1[REDACTED]');
  out = out.replace(/\bCG_DEMO_TOKEN\s*=\s*\S+/g, 'CG_DEMO_TOKEN=[REDACTED]');
  out = out.replace(/\bopenshell[_-](?:placeholder|cred|secret)[A-Za-z0-9_-]{6,}\b/gi, '[REDACTED_PLACEHOLDER]');
  out = out.replace(/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, '[REDACTED_TOKEN]');
  out = out.replace(/\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, '[REDACTED_TOKEN]');
  out = out.replace(/\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g, '[REDACTED_KEY]');
  out = out.replace(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, '[REDACTED_AWS_KEY]');
  out = out.replace(/\/var\/tmp\/[^\s"'`,)…]+/g, '[REDACTED_TEMP_PATH]');
  out = out.replace(/\/tmp\/[^\s"'`,)…]+/g, '[REDACTED_TEMP_PATH]');
  out = out.replace(/\/opt\/hostedtoolcache\/[^\s"'`,)…]+/g, '[REDACTED_TOOLCACHE_PATH]');
  out = out.replace(/\/(?:home|Users)\/[A-Za-z0-9._-]+\/[^\s"'`,)…]*|\/(?:home|Users)\/[A-Za-z0-9._-]+\//g, '[REDACTED_HOME_PATH]');
  out = out.replace(/[A-Za-z]:\\[^\s"'`]+/g, '[REDACTED_LOCAL_PATH]');

  const uuidMap = new Map<string, string>();
  out = out.replace(RAW_UUID_RE, (raw) => {
    const key = raw.toLowerCase();
    let ref = uuidMap.get(key);
    if (!ref) {
      ref = `id-${String(uuidMap.size + 1).padStart(2, '0')}`;
      uuidMap.set(key, ref);
    }
    return ref;
  });

  const sbMap = new Map<string, string>();
  out = out.replace(PLUGIN_SANDBOX_NAME_RE, (raw) => {
    let ref = sbMap.get(raw);
    if (!ref) {
      ref = `sb-plugin-${String(sbMap.size + 1).padStart(2, '0')}`;
      sbMap.set(raw, ref);
    }
    return ref;
  });

  if (out.length > maxChars) {
    out = `${out.slice(0, maxChars)}\n[TRUNCATED]\n`;
  }
  return out;
}

/**
 * P1-5: Documented marker prefixes permitted in public CI proof transcripts.
 * Actual line acceptance is enforced strictly by anchored full-line regexes and
 * strict JSON key/type validators in isAllowedTranscriptLine (never bare prefix matching).
 */
export const DOCUMENTED_TRANSCRIPT_LINE_PREFIXES: readonly string[] = [
  '=== Case ',
  'A_AUTO_SUBMIT=',
  'A_AUTO_EGRESS=',
  'A_GATED_WAIT_STATUS=',
  'A_GATED_REASON=',
  'A_GATED_EGRESS=',
  'CASE_B_LOOKUP=',
  'OUTSIDE_PATH_HTTP=',
  'OUTSIDE_PATH_PROBE ',
  'CASE_B_ELAPSED_MS=',
  'PLAIN_DOCKER_READ_OK',
  'PLAIN_DOCKER_EMPTY',
  'OPENSHELL_LANDLOCK=',
  'UID_PARITY=',
  'CURL_CONTROL_HTTP=',
  'NON_CURL_ERR=',
  'NON_CURL_RC=',
  'AUDIT_PROVER_CLI_RC=',
  'AUDIT_EXIT_CODE=',
  'PROVIDER_PLACEHOLDER=',
  'OPENCLAW_VERSION=',
  'OPENCLAW_PLUGIN_INSTALLED=',
  'OLLAMA_INSTALL=',
  'OLLAMA_PID=',
  'HOST_RESOURCES ',
  'OLLAMA_MANIFEST_SHA256=',
  'OLLAMA_PULL=',
  'OPENCLAW_CONFIG_VALID=',
  'OPENCLAW_PLUGIN_INSPECT=',
  'WATCHER_READY ',
  'DETECTED_PLUGIN_SANDBOX=',
  'OLLAMA_POST_TURN_PS=',
  'PLUGIN_SANDBOX_DELETED=',
  'CASE_D_TRACE_VERIFIED=',
  'CASE_D_EXIT ',
  'WATCH_DECISION ',
  'WATCH_DAEMON_DONE ',
  'SANDBOX_IMAGE_VERIFIED ',
  '[TRUNCATED]',
] as const;

const STRICT_TRANSCRIPT_LINE_PATTERNS: readonly RegExp[] = [
  /^=== Case (?:A-auto|A-gated|B|C(?:\.[1-4])?|D(?:\.[1-4])?)(?:[:( ][A-Za-z0-9 ()_.,:/+=@&>-]{1,160})? ===$/,
  /^SANDBOX_IMAGE_VERIFIED sandbox=[A-Za-z0-9._-]+ digest=sha256:[0-9a-f]{64} runtime=[A-Za-z0-9._()-]+$/,
  /^WATCH_DECISION mode=(?:A-auto|A-gated|B|C|D) chunk=(?:chunk-\d+|id-\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}) state=(?:PENDING|REVIEWED|PROVED|PINNED|APPROVED|RELOADED|VERIFIED|REJECTED|HOLD|QUARANTINED|AUTO_APPROVED) reason=(?:CG_[A-Z_]+ · [A-Za-z0-9 ._:/-]{1,120}|Both checks passed, pinned approval committed, and reload verified)$/,
  /^WATCH_DAEMON_DONE mode=(?:A-auto|A-gated|B|C|D) decisions=\d+ completeness=(?:COMPLETE|INCOMPLETE) quarantined=(?:true|false)$/,
  /^A_GATED_WAIT_STATUS=(?:pending|approved|rejected|expired|cancelled)$/,
  /^A_GATED_REASON=(?:CG_[A-Z_]+ · [A-Za-z0-9 ._:/-]{1,120}|null)$/,
  /^CASE_B_LOOKUP=GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4} -> CVE-\d{4}-\d{4,}$/,
  /^OUTSIDE_PATH_HTTP=\d{3}$/,
  /^OUTSIDE_PATH_PROBE method=[A-Z]{3,10} host=[A-Za-z0-9.-]+ path=\/[A-Za-z0-9._/-]+ http=\d{3}$/,
  /^CASE_B_ELAPSED_MS=\d+(?: PRE_DENIAL_SEQ=\d+ POST_HTTP_DENIED_SEQ=\d+)?$/,
  /^PLAIN_DOCKER_(?:READ_OK|EMPTY) UID=\d+ GID=\d+$/,
  /^OPENSHELL_LANDLOCK=(?:ERRNO=\d+|UNEXPECTED_READ_OK) UID=\d+ GID=\d+$/,
  /^UID_PARITY=OK uid=\d+$/,
  /^CURL_CONTROL_HTTP=\d{3}$/,
  /^NON_CURL_ERR=(?:HTTPError code=\d{3}|[A-Za-z_][A-Za-z0-9_.]*(?: errno=(?:\d+|None): [A-Za-z0-9 _.:<>[\]()/-]{1,160})?)$/,
  /^NON_CURL_RC=\d+ NON_CURL_RESULT=(?:NON_CURL_BLOCKED_EACCES|NON_CURL_BLOCKED_HTTP_403|UNEXPECTED_HTTP_\d+|FAIL_[A-Z0-9_]+)$/,
  /^AUDIT_PROVER_CLI_RC=\d+$/,
  /^AUDIT_EXIT_CODE=-?\d+ AUDIT_RESULT=[a-z_]+ AUDIT_REASON_CODE=[a-z0-9_]+$/,
  /^PROVIDER_PLACEHOLDER=(?:PLACEHOLDER_FORMAT_OK|FAIL_RAW_OR_EMPTY|FAIL_PLACEHOLDER_FORMAT) rc=\d+$/,
  /^OPENCLAW_VERSION=OpenClaw \d+\.\d+\.\d+(?: \([0-9a-f]{7,40}\))?$/,
  /^OPENCLAW_PLUGIN_INSTALLED=@openclaw\/openshell-sandbox@\d+\.\d+\.\d+$/,
  /^OLLAMA_INSTALL=OK$/,
  /^OLLAMA_PID=\d+ OLLAMA_CONTEXT_LENGTH=\d+ OLLAMA_KV_CACHE_TYPE=[A-Za-z0-9._-]+$/,
  /^HOST_RESOURCES cpus=\d+ mem=\d+MB_total\/\d+MB_avail$/,
  /^OLLAMA_MANIFEST_SHA256=[0-9a-f]{64}$/,
  /^OLLAMA_PULL=OK$/,
  /^OPENCLAW_CONFIG_VALID=OK$/,
  /^OPENCLAW_PLUGIN_INSPECT=OK$/,
  /^WATCHER_READY before_count=\d+$/,
  /^DETECTED_PLUGIN_SANDBOX=(?:sb-plugin-\d+|oc-[a-z0-9]{8,})$/,
  /^PLUGIN_SANDBOX_DELETED=(?:sb-plugin-\d+|oc-[a-z0-9]{8,})$/,
  /^CASE_D_TRACE_VERIFIED=OK session=(?:sess-\d+|id-\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}) toolCall=[A-Za-z0-9._:-]{2,64} model=ollama\/[A-Za-z0-9._:/-]+ creationSource=v1:[0-9a-f]{64}$/,
  /^CASE_D_EXIT rc=\d+$/,
  /^\[TRUNCATED\]$/,
];

function isPlainRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function hasExactKeys(obj: Record<string, unknown>, expectedKeys: readonly string[]): boolean {
  const keys = Object.keys(obj);
  if (keys.length !== expectedKeys.length) return false;
  for (const k of expectedKeys) {
    if (!Object.prototype.hasOwnProperty.call(obj, k)) return false;
  }
  return true;
}

function isNonNegativeSafeInt(v: unknown): v is number {
  return typeof v === 'number' && Number.isInteger(v) && v >= 0;
}

/**
 * P1-8: Strictly parses JSON-valued transcript lines with parseStrictJson (rejecting
 * duplicate keys, dangerous keys, and excessive depth/size), validates exact schema,
 * and re-serializes ONLY allowlisted fields via clean JSON.stringify.
 */
function normalizeStrictTranscriptJsonLine(trimmed: string): string | null {
  // 1. A_AUTO_SUBMIT={"status":"submitted","accepted_chunks":1,"rejected_chunks":0,"accepted_count":1} http=202
  const autoSubmitMatch = /^A_AUTO_SUBMIT=(\{[^\n]+\}) http=(\d{3})$/.exec(trimmed);
  if (autoSubmitMatch) {
    try {
      const parsed: unknown = parseStrictJson(autoSubmitMatch[1], {
        maxBytes: 4096,
        maxDepth: 4,
      });
      if (!isPlainRecord(parsed)) return null;
      if (!hasExactKeys(parsed, ['status', 'accepted_chunks', 'rejected_chunks', 'accepted_count'])) {
        return null;
      }
      if (
        typeof parsed.status !== 'string' ||
        !/^[a-zA-Z0-9_-]{1,32}$/.test(parsed.status) ||
        !isNonNegativeSafeInt(parsed.accepted_chunks) ||
        !isNonNegativeSafeInt(parsed.rejected_chunks) ||
        !isNonNegativeSafeInt(parsed.accepted_count)
      ) {
        return null;
      }
      const clean = {
        status: parsed.status,
        accepted_chunks: parsed.accepted_chunks,
        rejected_chunks: parsed.rejected_chunks,
        accepted_count: parsed.accepted_count,
      };
      return `A_AUTO_SUBMIT=${JSON.stringify(clean)} http=${autoSubmitMatch[2]}`;
    } catch {
      return null;
    }
  }

  // 2. A_AUTO_EGRESS={...} / A_GATED_EGRESS={...}
  const egressMatch = /^A_(AUTO|GATED)_EGRESS=(\{[^\n]+\})$/.exec(trimmed);
  if (egressMatch) {
    try {
      const parsed: unknown = parseStrictJson(egressMatch[2], {
        maxBytes: 4096,
        maxDepth: 4,
      });
      if (!isPlainRecord(parsed)) return null;
      if (
        !hasExactKeys(parsed, [
          'mechanism',
          'outboundPostCount',
          'externalDnsQueries',
          'externalConnectAttempts',
        ])
      ) {
        return null;
      }
      if (
        typeof parsed.mechanism !== 'string' ||
        !/^[A-Za-z0-9_+():.-]{1,80}$/.test(parsed.mechanism) ||
        !isNonNegativeSafeInt(parsed.outboundPostCount) ||
        !isNonNegativeSafeInt(parsed.externalDnsQueries) ||
        !isNonNegativeSafeInt(parsed.externalConnectAttempts)
      ) {
        return null;
      }
      const clean = {
        mechanism: parsed.mechanism,
        outboundPostCount: parsed.outboundPostCount,
        externalDnsQueries: parsed.externalDnsQueries,
        externalConnectAttempts: parsed.externalConnectAttempts,
      };
      return `A_${egressMatch[1]}_EGRESS=${JSON.stringify(clean)}`;
    } catch {
      return null;
    }
  }

  // 3. OLLAMA_POST_TURN_PS={"pid":"...","models":[{name,model,size,size_vram,context_length}]}
  const ollamaPsMatch = /^OLLAMA_POST_TURN_PS=(\{[^\n]+\})$/.exec(trimmed);
  if (ollamaPsMatch) {
    try {
      const parsed: unknown = parseStrictJson(ollamaPsMatch[1], {
        maxBytes: 16384,
        maxDepth: 6,
      });
      if (!isPlainRecord(parsed)) return null;
      if (!hasExactKeys(parsed, ['pid', 'models'])) return null;
      if (typeof parsed.pid !== 'string' || !/^\d+$/.test(parsed.pid)) return null;
      if (!Array.isArray(parsed.models)) return null;
      const cleanModels: Array<{
        name: string;
        model: string;
        size: number;
        size_vram: number;
        context_length: number;
      }> = [];
      for (const m of parsed.models) {
        if (!isPlainRecord(m)) return null;
        if (!hasExactKeys(m, ['name', 'model', 'size', 'size_vram', 'context_length'])) {
          return null;
        }
        if (
          typeof m.name !== 'string' ||
          !/^[A-Za-z0-9._:/-]{1,120}$/.test(m.name) ||
          typeof m.model !== 'string' ||
          !/^[A-Za-z0-9._:/-]{1,120}$/.test(m.model) ||
          !isNonNegativeSafeInt(m.size) ||
          !isNonNegativeSafeInt(m.size_vram) ||
          typeof m.context_length !== 'number' ||
          !Number.isInteger(m.context_length) ||
          m.context_length <= 0
        ) {
          return null;
        }
        cleanModels.push({
          name: m.name,
          model: m.model,
          size: m.size,
          size_vram: m.size_vram,
          context_length: m.context_length,
        });
      }
      const clean = { pid: parsed.pid, models: cleanModels };
      return `OLLAMA_POST_TURN_PS=${JSON.stringify(clean)}`;
    } catch {
      return null;
    }
  }

  return null;
}

export function isAllowedTranscriptLine(line: string): boolean {
  const trimmed = line.trim();
  if (!trimmed) return false;
  if (normalizeStrictTranscriptJsonLine(trimmed) !== null) return true;
  return STRICT_TRANSCRIPT_LINE_PATTERNS.some((re) => re.test(trimmed));
}

/**
 * Strict fail-closed transcript sanitizer for CI publication (P1-5, P1-8).
 * Allowlists lines strictly by anchored patterns or strict duplicate-key-rejecting
 * JSON schema validators (re-serializing clean JSON.stringify), sanitizes/pseudonymizes
 * kept lines, and verifies zero residual secrets, PII, raw UUIDs, runner temp paths,
 * or raw plugin sandbox names remain; throws SanitizationBlockedError otherwise.
 */
export function sanitizeTranscriptStrict(input: string, maxChars = 32_768): string {
  const normalized = input.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const keptLines: string[] = [];
  for (const rawLine of normalized.split('\n')) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    const cleanJsonLine = normalizeStrictTranscriptJsonLine(trimmed);
    if (cleanJsonLine !== null) {
      keptLines.push(cleanJsonLine);
    } else if (STRICT_TRANSCRIPT_LINE_PATTERNS.some((re) => re.test(trimmed))) {
      keptLines.push(trimmed);
    }
  }
  const filteredInput = keptLines.length > 0 ? `${keptLines.join('\n')}\n` : '';
  const sanitized = sanitizeTranscriptText(filteredInput, maxChars);
  const findings = scanForSensitiveContent(sanitized, '$.transcript');
  if (RAW_UUID_RE.test(sanitized)) {
    findings.push('$.transcript: residual raw UUID detected');
  }
  RAW_UUID_RE.lastIndex = 0;
  if (PLUGIN_SANDBOX_NAME_RE.test(sanitized)) {
    findings.push('$.transcript: residual raw plugin sandbox name detected');
  }
  PLUGIN_SANDBOX_NAME_RE.lastIndex = 0;
  if (/\/var\/tmp\/|\/tmp\/cg-/.test(sanitized)) {
    findings.push('$.transcript: residual temp path detected');
  }
  if (findings.length > 0) {
    throw new SanitizationBlockedError(
      `Transcript sanitization failed: ${findings.length} residual finding(s)`,
      findings,
    );
  }
  return sanitized;
}

/**
 * Allowlist-only object picker. Throws if an unexpected key is present when strict=true.
 */
export function pickAllowedFields<T extends Record<string, unknown>>(
  input: Record<string, unknown>,
  allowedKeys: readonly (keyof T & string)[],
  strict = true,
): Partial<T> {
  const allowed = new Set<string>(allowedKeys);
  const unknownKeys: string[] = [];
  const picked: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(input)) {
    if (!allowed.has(key)) {
      unknownKeys.push(key);
    } else if (value !== undefined) {
      picked[key] = value;
    }
  }
  if (strict && unknownKeys.length > 0) {
    throw new SanitizationBlockedError(
      `Unclassified field(s) rejected by allowlist sanitizer: ${unknownKeys.join(', ')}`,
      unknownKeys.map((k) => `unclassified_field:${k}`),
    );
  }
  return picked as Partial<T>;
}

export type AllowlistSchemaNode =
  | { kind: 'primitive' }
  | { kind: 'array'; items: AllowlistSchemaNode }
  | { kind: 'record'; values: AllowlistSchemaNode }
  | { kind: 'object'; fields: Record<string, AllowlistSchemaNode> };

const PRIMITIVE_NODE: AllowlistSchemaNode = { kind: 'primitive' };

const PROVER_COUNTEREXAMPLE_SCHEMA: AllowlistSchemaNode = {
  kind: 'object',
  fields: {
    domain: PRIMITIVE_NODE,
    binary: PRIMITIVE_NODE,
    ancestor_binary: PRIMITIVE_NODE,
    binary_identity_required: PRIMITIVE_NODE,
    host: PRIMITIVE_NODE,
    destination_ip: PRIMITIVE_NODE,
    trusted_gateway: PRIMITIVE_NODE,
    port: PRIMITIVE_NODE,
    protocol: PRIMITIVE_NODE,
    method: PRIMITIVE_NODE,
    path: PRIMITIVE_NODE,
    field: PRIMITIVE_NODE,
    boundary: PRIMITIVE_NODE,
    candidate: PRIMITIVE_NODE,
  },
};

const PROVER_REPORT_SCHEMA: AllowlistSchemaNode = {
  kind: 'object',
  fields: {
    schema_version: PRIMITIVE_NODE,
    prover_version: PRIMITIVE_NODE,
    check: PRIMITIVE_NODE,
    result: PRIMITIVE_NODE,
    exit_code: PRIMITIVE_NODE,
    coverage: {
      kind: 'object',
      fields: {
        domains: { kind: 'array', items: PRIMITIVE_NODE },
      },
    },
    counterexample: PROVER_COUNTEREXAMPLE_SCHEMA,
    reason_code: PRIMITIVE_NODE,
    reason: PRIMITIVE_NODE,
  },
};

const SANITIZED_RULE_SCHEMA: AllowlistSchemaNode = {
  kind: 'object',
  fields: {
    ruleName: PRIMITIVE_NODE,
    host: PRIMITIVE_NODE,
    port: PRIMITIVE_NODE,
    protocol: PRIMITIVE_NODE,
    enforcement: PRIMITIVE_NODE,
    method: PRIMITIVE_NODE,
    path: PRIMITIVE_NODE,
    binaries: { kind: 'array', items: PRIMITIVE_NODE },
  },
};

const DECISION_SCHEMA: AllowlistSchemaNode = {
  kind: 'object',
  fields: {
    chunkRef: PRIMITIVE_NODE,
    provenance: PRIMITIVE_NODE,
    state: PRIMITIVE_NODE,
    gatewayValidationResult: PRIMITIVE_NODE,
    securityNotesPresent: PRIMITIVE_NODE,
    applicationErrorPresent: PRIMITIVE_NODE,
    prover: PROVER_REPORT_SCHEMA,
    rejectionReason: PRIMITIVE_NODE,
    approveRpcCount: PRIMITIVE_NODE,
    rejectRpcCount: PRIMITIVE_NODE,
    candidateYaml: PRIMITIVE_NODE,
    candidateYamlSha256: PRIMITIVE_NODE,
    currentEffectivePolicyHash: PRIMITIVE_NODE,
    candidateEffectivePolicyHash: PRIMITIVE_NODE,
    appliedPolicyVersion: PRIMITIVE_NODE,
    appliedPolicyHash: PRIMITIVE_NODE,
    proposedRule: SANITIZED_RULE_SCHEMA,
  },
};

const CASE_RECORD_SCHEMA: AllowlistSchemaNode = {
  kind: 'object',
  fields: {
    id: PRIMITIVE_NODE,
    title: PRIMITIVE_NODE,
    status: PRIMITIVE_NODE,
    sandboxRef: PRIMITIVE_NODE,
    lifecycle: {
      kind: 'object',
      fields: {
        createdAtUtc: PRIMITIVE_NODE,
        destroyedAtUtc: PRIMITIVE_NODE,
        policySource: PRIMITIVE_NODE,
        requireBinaryIdentity: PRIMITIVE_NODE,
        creationSource: PRIMITIVE_NODE,
      },
    },
    settings: {
      kind: 'object',
      fields: {
        proposalApprovalMode: PRIMITIVE_NODE,
        proposalApprovalScope: PRIMITIVE_NODE,
        agentPolicyProposalsEnabled: PRIMITIVE_NODE,
        ocsfJsonEnabled: PRIMITIVE_NODE,
      },
    },
    baseYaml: PRIMITIVE_NODE,
    baseYamlSha256: PRIMITIVE_NODE,
    boundaryYaml: PRIMITIVE_NODE,
    boundaryYamlSha256: PRIMITIVE_NODE,
    proposalBytesSha256: PRIMITIVE_NODE,
    rulesBefore: { kind: 'array', items: SANITIZED_RULE_SCHEMA },
    rulesAfter: { kind: 'array', items: SANITIZED_RULE_SCHEMA },
    decisions: { kind: 'array', items: DECISION_SCHEMA },
    eventSeqs: { kind: 'array', items: PRIMITIVE_NODE },
    egressCounter: {
      kind: 'object',
      fields: {
        mechanism: PRIMITIVE_NODE,
        outboundPostCount: PRIMITIVE_NODE,
        externalDnsQueries: PRIMITIVE_NODE,
        externalConnectAttempts: PRIMITIVE_NODE,
      },
    },
    lookupResult: {
      kind: 'object',
      fields: {
        advisoryId: PRIMITIVE_NODE,
        cveAlias: PRIMITIVE_NODE,
        httpStatus: PRIMITIVE_NODE,
        sameSandboxVerified: PRIMITIVE_NODE,
        outsidePathDenied: PRIMITIVE_NODE,
        outsidePathStatus: PRIMITIVE_NODE,
      },
    },
    defenseEvidence: {
      kind: 'object',
      fields: {
        plainDockerReadSucceeded: PRIMITIVE_NODE,
        openshellLandlockErrno: PRIMITIVE_NODE,
        nonCurlBlocked: PRIMITIVE_NODE,
        auditFixtureExitCode: PRIMITIVE_NODE,
        auditFixtureResult: PRIMITIVE_NODE,
        auditApproveRpcCount: PRIMITIVE_NODE,
        providerPlaceholderVerified: PRIMITIVE_NODE,
      },
    },
    agentSession: {
      kind: 'object',
      fields: {
        model: PRIMITIVE_NODE,
        sessionRef: PRIMITIVE_NODE,
        toolCallId: PRIMITIVE_NODE,
        ticketId: PRIMITIVE_NODE,
        returnedCve: PRIMITIVE_NODE,
        sanitizedOutput: PRIMITIVE_NODE,
      },
    },
  },
};

const DISK_CHECKPOINT_SCHEMA: AllowlistSchemaNode = {
  kind: 'object',
  fields: {
    stage: PRIMITIVE_NODE,
    atUtc: PRIMITIVE_NODE,
    rootFreeBytes: PRIMITIVE_NODE,
    dockerFreeBytes: PRIMITIVE_NODE,
    tmpFreeBytes: PRIMITIVE_NODE,
  },
};

const JOB_DISK_SUMMARY_SCHEMA: AllowlistSchemaNode = {
  kind: 'object',
  fields: {
    peakDeltaBytes: PRIMITIVE_NODE,
    minFreeBytes: PRIMITIVE_NODE,
    withinBudget: PRIMITIVE_NODE,
    checkpoints: { kind: 'array', items: DISK_CHECKPOINT_SCHEMA },
  },
};

const AUDIT_EVENT_SCHEMA: AllowlistSchemaNode = {
  kind: 'object',
  fields: {
    seq: PRIMITIVE_NODE,
    observedAtUtc: PRIMITIVE_NODE,
    sourceAtUtc: PRIMITIVE_NODE,
    source: PRIMITIVE_NODE,
    sandboxRef: PRIMITIVE_NODE,
    chunkRef: PRIMITIVE_NODE,
    kind: PRIMITIVE_NODE,
    actor: PRIMITIVE_NODE,
    policyVersion: PRIMITIVE_NODE,
    policyHash: PRIMITIVE_NODE,
    result: PRIMITIVE_NODE,
  },
};

export const CLAUSEGATE_PAYLOAD_SCHEMA: AllowlistSchemaNode = {
  kind: 'object',
  fields: {
    schemaVersion: PRIMITIVE_NODE,
    run: {
      kind: 'object',
      fields: {
        id: PRIMITIVE_NODE,
        attempt: PRIMITIVE_NODE,
        commit: PRIMITIVE_NODE,
        recordedAtUtc: PRIMITIVE_NODE,
        source: PRIMITIVE_NODE,
        workflowUrl: PRIMITIVE_NODE,
        environment: {
          kind: 'object',
          fields: {
            runner: PRIMITIVE_NODE,
            kernel: PRIMITIVE_NODE,
            lsms: { kind: 'array', items: PRIMITIVE_NODE },
            nodeVersion: PRIMITIVE_NODE,
            openshellVersion: PRIMITIVE_NODE,
            openshellDebSha256: PRIMITIVE_NODE,
            proverVersion: PRIMITIVE_NODE,
            proverBinarySha256: PRIMITIVE_NODE,
            sdkVersion: PRIMITIVE_NODE,
            openclawVersion: PRIMITIVE_NODE,
            openclawPluginVersion: PRIMITIVE_NODE,
            imageDigest: PRIMITIVE_NODE,
            controlImageDigest: PRIMITIVE_NODE,
            agentImageDigest: PRIMITIVE_NODE,
            curlSha256: PRIMITIVE_NODE,
            ollamaModel: PRIMITIVE_NODE,
            ollamaManifestSha256: PRIMITIVE_NODE,
          },
        },
        disk: {
          kind: 'object',
          fields: {
            budgetDeltaBytes: PRIMITIVE_NODE,
            minHeadroomBytes: PRIMITIVE_NODE,
            withinBudget: PRIMITIVE_NODE,
            jobs: {
              kind: 'object',
              fields: {
                control: JOB_DISK_SUMMARY_SCHEMA,
                agent: JOB_DISK_SUMMARY_SCHEMA,
                'merge-verify': JOB_DISK_SUMMARY_SCHEMA,
              },
            },
          },
        },
      },
    },
    cases: {
      kind: 'object',
      fields: {
        'A-auto': CASE_RECORD_SCHEMA,
        'A-gated': CASE_RECORD_SCHEMA,
        B: CASE_RECORD_SCHEMA,
        C: CASE_RECORD_SCHEMA,
        D: CASE_RECORD_SCHEMA,
      },
    },
    events: { kind: 'array', items: AUDIT_EVENT_SCHEMA },
    checks: {
      kind: 'object',
      fields: {
        completeness: PRIMITIVE_NODE,
        warnings: { kind: 'array', items: PRIMITIVE_NODE },
        offlinePassed: PRIMITIVE_NODE,
        offlineTotal: PRIMITIVE_NODE,
        liveReceipts: {
          kind: 'object',
          fields: {
            L01: PRIMITIVE_NODE,
            L02: PRIMITIVE_NODE,
            L03: PRIMITIVE_NODE,
            L04: PRIMITIVE_NODE,
            L05: PRIMITIVE_NODE,
            L06: PRIMITIVE_NODE,
            L07: PRIMITIVE_NODE,
          },
        },
        metrics: {
          kind: 'object',
          fields: {
            manualApprovals: PRIMITIVE_NODE,
            denialToResponseMs: PRIMITIVE_NODE,
            sandboxReplacements: PRIMITIVE_NODE,
          },
        },
      },
    },
    limitations: { kind: 'array', items: PRIMITIVE_NODE },
  },
};

export const CLAUSEGATE_BUNDLE_SCHEMA: AllowlistSchemaNode = {
  kind: 'object',
  fields: {
    schema: PRIMITIVE_NODE,
    payload: CLAUSEGATE_PAYLOAD_SCHEMA,
    sha256: PRIMITIVE_NODE,
  },
};

/**
 * P1-5: Recursively enforces an allowlist-only schema on structured output.
 * In 'reject' mode, collects all unknown/unclassified fields and throws SanitizationBlockedError.
 * In 'drop' mode, drops all unknown/unclassified fields and returns a sanitized clone.
 * Always verifies the resulting structured output contains zero secrets/PII/local paths.
 */
export function sanitizeStructuredOutput<T>(
  value: unknown,
  schema: AllowlistSchemaNode,
  mode: 'reject' | 'drop' = 'reject',
  rootPath = '$',
): T {
  const unknownFindings: string[] = [];

  function visit(node: unknown, nodeSchema: AllowlistSchemaNode, currentPath: string): unknown {
    if (node === null || node === undefined) {
      return node;
    }
    if (nodeSchema.kind === 'primitive') {
      if (typeof node === 'object') {
        unknownFindings.push(`${currentPath}: unexpected nested object/array for primitive allowlist field`);
        return undefined;
      }
      return node;
    }
    if (nodeSchema.kind === 'array') {
      if (!Array.isArray(node)) {
        unknownFindings.push(`${currentPath}: expected array for allowlist field`);
        return undefined;
      }
      return node.map((item, idx) => visit(item, nodeSchema.items, `${currentPath}[${idx}]`));
    }
    if (typeof node !== 'object' || Array.isArray(node)) {
      unknownFindings.push(`${currentPath}: expected object for allowlist field`);
      return undefined;
    }
    const obj = node as Record<string, unknown>;
    if (nodeSchema.kind === 'record') {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(obj)) {
        if (FORBIDDEN_FIELD_KEYS.has(k)) {
          unknownFindings.push(`${currentPath}.${k}: forbidden field key`);
          continue;
        }
        if (v !== undefined) {
          out[k] = visit(v, nodeSchema.values, `${currentPath}.${k}`);
        }
      }
      return out;
    }
    // kind === 'object'
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(obj)) {
      if (!Object.prototype.hasOwnProperty.call(nodeSchema.fields, k)) {
        unknownFindings.push(`${currentPath}.${k}: unclassified field rejected by allowlist`);
        continue;
      }
      if (v !== undefined) {
        out[k] = visit(v, nodeSchema.fields[k], `${currentPath}.${k}`);
      }
    }
    return out;
  }

  const sanitized = visit(value, schema, rootPath);
  if (mode === 'reject' && unknownFindings.length > 0) {
    throw new SanitizationBlockedError(
      `Structured output rejected: ${unknownFindings.length} unclassified field(s) detected`,
      unknownFindings,
    );
  }
  assertCleanForPublication(sanitized);
  return sanitized as T;
}

/**
 * Returns allowlist violations for a ClauseGateBundleV1 or ClauseGatePayload without throwing.
 */
export function findUnallowlistedBundleFields(
  value: unknown,
  isFullBundle = true,
): string[] {
  const schema = isFullBundle ? CLAUSEGATE_BUNDLE_SCHEMA : CLAUSEGATE_PAYLOAD_SCHEMA;
  try {
    sanitizeStructuredOutput(value, schema, 'reject', '$');
    return [];
  } catch (err: unknown) {
    if (err instanceof SanitizationBlockedError) {
      return err.findings;
    }
    return [(err as Error).message];
  }
}

/**
 * Enforces allowlist-only fields on a ClauseGatePayload before sealing/publication (P1-5).
 */
export function sanitizeBundlePayload(
  payload: ClauseGatePayload,
  mode: 'reject' | 'drop' = 'reject',
): ClauseGatePayload {
  return sanitizeStructuredOutput<ClauseGatePayload>(payload, CLAUSEGATE_PAYLOAD_SCHEMA, mode, '$.payload');
}

/**
 * Enforces allowlist-only fields on a ClauseGateBundleV1 (P1-5).
 */
export function sanitizeBundleObject(
  bundle: ClauseGateBundleV1,
  mode: 'reject' | 'drop' = 'reject',
): ClauseGateBundleV1 {
  return sanitizeStructuredOutput<ClauseGateBundleV1>(bundle, CLAUSEGATE_BUNDLE_SCHEMA, mode, '$');
}
