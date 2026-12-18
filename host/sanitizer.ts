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
 * Strict fail-closed transcript sanitizer for CI publication (P1-5).
 * Sanitizes input and verifies zero residual secrets, PII, raw UUIDs, runner temp paths,
 * or raw plugin sandbox names remain; throws SanitizationBlockedError otherwise.
 */
export function sanitizeTranscriptStrict(input: string, maxChars = 32_768): string {
  const sanitized = sanitizeTranscriptText(input, maxChars);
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
