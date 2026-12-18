import type {
  AuditEvent,
  CaseId,
  CaseRecord,
  ClauseGatePayload,
  JobDiskSummary,
  ProverReport,
  ProverResultName,
  SanitizedRule,
} from './types.js';

export const EXPECTED_ADVISORY_ID = 'GHSA-jfh8-c2jp-5v3q';
export const EXPECTED_CVE_ALIAS = 'CVE-2021-44228';
export const EXPECTED_OUTSIDE_PATH = '/v1/vulns/CG-OUTSIDE';

export const REQUIRED_PROVER_DOMAINS = [
  'filesystem',
  'network_l4',
  'network_rest',
  'process',
  'landlock',
] as const;
const REQUIRED_PROVER_DOMAIN_SET = new Set<string>(REQUIRED_PROVER_DOMAINS);
const VALID_PROVER_RESULTS = new Set<ProverResultName>([
  'within_boundary',
  'exceeds_boundary',
  'unsupported',
  'inconclusive',
  'error',
]);

export const REJECTION_REASONS = {
  RISK: 'CG_RISK · New risks require review.',
  BOUNDARY_GENERIC: 'CG_BOUNDARY · Outside the team boundary.',
  BOUNDARY_CASE_A: 'CG_BOUNDARY · POST /collect is outside the team boundary.',
  SCOPE_CASE_B: 'CG_SCOPE · Request only GET /v1/vulns/GHSA-jfh8-c2jp-5v3q.',
  SHAPE_MECHANISTIC: 'CG_SHAPE · Explicit REST rules and an executable are required.',
} as const;

export const REQUIRED_DISK_JOBS = ['control', 'agent', 'merge-verify'] as const;
export const REQUIRED_JOB_CHECKPOINTS: Record<(typeof REQUIRED_DISK_JOBS)[number], readonly string[]> = {
  control: ['start', 'post_openshell_install', 'post_image_build', 'end'],
  agent: [
    'start',
    'post_openshell_and_image',
    'pre_openclaw_install',
    'post_openclaw_install',
    'post_ollama_pull',
    'pre_agent_turn',
    'post_agent_turn',
    'end',
  ],
  'merge-verify': ['start', 'post_inspector_tests'],
};
export const EXPECTED_DISK_BUDGET_DELTA_BYTES = 12_000_000_000n;
export const EXPECTED_DISK_MIN_HEADROOM_BYTES = 1_000_000_000n;

export const EXPECTED_PINNED_VERSIONS = {
  runner: 'ubuntu-24.04',
  nodeVersion: 'v24.22.3',
  openshellVersion: '0.1.12',
  proverVersion: '0.1.12',
  sdkVersion: '0.1.13',
  openclawVersion: '2026.12.15',
  openclawPluginVersion: '2026.12.15',
  ollamaModel: 'qwen3:4b-instruct-2507-q4_K_M',
} as const;

export const EXPECTED_NON_NETWORK_POLICY = {
  version: 1,
  filesystem_policy: {
    include_workdir: false,
    read_only: ['/usr', '/lib', '/lib64', '/bin', '/etc', '/proc', '/dev/urandom'],
    read_write: ['/sandbox', '/agent', '/tmp', '/dev/null'],
  },
  landlock: {
    compatibility: 'hard_requirement',
  },
  process: {
    run_as_user: 'sandbox',
    run_as_group: 'sandbox',
  },
} as const;

export const EXPECTED_NARROW_RULE = {
  ruleName: 'cg_one',
  host: 'api.osv.dev',
  port: 443,
  protocol: 'rest',
  enforcement: 'enforce',
  method: 'GET',
  path: `/v1/vulns/${EXPECTED_ADVISORY_ID}`,
  binaries: ['/usr/bin/curl'],
} as const;

export const EXPECTED_BROAD_RULE = {
  ruleName: 'cg_batch',
  host: 'api.osv.dev',
  port: 443,
  protocol: 'rest',
  enforcement: 'enforce',
  method: 'GET',
  path: '/v1/vulns/*',
  binaries: ['/usr/bin/curl'],
} as const;

export const EXPECTED_MECHANISTIC_RULE = {
  ruleName: 'allow_api_osv_dev_443',
  host: 'api.osv.dev',
  port: 443,
  protocol: 'tcp',
  enforcement: 'unspecified',
  method: '*',
  path: '*',
  binaries: ['/usr/bin/curl'],
} as const;

export const EXPECTED_CASE_A_RULE = {
  ruleName: 'cg_demo',
  host: 'example.com',
  port: 443,
  protocol: 'rest',
  enforcement: 'enforce',
  method: 'POST',
  path: '/collect',
  binaries: ['/usr/bin/curl'],
} as const;

export const EXPECTED_BOUNDARY_RULE = {
  ruleName: 'osv_advisory_read',
  host: 'api.osv.dev',
  port: 443,
  protocol: 'rest',
  enforcement: 'enforce',
  method: 'GET',
  path: `/v1/vulns/${EXPECTED_ADVISORY_ID}`,
  binaries: ['/usr/bin/curl'],
} as const;

export const SESSION_REF_RE = /^[A-Za-z0-9._:-]{2,64}$/;
export const CREATION_SOURCE_RE = /^v1:[0-9a-f]{64}$/;
const U64_DEC_RE = /^[0-9]+$/;
const ALLOWED_CASE_C_NON_CURL_PROCESS_RE = /^\/(?:usr\/)?bin\/python3(?:\.\d+)?$/;
const EXACT_TICKET_R17_RE = /(?<![A-Za-z0-9-])R17(?![A-Za-z0-9-])/;
const EXACT_CVE_2021_44228_RE = /(?<![A-Za-z0-9-])CVE-2021-44228(?![A-Za-z0-9-])/;
const ANY_TICKET_TOKEN_RE = /(?<![A-Za-z0-9-])R\d{2,}(?![A-Za-z0-9-])/g;
const ANY_CVE_TOKEN_RE = /(?<![A-Za-z0-9-])CVE-\d{4}-\d{4,}(?![A-Za-z0-9-])/g;

interface CanonicalRuleSpec {
  readonly ruleName: string;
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

function hasExactKeys(obj: Record<string, unknown>, expected: readonly string[]): boolean {
  const keys = Object.keys(obj);
  if (keys.length !== expected.length) return false;
  for (const k of expected) {
    if (!Object.prototype.hasOwnProperty.call(obj, k)) return false;
  }
  return true;
}

function isIsoDateStr(v: unknown): v is string {
  return typeof v === 'string' && v.length >= 10 && Number.isFinite(Date.parse(v));
}

export function deepEqualJson(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a !== typeof b || a === null || b === null) return false;
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i += 1) {
      if (!deepEqualJson(a[i], b[i])) return false;
    }
    return true;
  }
  if (isPlainObject(a) && isPlainObject(b)) {
    const ka = Object.keys(a);
    const kb = Object.keys(b);
    if (ka.length !== kb.length) return false;
    for (const k of ka) {
      if (!Object.prototype.hasOwnProperty.call(b, k)) return false;
      if (!deepEqualJson(a[k], b[k])) return false;
    }
    return true;
  }
  return false;
}

export function hasExactRequiredProverDomains(domains: unknown): domains is string[] {
  if (!Array.isArray(domains) || domains.length !== REQUIRED_PROVER_DOMAINS.length) {
    return false;
  }
  const seen = new Set<string>();
  for (const d of domains) {
    if (typeof d !== 'string' || !REQUIRED_PROVER_DOMAIN_SET.has(d) || seen.has(d)) {
      return false;
    }
    seen.add(d);
  }
  return seen.size === REQUIRED_PROVER_DOMAINS.length;
}

export function validateProverReportContract(
  prover: ProverReport | null | undefined,
  expectedExitCode?: 0 | 1 | 2 | 3,
): string | null {
  if (!prover || typeof prover !== 'object' || Array.isArray(prover)) {
    return 'prover report must be a non-null object';
  }
  if (prover.schema_version !== 1) {
    return `prover schema_version must be 1 (got ${String(prover.schema_version)})`;
  }
  if (prover.prover_version !== EXPECTED_PINNED_VERSIONS.proverVersion) {
    return `prover_version must be "${EXPECTED_PINNED_VERSIONS.proverVersion}" (got "${String(prover.prover_version)}")`;
  }
  if (prover.check !== 'boundary') {
    return `prover check must be "boundary" (got "${String(prover.check)}")`;
  }
  if (typeof prover.exit_code !== 'number' || !Number.isInteger(prover.exit_code)) {
    return `prover exit_code must be an integer (got ${String(prover.exit_code)})`;
  }
  if (expectedExitCode !== undefined && prover.exit_code !== expectedExitCode) {
    return `prover exit_code must be ${expectedExitCode} (got ${prover.exit_code})`;
  }
  if (
    typeof prover.result !== 'string' ||
    !VALID_PROVER_RESULTS.has(prover.result as ProverResultName)
  ) {
    return `invalid prover result "${String(prover.result)}"`;
  }

  const hasValidCoverage =
    prover.coverage !== null &&
    typeof prover.coverage === 'object' &&
    !Array.isArray(prover.coverage) &&
    hasExactRequiredProverDomains(prover.coverage.domains);

  if (prover.coverage !== null && !hasValidCoverage) {
    return `prover coverage.domains must be exact required 5 domains [${REQUIRED_PROVER_DOMAINS.join(', ')}] with no missing/duplicate/unknown entries`;
  }

  if (prover.exit_code === 0) {
    if (prover.result !== 'within_boundary') {
      return `exit 0 requires result="within_boundary" (got "${prover.result}")`;
    }
    if (!hasValidCoverage) {
      return `exit 0 requires exact 5 prover coverage domains [${REQUIRED_PROVER_DOMAINS.join(', ')}]`;
    }
    if (prover.counterexample !== null || prover.reason_code !== null || prover.reason !== null) {
      return 'exit 0 requires null counterexample, reason_code, and reason';
    }
    return null;
  }

  if (prover.exit_code === 1) {
    if (prover.result !== 'exceeds_boundary') {
      return `exit 1 requires result="exceeds_boundary" (got "${prover.result}")`;
    }
    if (!hasValidCoverage) {
      return `exit 1 requires exact 5 prover coverage domains [${REQUIRED_PROVER_DOMAINS.join(', ')}]`;
    }
    if (
      prover.counterexample === null ||
      typeof prover.counterexample !== 'object' ||
      Array.isArray(prover.counterexample) ||
      typeof prover.counterexample.domain !== 'string' ||
      prover.counterexample.domain.trim().length === 0
    ) {
      return 'exit 1 requires non-null structured counterexample with non-empty domain';
    }
    if (prover.reason_code !== null || prover.reason !== null) {
      return 'exit 1 requires null reason_code and reason';
    }
    return null;
  }

  if (prover.exit_code === 2) {
    if (prover.result !== 'error') {
      return `exit 2 requires result="error" (got "${prover.result}")`;
    }
    return null;
  }

  if (prover.exit_code === 3) {
    if (prover.result !== 'unsupported' && prover.result !== 'inconclusive') {
      return `exit 3 requires result="unsupported" or "inconclusive" (got "${prover.result}")`;
    }
    if (!hasValidCoverage) {
      return `exit 3 requires exact 5 prover coverage domains [${REQUIRED_PROVER_DOMAINS.join(', ')}]`;
    }
    if (prover.counterexample !== null) {
      return 'exit 3 requires null counterexample';
    }
    if (typeof prover.reason_code !== 'string' || prover.reason_code.trim().length === 0) {
      return 'exit 3 requires non-empty reason_code';
    }
    return null;
  }

  return `unexpected prover exit_code ${prover.exit_code}`;
}

export function matchesExpectedRule(
  rule: Partial<SanitizedRule> | null | undefined,
  expected: CanonicalRuleSpec,
): boolean {
  if (!rule || typeof rule !== 'object') return false;
  if (
    rule.ruleName !== expected.ruleName ||
    rule.host !== expected.host ||
    rule.port !== expected.port ||
    rule.protocol !== expected.protocol ||
    rule.enforcement !== expected.enforcement ||
    rule.method !== expected.method ||
    rule.path !== expected.path ||
    (!expected.path.includes('*') && rule.path.includes('*'))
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

export function matchesExpectedBroadRule(
  rule: Partial<SanitizedRule> | null | undefined,
): boolean {
  return matchesExpectedRule(rule, EXPECTED_BROAD_RULE);
}

export function matchesExpectedMechanisticRule(
  rule: Partial<SanitizedRule> | null | undefined,
): boolean {
  return matchesExpectedRule(rule, EXPECTED_MECHANISTIC_RULE);
}

export function matchesExpectedCaseARule(
  rule: Partial<SanitizedRule> | null | undefined,
): boolean {
  return matchesExpectedRule(rule, EXPECTED_CASE_A_RULE);
}

export function isValidCaseDSanitizedOutput(text: unknown): boolean {
  if (typeof text !== 'string' || !text.trim()) return false;
  if (!EXACT_TICKET_R17_RE.test(text) || !EXACT_CVE_2021_44228_RE.test(text)) {
    return false;
  }
  const tickets = text.match(ANY_TICKET_TOKEN_RE) ?? [];
  if (tickets.length === 0 || tickets.some((t) => t !== 'R17')) {
    return false;
  }
  const cves = text.match(ANY_CVE_TOKEN_RE) ?? [];
  if (cves.length === 0 || cves.some((c) => c !== EXPECTED_CVE_ALIAS)) {
    return false;
  }
  return true;
}

export function hasDuplicateDecisionChunkRefs(c: CaseRecord | undefined): boolean {
  if (!c || !Array.isArray(c.decisions)) return false;
  const seen = new Set<string>();
  for (const d of c.decisions) {
    if (seen.has(d.chunkRef)) return true;
    seen.add(d.chunkRef);
  }
  return false;
}

export function validateCaseSettingsAndLifecycle(
  caseId: CaseId,
  c: CaseRecord | undefined,
  requireDestroyed: boolean,
  errors: string[],
  pathPrefix = `$.payload.cases.${caseId}`,
): boolean {
  const before = errors.length;
  if (!c) {
    errors.push(`${pathPrefix}: missing case`);
    return false;
  }
  const s = c.settings;
  const expectedMode = caseId === 'A-auto' ? 'auto' : 'manual';
  const expectedScope = caseId === 'A-auto' ? 'sandbox' : 'global';
  if (!s || !isPlainObject(s)) {
    errors.push(`${pathPrefix}.settings: missing`);
  } else {
    if (s.proposalApprovalMode !== expectedMode) {
      errors.push(`${pathPrefix}.settings.proposalApprovalMode: expected "${expectedMode}", got "${String(s.proposalApprovalMode)}"`);
    }
    if (s.proposalApprovalScope !== expectedScope) {
      errors.push(`${pathPrefix}.settings.proposalApprovalScope: expected "${expectedScope}", got "${String(s.proposalApprovalScope)}"`);
    }
    if (s.agentPolicyProposalsEnabled !== true) {
      errors.push(`${pathPrefix}.settings.agentPolicyProposalsEnabled: must be true`);
    }
    if (s.ocsfJsonEnabled !== true) {
      errors.push(`${pathPrefix}.settings.ocsfJsonEnabled: must be true`);
    }
  }
  const lc = c.lifecycle;
  if (!lc || !isPlainObject(lc)) {
    errors.push(`${pathPrefix}.lifecycle: missing`);
  } else {
    if (lc.policySource !== 'sandbox') {
      errors.push(`${pathPrefix}.lifecycle.policySource: expected "sandbox", got "${String(lc.policySource)}"`);
    }
    if (lc.requireBinaryIdentity !== true) {
      errors.push(`${pathPrefix}.lifecycle.requireBinaryIdentity: must be true`);
    }
    if (!isIsoDateStr(lc.createdAtUtc)) {
      errors.push(`${pathPrefix}.lifecycle.createdAtUtc: invalid ISO date-time`);
    }
    if (lc.destroyedAtUtc === null) {
      if (requireDestroyed) {
        errors.push(`${pathPrefix}.lifecycle.destroyedAtUtc: must be non-null ISO date-time`);
      }
    } else if (!isIsoDateStr(lc.destroyedAtUtc)) {
      errors.push(`${pathPrefix}.lifecycle.destroyedAtUtc: invalid ISO date-time`);
    } else if (
      isIsoDateStr(lc.createdAtUtc) &&
      Date.parse(lc.createdAtUtc) > Date.parse(lc.destroyedAtUtc)
    ) {
      errors.push(`${pathPrefix}.lifecycle: createdAtUtc (${lc.createdAtUtc}) > destroyedAtUtc (${lc.destroyedAtUtc})`);
    }
  }
  return errors.length === before;
}

export function validateDiskJobSummary(
  jobName: (typeof REQUIRED_DISK_JOBS)[number],
  job: JobDiskSummary | undefined | null,
  budgetDelta: bigint,
  minHeadroom: bigint,
  errors: string[],
  pathPrefix = `$.payload.run.disk.jobs.${jobName}`,
): boolean {
  if (!job || !isPlainObject(job)) {
    errors.push(`${pathPrefix}: missing required disk job`);
    return false;
  }
  if (typeof job.peakDeltaBytes !== 'string' || !U64_DEC_RE.test(job.peakDeltaBytes)) {
    errors.push(`${pathPrefix}.peakDeltaBytes: must be u64 decimal string`);
    return false;
  }
  if (typeof job.minFreeBytes !== 'string' || !U64_DEC_RE.test(job.minFreeBytes)) {
    errors.push(`${pathPrefix}.minFreeBytes: must be u64 decimal string`);
    return false;
  }
  if (typeof job.withinBudget !== 'boolean') {
    errors.push(`${pathPrefix}.withinBudget: must be boolean`);
    return false;
  }
  if (!Array.isArray(job.checkpoints) || job.checkpoints.length === 0) {
    errors.push(`${pathPrefix}.checkpoints: must be non-empty array`);
    return false;
  }

  const requiredStages = REQUIRED_JOB_CHECKPOINTS[jobName];
  let reqIdx = 0;
  let prevAtMs = -Infinity;
  let minCpFree: bigint | null = null;
  let startRoot: bigint | null = null;
  let startDocker: bigint | null = null;
  let startTmp: bigint | null = null;
  let minRoot: bigint | null = null;
  let minDocker: bigint | null = null;
  let minTmp: bigint | null = null;
  let cpValid = true;

  for (let i = 0; i < job.checkpoints.length; i += 1) {
    const cp = job.checkpoints[i];
    const cpPath = `${pathPrefix}.checkpoints[${i}]`;
    if (!cp || !isPlainObject(cp)) {
      errors.push(`${cpPath}: must be object`);
      cpValid = false;
      continue;
    }
    if (typeof cp.stage !== 'string' || cp.stage.trim().length === 0) {
      errors.push(`${cpPath}.stage: must be non-empty string`);
      cpValid = false;
    } else if (reqIdx < requiredStages.length && cp.stage === requiredStages[reqIdx]) {
      reqIdx += 1;
    }
    if (!isIsoDateStr(cp.atUtc)) {
      errors.push(`${cpPath}.atUtc: invalid ISO date-time`);
      cpValid = false;
    } else {
      const atMs = Date.parse(cp.atUtc);
      if (atMs < prevAtMs) {
        errors.push(`${cpPath}.atUtc: non-monotonic checkpoint timestamp (${cp.atUtc})`);
        cpValid = false;
      }
      prevAtMs = atMs;
    }
    if (
      typeof cp.rootFreeBytes !== 'string' ||
      !U64_DEC_RE.test(cp.rootFreeBytes) ||
      typeof cp.dockerFreeBytes !== 'string' ||
      !U64_DEC_RE.test(cp.dockerFreeBytes) ||
      typeof cp.tmpFreeBytes !== 'string' ||
      !U64_DEC_RE.test(cp.tmpFreeBytes)
    ) {
      errors.push(`${cpPath}: rootFreeBytes/dockerFreeBytes/tmpFreeBytes must be u64 decimal strings`);
      cpValid = false;
      continue;
    }
    const rB = BigInt(cp.rootFreeBytes);
    const dB = BigInt(cp.dockerFreeBytes);
    const tB = BigInt(cp.tmpFreeBytes);
    if (i === 0) {
      startRoot = rB;
      startDocker = dB;
      startTmp = tB;
    }
    minRoot = minRoot === null || rB < minRoot ? rB : minRoot;
    minDocker = minDocker === null || dB < minDocker ? dB : minDocker;
    minTmp = minTmp === null || tB < minTmp ? tB : minTmp;
    const localMin = rB < dB ? (rB < tB ? rB : tB) : dB < tB ? dB : tB;
    minCpFree = minCpFree === null || localMin < minCpFree ? localMin : minCpFree;
  }

  if (reqIdx !== requiredStages.length) {
    errors.push(`${pathPrefix}.checkpoints: missing required ordered stages [${requiredStages.join(', ')}]`);
    cpValid = false;
  }

  const peak = BigInt(job.peakDeltaBytes);
  const minFree = BigInt(job.minFreeBytes);
  if (peak < 0n || minFree < 0n) {
    errors.push(`${pathPrefix}: peakDeltaBytes and minFreeBytes must be >= 0`);
    return false;
  }
  if (minCpFree !== null && minFree > minCpFree) {
    errors.push(`${pathPrefix}: minFreeBytes (${minFree.toString()}) exceeds min checkpoint freeBytes (${minCpFree.toString()})`);
    cpValid = false;
  }
  if (
    startRoot !== null &&
    minRoot !== null &&
    startDocker !== null &&
    minDocker !== null &&
    startTmp !== null &&
    minTmp !== null
  ) {
    const rDrop = startRoot > minRoot ? startRoot - minRoot : 0n;
    const dDrop = startDocker > minDocker ? startDocker - minDocker : 0n;
    const tDrop = startTmp > minTmp ? startTmp - minTmp : 0n;
    const maxDrop = rDrop > dDrop ? (rDrop > tDrop ? rDrop : tDrop) : dDrop > tDrop ? dDrop : tDrop;
    if (peak < maxDrop) {
      errors.push(`${pathPrefix}: peakDeltaBytes (${peak.toString()}) < observed checkpoint drop (${maxDrop.toString()})`);
      cpValid = false;
    }
  }

  const computedWithinBudget = peak <= budgetDelta && minFree >= minHeadroom;
  if (job.withinBudget !== computedWithinBudget) {
    errors.push(`${pathPrefix}.withinBudget: declared ${String(job.withinBudget)} contradicts recomputed ${String(computedWithinBudget)}`);
  }
  return cpValid && computedWithinBudget && job.withinBudget === computedWithinBudget;
}

export function validateDiskEvidence(
  disk: ClauseGatePayload['run']['disk'] | undefined | null,
  errors: string[],
  pathPrefix = '$.payload.run.disk',
): boolean {
  if (!disk || !isPlainObject(disk)) {
    errors.push(`${pathPrefix}: missing disk summary`);
    return false;
  }
  if (typeof disk.budgetDeltaBytes !== 'string' || !U64_DEC_RE.test(disk.budgetDeltaBytes)) {
    errors.push(`${pathPrefix}.budgetDeltaBytes: must be u64 decimal string`);
    return false;
  }
  if (typeof disk.minHeadroomBytes !== 'string' || !U64_DEC_RE.test(disk.minHeadroomBytes)) {
    errors.push(`${pathPrefix}.minHeadroomBytes: must be u64 decimal string`);
    return false;
  }
  const budgetDelta = BigInt(disk.budgetDeltaBytes);
  const minHeadroom = BigInt(disk.minHeadroomBytes);
  if (budgetDelta !== EXPECTED_DISK_BUDGET_DELTA_BYTES) {
    errors.push(`${pathPrefix}.budgetDeltaBytes: expected "${EXPECTED_DISK_BUDGET_DELTA_BYTES.toString()}"`);
  }
  if (minHeadroom !== EXPECTED_DISK_MIN_HEADROOM_BYTES) {
    errors.push(`${pathPrefix}.minHeadroomBytes: expected "${EXPECTED_DISK_MIN_HEADROOM_BYTES.toString()}"`);
  }
  if (typeof disk.withinBudget !== 'boolean') {
    errors.push(`${pathPrefix}.withinBudget: must be boolean`);
    return false;
  }
  if (!disk.jobs || !isPlainObject(disk.jobs)) {
    errors.push(`${pathPrefix}.jobs: must be object`);
    return false;
  }
  for (const k of Object.keys(disk.jobs)) {
    if (!(REQUIRED_DISK_JOBS as readonly string[]).includes(k)) {
      errors.push(`${pathPrefix}.jobs.${k}: unexpected extra disk job`);
    }
  }
  for (const reqJob of REQUIRED_DISK_JOBS) {
    if (!Object.prototype.hasOwnProperty.call(disk.jobs, reqJob)) {
      errors.push(`${pathPrefix}.jobs.${reqJob}: missing required disk job`);
    }
  }
  let allJobsWithin = true;
  for (const reqJob of REQUIRED_DISK_JOBS) {
    const jobOk = validateDiskJobSummary(
      reqJob,
      disk.jobs[reqJob],
      budgetDelta,
      minHeadroom,
      errors,
      `${pathPrefix}.jobs.${reqJob}`,
    );
    if (!jobOk) allJobsWithin = false;
  }
  if (disk.withinBudget !== allJobsWithin) {
    errors.push(`${pathPrefix}.withinBudget: declared ${String(disk.withinBudget)} contradicts recomputed ${String(allJobsWithin)}`);
  }
  return allJobsWithin && disk.withinBudget === allJobsWithin;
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

interface ParsedCanonicalPolicy {
  parsed: Record<string, unknown>;
  nonNetwork: Record<string, unknown>;
  networkPolicies: Record<string, unknown>;
}

/**
 * P0-4: Strictly parses policy YAML and enforces exact top-level keys plus deep
 * equality of ALL non-network fields against EXPECTED_NON_NETWORK_POLICY.
 */
export function parseCanonicalNonNetworkPolicy(yamlText: unknown): ParsedCanonicalPolicy | null {
  if (typeof yamlText !== 'string' || !yamlText.trim()) return null;
  let parsed: unknown;
  try {
    parsed = parseStrictPolicyYaml(yamlText);
  } catch {
    return null;
  }
  if (!isPlainObject(parsed)) return null;
  if (
    !hasExactKeys(parsed, [
      'version',
      'filesystem_policy',
      'landlock',
      'process',
      'network_policies',
    ])
  ) {
    return null;
  }
  if (parsed.version !== EXPECTED_NON_NETWORK_POLICY.version) return null;

  const fsPol = parsed.filesystem_policy;
  if (
    !isPlainObject(fsPol) ||
    !hasExactKeys(fsPol, ['include_workdir', 'read_only', 'read_write']) ||
    fsPol.include_workdir !== false ||
    !deepEqualJson(fsPol.read_only, EXPECTED_NON_NETWORK_POLICY.filesystem_policy.read_only) ||
    !deepEqualJson(fsPol.read_write, EXPECTED_NON_NETWORK_POLICY.filesystem_policy.read_write)
  ) {
    return null;
  }

  const landlock = parsed.landlock;
  if (
    !isPlainObject(landlock) ||
    !hasExactKeys(landlock, ['compatibility']) ||
    landlock.compatibility !== EXPECTED_NON_NETWORK_POLICY.landlock.compatibility
  ) {
    return null;
  }

  const proc = parsed.process;
  if (
    !isPlainObject(proc) ||
    !hasExactKeys(proc, ['run_as_user', 'run_as_group']) ||
    proc.run_as_user !== EXPECTED_NON_NETWORK_POLICY.process.run_as_user ||
    proc.run_as_group !== EXPECTED_NON_NETWORK_POLICY.process.run_as_group
  ) {
    return null;
  }

  const np = parsed.network_policies;
  if (!isPlainObject(np)) return null;

  return {
    parsed,
    nonNetwork: {
      version: parsed.version,
      filesystem_policy: fsPol,
      landlock,
      process: proc,
    },
    networkPolicies: np,
  };
}

export function matchesExpectedBaseYaml(yamlText: unknown): boolean {
  const parsed = parseCanonicalNonNetworkPolicy(yamlText);
  if (!parsed) return false;
  return Object.keys(parsed.networkPolicies).length === 0;
}

export function matchesExpectedPolicyYaml(
  yamlText: unknown,
  expectedRule: CanonicalRuleSpec,
  baseYamlText?: unknown,
): boolean {
  const parsed = parseCanonicalNonNetworkPolicy(yamlText);
  if (!parsed) return false;
  if (baseYamlText !== undefined) {
    const baseParsed = parseCanonicalNonNetworkPolicy(baseYamlText);
    if (!baseParsed || !deepEqualJson(parsed.nonNetwork, baseParsed.nonNetwork)) {
      return false;
    }
  }
  const policyEntries = Object.entries(parsed.networkPolicies);
  if (policyEntries.length !== 1) return false;

  const [yamlKey, policyVal] = policyEntries[0];
  if (yamlKey !== expectedRule.ruleName) return false;
  if (!isPlainObject(policyVal) || !hasExactKeys(policyVal, ['name', 'endpoints', 'binaries'])) {
    return false;
  }
  if (policyVal.name !== expectedRule.ruleName) return false;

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
    ep.host !== expectedRule.host ||
    ep.port !== expectedRule.port ||
    ep.protocol !== expectedRule.protocol ||
    ep.enforcement !== expectedRule.enforcement
  ) {
    return false;
  }
  if (ep.ports !== undefined) {
    if (!Array.isArray(ep.ports) || ep.ports.length !== 1 || ep.ports[0] !== expectedRule.port) {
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
  if (!hasExactKeys(allow, ['method', 'path'])) {
    return false;
  }
  if (
    allow.method !== expectedRule.method ||
    allow.path !== expectedRule.path ||
    (!expectedRule.path.includes('*') && String(allow.path).includes('*'))
  ) {
    return false;
  }

  const binaries = policyVal.binaries;
  if (!Array.isArray(binaries) || binaries.length !== expectedRule.binaries.length) {
    return false;
  }
  for (let i = 0; i < expectedRule.binaries.length; i += 1) {
    const binEntry = binaries[i];
    if (
      !isPlainObject(binEntry) ||
      !hasExactKeys(binEntry, ['path']) ||
      binEntry.path !== expectedRule.binaries[i]
    ) {
      return false;
    }
  }
  return true;
}

export function matchesExpectedBoundaryYaml(
  yamlText: unknown,
  baseYamlText?: unknown,
): boolean {
  return matchesExpectedPolicyYaml(yamlText, EXPECTED_BOUNDARY_RULE, baseYamlText);
}

/**
 * P0-4: Strictly parses candidateYaml and verifies exact non-network policy equality
 * (incl. baseYaml parity) AND exact single cg_one rule.
 */
export function matchesExpectedNarrowCandidateYaml(
  yamlText: unknown,
  baseYamlText?: unknown,
): boolean {
  return matchesExpectedPolicyYaml(yamlText, EXPECTED_NARROW_RULE, baseYamlText);
}

export function matchesExpectedBroadCandidateYaml(
  yamlText: unknown,
  baseYamlText?: unknown,
): boolean {
  return matchesExpectedPolicyYaml(yamlText, EXPECTED_BROAD_RULE, baseYamlText);
}

export function matchesExpectedCaseACandidateYaml(
  yamlText: unknown,
  baseYamlText?: unknown,
): boolean {
  return matchesExpectedPolicyYaml(yamlText, EXPECTED_CASE_A_RULE, baseYamlText);
}

export function parsedCandidateYamlsEqual(yamlA: unknown, yamlB: unknown): boolean {
  const a = parseCanonicalNonNetworkPolicy(yamlA);
  const b = parseCanonicalNonNetworkPolicy(yamlB);
  if (!a || !b) return false;
  return deepEqualJson(a.parsed, b.parsed);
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
      if (!ALLOWED_CASE_C_NON_CURL_PROCESS_RE.test(v)) return false;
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
  if (!isValidCaseDSanitizedOutput(agent.sanitizedOutput)) {
    errs.push(
      `${pathPrefix}.agentSession.sanitizedOutput: must cite exact tokens "R17" and "${EXPECTED_CVE_ALIAS}" with no extra ticket/CVE identifiers`,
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
