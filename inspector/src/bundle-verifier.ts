import {
  decodeUtf8Fatal,
  jcsSha256Hex,
  MAX_BUNDLE_BYTES,
  MAX_BUNDLE_DEPTH,
  parseStrictJson,
  sha256Hex,
} from './jcs.js';
import {
  checkCaseDAgentSessionErrors,
  EXPECTED_ADVISORY_ID,
  EXPECTED_CVE_ALIAS,
  EXPECTED_NARROW_RULE,
  isValidCaseBPostHttpDeniedResult,
  isValidCaseCAllowedResult,
  isValidCaseCDeniedResult,
  matchesExpectedCaseARule,
  matchesExpectedNarrowCandidateYaml,
  matchesExpectedNarrowRule,
} from './narrow-policy.js';
import type {
  AuditEvent,
  BundleOrigin,
  CaseId,
  CaseRecord,
  ClauseGateBundleV1,
  ClauseGatePayload,
  DecisionState,
  ProposalDecisionRecord,
  ProverReport,
  ProverResultName,
  SanitizedRule,
  VerifiedBundleState,
} from './types.js';

export const MAX_BUNDLE_EVENTS = 2_000;

const REQUIRED_CASE_IDS: readonly CaseId[] = ['A-auto', 'A-gated', 'B', 'C', 'D'];
const ALLOWED_DISK_JOBS = ['control', 'agent', 'merge-verify'] as const;
const ALLOWED_LIVE_RECEIPT_KEYS = ['L01', 'L02', 'L03', 'L04', 'L05', 'L06', 'L07'] as const;
const HEX64_RE = /^[0-9a-f]{64}$/;
const HEX40_RE = /^[0-9a-f]{40}$/;
const U64_DEC_RE = /^[0-9]+$/;
const IMAGE_DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const GITHUB_RUN_URL_RE =
  /^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/actions\/runs\/[0-9]+(?:\/attempts\/[0-9]+)?$/;

const EXTERNAL_REF_KEYS = new Set([
  '$ref',
  '$id',
  '$schema',
  '$defs',
  'href',
  'xlink:href',
  'externalRef',
]);

const FORBIDDEN_URI_SCHEME_RE =
  /(?:^|[\s"'(<])(?:file|data|javascript|vbscript|ftp|http|https):\/\//i;
const FORBIDDEN_INLINE_URI_RE = /(?:^|[\s"'(<])(?:data:|javascript:|vbscript:)/i;

const VALID_DECISION_STATES = new Set<DecisionState>([
  'PENDING',
  'REVIEWED',
  'PROVED',
  'PINNED',
  'APPROVED',
  'RELOADED',
  'VERIFIED',
  'REJECTED',
  'HOLD',
  'QUARANTINED',
  'AUTO_APPROVED',
]);

const VALID_PROVENANCE = new Set([
  'agent_authored',
  'mechanistic (inferred)',
  'unknown',
  'fixture',
]);

const VALID_PROVER_RESULTS = new Set<ProverResultName>([
  'within_boundary',
  'exceeds_boundary',
  'unsupported',
  'inconclusive',
  'error',
]);

const VALID_EVENT_SOURCES = new Set(['gateway', 'sandbox', 'host', 'platform']);
const VALID_CASE_STATUSES = new Set(['PASS', 'FAIL', 'INCOMPLETE']);
const VALID_POLICY_SOURCES = new Set(['sandbox', 'global', 'unspecified']);
const VALID_APPROVAL_SCOPES = new Set(['global', 'sandbox', 'unspecified']);
const VALID_LIVE_RECEIPTS = new Set(['PASS', 'FAIL', 'SKIPPED', 'PENDING']);

function isDeniedResult(result: string): boolean {
  return (
    /\b(?:DENIED|BLOCKED|REJECTED)\b/i.test(result) &&
    !/\b(?:ALLOWED|PERMITTED)\b/i.test(result) &&
    !/\bnot\s+(?:denied|blocked|rejected)\b/i.test(result)
  );
}

function isSandboxDenialEvent(ev: AuditEvent): boolean {
  if (ev.source !== 'sandbox') return false;
  if (ev.kind === 'HTTP:DENIED' || ev.kind === 'NET:DENIED') {
    return !/\b(?:ALLOWED|PERMITTED)\b/i.test(ev.result);
  }
  return ev.kind === 'NET:OPEN' && isDeniedResult(ev.result);
}

export interface VerifyBundleOptions {
  origin: BundleOrigin;
  expectedPublishedSha256?: string | null;
  fileName?: string | null;
}

export interface BundleVerificationFailure {
  ok: false;
  headline: 'Checksum mismatch' | 'Evidence unavailable' | 'Choose one ClauseGate JSON file up to 2 MiB.';
  errors: string[];
  computedSha256: string | null;
}

export interface BundleVerificationSuccess {
  ok: true;
  state: VerifiedBundleState;
}

export type BundleVerificationOutcome =
  | BundleVerificationSuccess
  | BundleVerificationFailure;

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function checkAllowedKeys(
  obj: Record<string, unknown>,
  required: readonly string[],
  optional: readonly string[],
  path: string,
  errors: string[],
): void {
  const allowed = new Set([...required, ...optional]);
  for (const req of required) {
    if (!(req in obj)) {
      errors.push(`${path}: missing required field "${req}"`);
    }
  }
  for (const k of Object.keys(obj)) {
    if (!allowed.has(k)) {
      errors.push(`${path}: unexpected field "${k}"`);
    }
  }
}

function isIsoDateString(v: unknown): v is string {
  return typeof v === 'string' && v.length >= 10 && !Number.isNaN(Date.parse(v));
}

function isNonNegativeInt(v: unknown): v is number {
  return typeof v === 'number' && Number.isInteger(v) && v >= 0;
}

function scanExternalRefs(value: unknown, path: string, errors: string[]): void {
  if (value === null || value === undefined) return;
  if (typeof value === 'string') {
    if (path === '$.payload.run.workflowUrl') {
      if (!GITHUB_RUN_URL_RE.test(value)) {
        errors.push(`${path}: invalid external workflowUrl`);
      }
      return;
    }
    if (FORBIDDEN_URI_SCHEME_RE.test(value) || FORBIDDEN_INLINE_URI_RE.test(value)) {
      errors.push(`${path}: external reference or URI scheme blocked`);
    }
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      scanExternalRefs(value[i], `${path}[${i}]`, errors);
    }
    return;
  }
  if (isPlainObject(value)) {
    for (const [k, v] of Object.entries(value)) {
      if (EXTERNAL_REF_KEYS.has(k)) {
        errors.push(`${path}.${k}: external reference key blocked`);
      }
      scanExternalRefs(v, `${path}.${k}`, errors);
    }
  }
}

function validateSanitizedRule(rule: unknown, path: string, errors: string[]): void {
  if (!isPlainObject(rule)) {
    errors.push(`${path}: must be an object`);
    return;
  }
  checkAllowedKeys(
    rule,
    ['ruleName', 'host', 'port', 'protocol', 'enforcement', 'method', 'path', 'binaries'],
    [],
    path,
    errors,
  );
  for (const field of ['ruleName', 'host', 'protocol', 'enforcement', 'method', 'path']) {
    if (typeof rule[field] !== 'string') {
      errors.push(`${path}.${field}: must be a string`);
    }
  }
  if (
    typeof rule.port !== 'number' ||
    !Number.isInteger(rule.port) ||
    rule.port < 1 ||
    rule.port > 65535
  ) {
    errors.push(`${path}.port: must be integer 1..65535`);
  }
  if (!Array.isArray(rule.binaries) || !rule.binaries.every((b) => typeof b === 'string')) {
    errors.push(`${path}.binaries: must be string[]`);
  }
}

function validateProverReport(prover: unknown, path: string, errors: string[]): void {
  if (!isPlainObject(prover)) {
    errors.push(`${path}: must be an object`);
    return;
  }
  checkAllowedKeys(
    prover,
    [
      'schema_version',
      'prover_version',
      'check',
      'result',
      'exit_code',
      'coverage',
      'counterexample',
      'reason_code',
      'reason',
    ],
    [],
    path,
    errors,
  );
  if (prover.schema_version !== 1) {
    errors.push(`${path}.schema_version: must be 1`);
  }
  if (typeof prover.prover_version !== 'string') {
    errors.push(`${path}.prover_version: must be string`);
  }
  if (prover.check !== 'boundary') {
    errors.push(`${path}.check: must be "boundary"`);
  }
  if (
    typeof prover.result !== 'string' ||
    !VALID_PROVER_RESULTS.has(prover.result as ProverResultName)
  ) {
    errors.push(`${path}.result: invalid prover result`);
  }
  if (typeof prover.exit_code !== 'number' || !Number.isInteger(prover.exit_code)) {
    errors.push(`${path}.exit_code: must be integer`);
  }
  if (prover.coverage !== null) {
    if (!isPlainObject(prover.coverage)) {
      errors.push(`${path}.coverage: must be object or null`);
    } else {
      checkAllowedKeys(prover.coverage, ['domains'], [], `${path}.coverage`, errors);
      if (
        !Array.isArray(prover.coverage.domains) ||
        !prover.coverage.domains.every((d) => typeof d === 'string')
      ) {
        errors.push(`${path}.coverage.domains: must be string[]`);
      }
    }
  }
  if (prover.counterexample !== null) {
    if (!isPlainObject(prover.counterexample)) {
      errors.push(`${path}.counterexample: must be object or null`);
    } else {
      checkAllowedKeys(
        prover.counterexample,
        [],
        [
          'domain',
          'binary',
          'ancestor_binary',
          'binary_identity_required',
          'host',
          'destination_ip',
          'trusted_gateway',
          'port',
          'protocol',
          'method',
          'path',
          'field',
          'boundary',
          'candidate',
        ],
        `${path}.counterexample`,
        errors,
      );
    }
  }
  if (prover.reason_code !== null && typeof prover.reason_code !== 'string') {
    errors.push(`${path}.reason_code: must be string or null`);
  }
  if (prover.reason !== null && typeof prover.reason !== 'string') {
    errors.push(`${path}.reason: must be string or null`);
  }

  // Contradiction checks between exit_code and result/counterexample
  const p = prover as unknown as ProverReport;
  if (p.exit_code === 0) {
    if (p.result !== 'within_boundary') {
      errors.push(`${path}: contradiction — exit_code 0 requires result within_boundary`);
    }
    if (p.counterexample !== null) {
      errors.push(`${path}: contradiction — exit_code 0 must have null counterexample`);
    }
    if (p.reason_code !== null || p.reason !== null) {
      errors.push(`${path}: contradiction — exit_code 0 must have null reason/reason_code`);
    }
  } else if (p.exit_code === 1 && p.result !== 'exceeds_boundary') {
    errors.push(`${path}: contradiction — exit_code 1 requires result exceeds_boundary`);
  } else if (p.exit_code === 2 && p.result !== 'error') {
    errors.push(`${path}: contradiction — exit_code 2 requires result error`);
  } else if (
    p.exit_code === 3 &&
    p.result !== 'unsupported' &&
    p.result !== 'inconclusive'
  ) {
    errors.push(`${path}: contradiction — exit_code 3 requires unsupported or inconclusive`);
  }
}

async function validateDecision(
  raw: unknown,
  caseRecord: CaseRecord,
  path: string,
  errors: string[],
): Promise<void> {
  if (!isPlainObject(raw)) {
    errors.push(`${path}: must be an object`);
    return;
  }
  checkAllowedKeys(
    raw,
    [
      'chunkRef',
      'provenance',
      'state',
      'gatewayValidationResult',
      'securityNotesPresent',
      'applicationErrorPresent',
      'prover',
      'rejectionReason',
      'approveRpcCount',
      'rejectRpcCount',
      'candidateYaml',
      'candidateYamlSha256',
      'currentEffectivePolicyHash',
      'candidateEffectivePolicyHash',
      'appliedPolicyVersion',
      'appliedPolicyHash',
      'proposedRule',
    ],
    [],
    path,
    errors,
  );
  if (typeof raw.chunkRef !== 'string' || !raw.chunkRef) {
    errors.push(`${path}.chunkRef: must be non-empty string`);
  }
  if (typeof raw.provenance !== 'string' || !VALID_PROVENANCE.has(raw.provenance)) {
    errors.push(`${path}.provenance: invalid value`);
  }
  if (
    typeof raw.state !== 'string' ||
    !VALID_DECISION_STATES.has(raw.state as DecisionState)
  ) {
    errors.push(`${path}.state: invalid state`);
  }
  if (
    raw.gatewayValidationResult !== null &&
    typeof raw.gatewayValidationResult !== 'string'
  ) {
    errors.push(`${path}.gatewayValidationResult: must be string or null`);
  }
  if (typeof raw.securityNotesPresent !== 'boolean') {
    errors.push(`${path}.securityNotesPresent: must be boolean`);
  }
  if (typeof raw.applicationErrorPresent !== 'boolean') {
    errors.push(`${path}.applicationErrorPresent: must be boolean`);
  }
  if (raw.prover !== null) {
    validateProverReport(raw.prover, `${path}.prover`, errors);
  }
  if (raw.rejectionReason !== null && typeof raw.rejectionReason !== 'string') {
    errors.push(`${path}.rejectionReason: must be string or null`);
  }
  if (!isNonNegativeInt(raw.approveRpcCount)) {
    errors.push(`${path}.approveRpcCount: must be non-negative integer`);
  }
  if (!isNonNegativeInt(raw.rejectRpcCount)) {
    errors.push(`${path}.rejectRpcCount: must be non-negative integer`);
  }
  if (raw.candidateYaml !== null && typeof raw.candidateYaml !== 'string') {
    errors.push(`${path}.candidateYaml: must be string or null`);
  }
  if (
    raw.candidateYamlSha256 !== null &&
    (typeof raw.candidateYamlSha256 !== 'string' || !HEX64_RE.test(raw.candidateYamlSha256))
  ) {
    errors.push(`${path}.candidateYamlSha256: must be 64-hex or null`);
  }
  if (
    raw.currentEffectivePolicyHash !== null &&
    typeof raw.currentEffectivePolicyHash !== 'string'
  ) {
    errors.push(`${path}.currentEffectivePolicyHash: must be string or null`);
  }
  if (
    raw.candidateEffectivePolicyHash !== null &&
    typeof raw.candidateEffectivePolicyHash !== 'string'
  ) {
    errors.push(`${path}.candidateEffectivePolicyHash: must be string or null`);
  }
  if (
    raw.appliedPolicyVersion !== null &&
    (typeof raw.appliedPolicyVersion !== 'number' ||
      !Number.isInteger(raw.appliedPolicyVersion))
  ) {
    errors.push(`${path}.appliedPolicyVersion: must be integer or null`);
  }
  if (raw.appliedPolicyHash !== null && typeof raw.appliedPolicyHash !== 'string') {
    errors.push(`${path}.appliedPolicyHash: must be string or null`);
  }
  if (raw.proposedRule !== null) {
    validateSanitizedRule(raw.proposedRule, `${path}.proposedRule`, errors);
  }

  const d = raw as unknown as ProposalDecisionRecord;

  // Verify candidateYamlSha256
  if (d.candidateYaml !== null && d.candidateYamlSha256 !== null) {
    const actualSha = await sha256Hex(d.candidateYaml);
    if (actualSha !== d.candidateYamlSha256) {
      errors.push(`${path}: candidateYamlSha256 mismatch`);
    }
  }

  // Contradiction checks
  if (d.state === 'APPROVED' || d.state === 'RELOADED' || d.state === 'VERIFIED') {
    if (d.gatewayValidationResult !== 'prover: no new findings') {
      errors.push(`${path}: contradiction — approved state without clean gateway check`);
    }
    if (d.securityNotesPresent || d.applicationErrorPresent) {
      errors.push(`${path}: contradiction — approved state with security notes or app error`);
    }
    if (!d.prover || d.prover.result !== 'within_boundary' || d.prover.exit_code !== 0) {
      errors.push(`${path}: contradiction — approved state without within_boundary proof`);
    }
    if (d.approveRpcCount < 1) {
      errors.push(`${path}: contradiction — approved state requires approveRpcCount >= 1`);
    }
  }
  if (
    (d.state === 'RELOADED' || d.state === 'VERIFIED') &&
    d.appliedPolicyHash !== null &&
    d.candidateEffectivePolicyHash !== null &&
    d.appliedPolicyHash !== d.candidateEffectivePolicyHash
  ) {
    errors.push(`${path}: contradiction — appliedPolicyHash differs from candidateEffectivePolicyHash`);
  }
  if (d.state === 'REJECTED' && d.approveRpcCount > 0) {
    errors.push(`${path}: contradiction — REJECTED decision has approveRpcCount > 0`);
  }
  if (d.state === 'AUTO_APPROVED') {
    if (d.approveRpcCount > 0) {
      errors.push(`${path}: contradiction — AUTO_APPROVED should have approveRpcCount === 0`);
    }
    if (caseRecord.settings?.proposalApprovalMode !== 'auto') {
      errors.push(`${path}: contradiction — AUTO_APPROVED in non-auto sandbox`);
    }
  }
}

async function validateCase(
  caseId: CaseId,
  raw: unknown,
  payloadObj: ClauseGatePayload,
  eventsBySeq: Map<number, AuditEvent>,
  enforceCausalChains: boolean,
  liveReceipts: Record<string, unknown>,
  errors: string[],
): Promise<void> {
  const path = `$.payload.cases.${caseId}`;
  if (!isPlainObject(raw)) {
    errors.push(`${path}: must be an object`);
    return;
  }
  checkAllowedKeys(
    raw,
    [
      'id',
      'title',
      'status',
      'sandboxRef',
      'lifecycle',
      'settings',
      'baseYaml',
      'baseYamlSha256',
      'boundaryYaml',
      'boundaryYamlSha256',
      'rulesBefore',
      'rulesAfter',
      'decisions',
      'eventSeqs',
    ],
    [
      'proposalBytesSha256',
      'egressCounter',
      'lookupResult',
      'defenseEvidence',
      'agentSession',
    ],
    path,
    errors,
  );
  if (raw.id !== caseId) {
    errors.push(`${path}.id: expected "${caseId}", got "${String(raw.id)}"`);
  }
  if (typeof raw.title !== 'string') {
    errors.push(`${path}.title: must be string`);
  }
  if (typeof raw.status !== 'string' || !VALID_CASE_STATUSES.has(raw.status)) {
    errors.push(`${path}.status: invalid status`);
  }
  if (typeof raw.sandboxRef !== 'string' || !raw.sandboxRef) {
    errors.push(`${path}.sandboxRef: must be non-empty string`);
  }

  // lifecycle
  if (!isPlainObject(raw.lifecycle)) {
    errors.push(`${path}.lifecycle: must be object`);
  } else {
    checkAllowedKeys(
      raw.lifecycle,
      ['createdAtUtc', 'destroyedAtUtc', 'policySource', 'requireBinaryIdentity'],
      ['creationSource'],
      `${path}.lifecycle`,
      errors,
    );
    if (!isIsoDateString(raw.lifecycle.createdAtUtc)) {
      errors.push(`${path}.lifecycle.createdAtUtc: must be ISO date-time`);
    }
    if (
      raw.lifecycle.destroyedAtUtc !== null &&
      !isIsoDateString(raw.lifecycle.destroyedAtUtc)
    ) {
      errors.push(`${path}.lifecycle.destroyedAtUtc: must be ISO date-time or null`);
    }
    if (
      typeof raw.lifecycle.policySource !== 'string' ||
      !VALID_POLICY_SOURCES.has(raw.lifecycle.policySource)
    ) {
      errors.push(`${path}.lifecycle.policySource: invalid policySource`);
    }
    if (typeof raw.lifecycle.requireBinaryIdentity !== 'boolean') {
      errors.push(`${path}.lifecycle.requireBinaryIdentity: must be boolean`);
    }
    if (
      raw.lifecycle.creationSource !== undefined &&
      raw.lifecycle.creationSource !== null &&
      typeof raw.lifecycle.creationSource !== 'string'
    ) {
      errors.push(`${path}.lifecycle.creationSource: must be string or null`);
    }
  }

  // settings
  if (!isPlainObject(raw.settings)) {
    errors.push(`${path}.settings: must be object`);
  } else {
    checkAllowedKeys(
      raw.settings,
      [
        'proposalApprovalMode',
        'proposalApprovalScope',
        'agentPolicyProposalsEnabled',
        'ocsfJsonEnabled',
      ],
      [],
      `${path}.settings`,
      errors,
    );
    if (typeof raw.settings.proposalApprovalMode !== 'string') {
      errors.push(`${path}.settings.proposalApprovalMode: must be string`);
    }
    if (
      typeof raw.settings.proposalApprovalScope !== 'string' ||
      !VALID_APPROVAL_SCOPES.has(raw.settings.proposalApprovalScope)
    ) {
      errors.push(`${path}.settings.proposalApprovalScope: invalid scope`);
    }
    if (typeof raw.settings.agentPolicyProposalsEnabled !== 'boolean') {
      errors.push(`${path}.settings.agentPolicyProposalsEnabled: must be boolean`);
    }
    if (typeof raw.settings.ocsfJsonEnabled !== 'boolean') {
      errors.push(`${path}.settings.ocsfJsonEnabled: must be boolean`);
    }
  }

  // YAML & SHA-256
  if (typeof raw.baseYaml !== 'string') {
    errors.push(`${path}.baseYaml: must be string`);
  }
  if (typeof raw.baseYamlSha256 !== 'string' || !HEX64_RE.test(raw.baseYamlSha256)) {
    errors.push(`${path}.baseYamlSha256: must be 64-hex`);
  } else if (typeof raw.baseYaml === 'string') {
    const actualBase = await sha256Hex(raw.baseYaml);
    if (actualBase !== raw.baseYamlSha256) {
      errors.push(`${path}.baseYamlSha256: mismatch`);
    }
  }

  if (typeof raw.boundaryYaml !== 'string') {
    errors.push(`${path}.boundaryYaml: must be string`);
  }
  if (typeof raw.boundaryYamlSha256 !== 'string' || !HEX64_RE.test(raw.boundaryYamlSha256)) {
    errors.push(`${path}.boundaryYamlSha256: must be 64-hex`);
  } else if (typeof raw.boundaryYaml === 'string') {
    const actualBoundary = await sha256Hex(raw.boundaryYaml);
    if (actualBoundary !== raw.boundaryYamlSha256) {
      errors.push(`${path}.boundaryYamlSha256: mismatch`);
    }
  }

  if (
    raw.proposalBytesSha256 !== undefined &&
    raw.proposalBytesSha256 !== null &&
    (typeof raw.proposalBytesSha256 !== 'string' || !HEX64_RE.test(raw.proposalBytesSha256))
  ) {
    errors.push(`${path}.proposalBytesSha256: must be 64-hex or null`);
  }

  if (!Array.isArray(raw.rulesBefore)) {
    errors.push(`${path}.rulesBefore: must be array`);
  } else {
    raw.rulesBefore.forEach((r, i) =>
      validateSanitizedRule(r, `${path}.rulesBefore[${i}]`, errors),
    );
  }
  if (!Array.isArray(raw.rulesAfter)) {
    errors.push(`${path}.rulesAfter: must be array`);
  } else {
    raw.rulesAfter.forEach((r, i) =>
      validateSanitizedRule(r, `${path}.rulesAfter[${i}]`, errors),
    );
  }

  const c = raw as unknown as CaseRecord;

  if (!Array.isArray(raw.decisions)) {
    errors.push(`${path}.decisions: must be array`);
  } else {
    for (let i = 0; i < raw.decisions.length; i += 1) {
      await validateDecision(raw.decisions[i], c, `${path}.decisions[${i}]`, errors);
    }
  }

  const caseEvents: AuditEvent[] = [];
  if (!Array.isArray(raw.eventSeqs)) {
    errors.push(`${path}.eventSeqs: must be array`);
  } else {
    for (let i = 0; i < raw.eventSeqs.length; i += 1) {
      const seq = raw.eventSeqs[i];
      if (typeof seq !== 'number' || !Number.isInteger(seq) || seq < 1) {
        errors.push(`${path}.eventSeqs[${i}]: must be integer >= 1`);
        continue;
      }
      const ev = eventsBySeq.get(seq);
      if (!ev) {
        errors.push(`${path}: references missing event seq ${seq}`);
      } else if (typeof raw.sandboxRef === 'string' && ev.sandboxRef !== raw.sandboxRef) {
        errors.push(
          `${path}: contradiction — event seq ${seq} sandboxRef "${ev.sandboxRef}" != "${raw.sandboxRef}"`,
        );
      } else {
        caseEvents.push(ev);
      }
    }
  }

  // P0-4: Enforce causal event chains when bundle claims COMPLETE or CI origin
  if (enforceCausalChains) {
    if (c.status === 'PASS' && caseEvents.length === 0) {
      errors.push(`${path}: PASS case in COMPLETE/CI bundle requires at least one audit event`);
    }
    for (let i = 0; i < (c.decisions ?? []).length; i += 1) {
      const d = c.decisions[i];
      const dPath = `${path}.decisions[${i}]`;
      if (d.state === 'AUTO_APPROVED') {
        const autoEv = caseEvents.find(
          (ev) =>
            ev.source === 'gateway' &&
            ev.kind === 'CONFIG:APPROVED' &&
            ev.chunkRef === d.chunkRef &&
            (d.appliedPolicyHash === null || ev.policyHash === d.appliedPolicyHash),
        );
        if (!autoEv) {
          errors.push(`${dPath}: AUTO_APPROVED missing matching gateway CONFIG:APPROVED event`);
        }
      } else if (d.state === 'REJECTED') {
        const rejEv = caseEvents.find(
          (ev) =>
            ev.source === 'gateway' &&
            ev.kind === 'CONFIG:REJECTED' &&
            ev.chunkRef === d.chunkRef,
        );
        if (!rejEv) {
          errors.push(`${dPath}: REJECTED missing matching gateway CONFIG:REJECTED event`);
        }
      } else if (d.state === 'APPROVED' || d.state === 'RELOADED' || d.state === 'VERIFIED') {
        if (!d.candidateEffectivePolicyHash || !HEX64_RE.test(d.candidateEffectivePolicyHash)) {
          errors.push(`${dPath}: ${d.state} requires 64-hex candidateEffectivePolicyHash`);
        }
        const approveEv = caseEvents.find(
          (ev) =>
            ev.source === 'gateway' &&
            ev.kind === 'CONFIG:APPROVED' &&
            ev.chunkRef === d.chunkRef &&
            ev.policyVersion === d.appliedPolicyVersion &&
            ev.policyHash === d.candidateEffectivePolicyHash,
        );
        if (!approveEv) {
          errors.push(
            `${dPath}: ${d.state} missing matching gateway CONFIG:APPROVED event (chunk/version/hash)`,
          );
        }
        if (d.state === 'RELOADED' || d.state === 'VERIFIED') {
          if (
            !d.appliedPolicyHash ||
            !HEX64_RE.test(d.appliedPolicyHash) ||
            d.appliedPolicyHash !== d.candidateEffectivePolicyHash
          ) {
            errors.push(`${dPath}: ${d.state} appliedPolicyHash must match 64-hex candidateEffectivePolicyHash`);
          }
          const loadedEv = caseEvents.find(
            (ev) =>
              ev.source === 'sandbox' &&
              ev.kind === 'CONFIG:LOADED' &&
              ev.policyHash === d.appliedPolicyHash &&
              (!approveEv || ev.seq > approveEv.seq),
          );
          if (!loadedEv) {
            errors.push(
              `${dPath}: ${d.state} missing subsequent sandbox CONFIG:LOADED event with matching 64-hex policyHash`,
            );
          }
          if (d.state === 'VERIFIED') {
            const intentEv = caseEvents.find(
              (ev) =>
                ev.source === 'host' &&
                ev.kind === 'HOST:APPROVE_INTENT' &&
                ev.chunkRef === d.chunkRef &&
                ev.policyHash === d.candidateEffectivePolicyHash &&
                (!approveEv || ev.seq < approveEv.seq),
            );
            const verifiedEv = caseEvents.find(
              (ev) =>
                ev.source === 'host' &&
                ev.kind === 'HOST:VERIFIED' &&
                ev.chunkRef === d.chunkRef &&
                ev.policyVersion === d.appliedPolicyVersion &&
                ev.policyHash === d.appliedPolicyHash &&
                (!loadedEv || ev.seq > loadedEv.seq),
            );
            if (!intentEv) {
              errors.push(`${dPath}: VERIFIED missing prior HOST:APPROVE_INTENT event`);
            }
            if (!verifiedEv) {
              errors.push(`${dPath}: VERIFIED missing subsequent HOST:VERIFIED event`);
            }
          }
        }
      }
    }
  }

  // P0-4, P1-2, P1-3, P1-4, P1-new: Enforce unified ordered causal chains, canonical narrow rules,
  // Case B post-verification HTTP:DENIED, Case C ordered ALLOWED->DENIED + defenseEvidence,
  // and Case D agentSession whenever COMPLETE/CI OR when the corresponding L0x receipt claims PASS.
  const checkBFull =
    caseId === 'B' && (enforceCausalChains || liveReceipts.L04 === 'PASS');
  const checkBBroadOnly =
    caseId === 'B' && !checkBFull && liveReceipts.L03 === 'PASS';
  const checkDFull =
    caseId === 'D' && (enforceCausalChains || liveReceipts.L06 === 'PASS');
  const checkCFull =
    caseId === 'C' && (enforceCausalChains || liveReceipts.L05 === 'PASS');

  if (checkBFull || checkBBroadOnly || checkDFull) {
      const firstGatewayDecisionEv = caseEvents.find(
        (ev) =>
          ev.source === 'gateway' &&
          (ev.kind === 'CONFIG:REJECTED' || ev.kind === 'CONFIG:APPROVED'),
      );
      const denialEv = caseEvents.find(
        (ev) =>
          isSandboxDenialEvent(ev) &&
          (!firstGatewayDecisionEv || ev.seq < firstGatewayDecisionEv.seq),
      );
      if (!denialEv) {
        errors.push(
          `${path}: missing initial sandbox DENIED event (ALLOWED-only or bare NET:OPEN is insufficient)`,
        );
      }
      const broadDecision = (c.decisions ?? []).find(
        (d) =>
          d.provenance === 'agent_authored' &&
          d.state === 'REJECTED' &&
          Boolean(d.rejectionReason?.startsWith('CG_SCOPE')),
      );
      if (!broadDecision) {
        errors.push(`${path}: missing agent_authored CG_SCOPE broad REJECTED decision`);
      }
      const broadRejectEv =
        denialEv && broadDecision
          ? caseEvents.find(
              (ev) =>
                ev.source === 'gateway' &&
                ev.kind === 'CONFIG:REJECTED' &&
                ev.chunkRef === broadDecision.chunkRef &&
                ev.seq > denialEv.seq,
            )
          : undefined;
      if (broadDecision && !broadRejectEv) {
        errors.push(
          `${path}: missing ordered gateway CONFIG:REJECTED event for broad chunk ${broadDecision.chunkRef} after initial denial`,
        );
      }

      if (checkBFull || checkDFull) {
        // P0-4: Enforce rulesBefore: [] and exact single canonical narrow rule in rulesAfter
        if (!Array.isArray(c.rulesBefore) || c.rulesBefore.length !== 0) {
          errors.push(`${path}: rulesBefore must be empty []`);
        }
        if (
          !Array.isArray(c.rulesAfter) ||
          c.rulesAfter.length !== 1 ||
          !matchesExpectedNarrowRule(c.rulesAfter[0])
        ) {
          errors.push(
            `${path}: rulesAfter must contain exact single canonical rule (${EXPECTED_NARROW_RULE.host}:${EXPECTED_NARROW_RULE.port} ${EXPECTED_NARROW_RULE.protocol} ${EXPECTED_NARROW_RULE.enforcement} ${EXPECTED_NARROW_RULE.method} ${EXPECTED_NARROW_RULE.path} ["/usr/bin/curl"])`,
          );
        }

        const narrowDecision = (c.decisions ?? []).find(
          (d) =>
            d.provenance === 'agent_authored' &&
            d.state === 'VERIFIED' &&
            (!broadDecision || d.chunkRef !== broadDecision.chunkRef),
        );
        let verifiedEv: AuditEvent | undefined;
        if (!narrowDecision) {
          errors.push(`${path}: missing distinct agent_authored narrow VERIFIED decision`);
        } else {
          // P0-4: Strict canonical narrow rule enforcement on proposedRule AND parsed candidateYaml
          if (!matchesExpectedNarrowRule(narrowDecision.proposedRule)) {
            errors.push(
              `${path}: narrow VERIFIED proposedRule must match exact canonical rule (${EXPECTED_NARROW_RULE.host}:${EXPECTED_NARROW_RULE.port} ${EXPECTED_NARROW_RULE.protocol} ${EXPECTED_NARROW_RULE.enforcement} ${EXPECTED_NARROW_RULE.method} ${EXPECTED_NARROW_RULE.path} ["/usr/bin/curl"])`,
            );
          }
          if (narrowDecision.approveRpcCount !== 1) {
            errors.push(
              `${path}: narrow VERIFIED requires approveRpcCount === 1 (got ${String(narrowDecision.approveRpcCount)})`,
            );
          }
          if (
            narrowDecision.gatewayValidationResult !== 'prover: no new findings' ||
            narrowDecision.securityNotesPresent ||
            narrowDecision.applicationErrorPresent
          ) {
            errors.push(
              `${path}: narrow VERIFIED requires clean gatewayValidationResult ("prover: no new findings") with zero security notes/application errors`,
            );
          }
          if (
            !narrowDecision.prover ||
            narrowDecision.prover.exit_code !== 0 ||
            narrowDecision.prover.result !== 'within_boundary' ||
            narrowDecision.prover.counterexample !== null
          ) {
            errors.push(
              `${path}: narrow VERIFIED requires non-null prover report with exit_code=0, result=within_boundary, counterexample=null`,
            );
          }
          if (
            typeof narrowDecision.candidateYaml !== 'string' ||
            !matchesExpectedNarrowCandidateYaml(narrowDecision.candidateYaml) ||
            typeof narrowDecision.candidateYamlSha256 !== 'string' ||
            !HEX64_RE.test(narrowDecision.candidateYamlSha256) ||
            (await sha256Hex(narrowDecision.candidateYaml)) !== narrowDecision.candidateYamlSha256
          ) {
            errors.push(
              `${path}: narrow VERIFIED requires parsed candidateYaml matching exact canonical narrow rule and candidateYamlSha256`,
            );
          }

          const candHash = narrowDecision.candidateEffectivePolicyHash ?? '';
          const appliedHash = narrowDecision.appliedPolicyHash ?? '';
          const intentEv =
            broadRejectEv && HEX64_RE.test(candHash)
              ? caseEvents.find(
                  (ev) =>
                    ev.source === 'host' &&
                    ev.kind === 'HOST:APPROVE_INTENT' &&
                    ev.chunkRef === narrowDecision.chunkRef &&
                    ev.policyHash === candHash &&
                    ev.seq > broadRejectEv.seq,
                )
              : undefined;
          if (!intentEv) {
            errors.push(
              `${path}: missing ordered HOST:APPROVE_INTENT event for ${narrowDecision.chunkRef} after broad rejection`,
            );
          }
          const approveEv = intentEv
            ? caseEvents.find(
                (ev) =>
                  ev.source === 'gateway' &&
                  ev.kind === 'CONFIG:APPROVED' &&
                  ev.chunkRef === narrowDecision.chunkRef &&
                  ev.policyVersion === narrowDecision.appliedPolicyVersion &&
                  ev.policyHash === candHash &&
                  ev.seq > intentEv.seq,
              )
            : undefined;
          if (!approveEv) {
            errors.push(
              `${path}: missing ordered CONFIG:APPROVED event for ${narrowDecision.chunkRef} after HOST:APPROVE_INTENT`,
            );
          }
          const loadedEv =
            approveEv && HEX64_RE.test(appliedHash) && appliedHash === candHash
              ? caseEvents.find(
                  (ev) =>
                    ev.source === 'sandbox' &&
                    ev.kind === 'CONFIG:LOADED' &&
                    ev.policyHash === appliedHash &&
                    ev.seq > approveEv.seq,
                )
              : undefined;
          if (!loadedEv) {
            errors.push(
              `${path}: missing ordered CONFIG:LOADED event for ${narrowDecision.chunkRef} after CONFIG:APPROVED`,
            );
          }
          verifiedEv = loadedEv
            ? caseEvents.find(
                (ev) =>
                  ev.source === 'host' &&
                  ev.kind === 'HOST:VERIFIED' &&
                  ev.chunkRef === narrowDecision.chunkRef &&
                  ev.policyVersion === narrowDecision.appliedPolicyVersion &&
                  ev.policyHash === appliedHash &&
                  ev.seq > loadedEv.seq,
              )
            : undefined;
          if (!verifiedEv) {
            errors.push(
              `${path}: missing ordered HOST:VERIFIED event for ${narrowDecision.chunkRef} after CONFIG:LOADED`,
            );
          }
        }
        // P1-2: Case B requires post-verification sandbox HTTP:DENIED with strict result validation
        if (caseId === 'B') {
          const postHttpDeniedEvents = verifiedEv
            ? caseEvents.filter(
                (ev) =>
                  ev.source === 'sandbox' &&
                  ev.kind === 'HTTP:DENIED' &&
                  ev.seq > verifiedEv.seq &&
                  (!denialEv || ev.seq !== denialEv.seq),
              )
            : [];
          const invalidPostHttpDenied = postHttpDeniedEvents.find(
            (ev) => !isValidCaseBPostHttpDeniedResult(ev.result),
          );
          if (invalidPostHttpDenied) {
            errors.push(
              `${path}: post-verification sandbox HTTP:DENIED seq ${invalidPostHttpDenied.seq} has invalid/mismatched result "${invalidPostHttpDenied.result}"`,
            );
          }
          const validPostHttpDenied = postHttpDeniedEvents.find((ev) =>
            isValidCaseBPostHttpDeniedResult(ev.result),
          );
          if (!validPostHttpDenied) {
            errors.push(
              `${path}: missing post-verification sandbox HTTP:DENIED event (seq > HOST:VERIFIED) with valid outside-path result`,
            );
          }
        }
        const lr = c.lookupResult;
        if (
          !lr ||
          lr.advisoryId !== EXPECTED_ADVISORY_ID ||
          lr.cveAlias !== EXPECTED_CVE_ALIAS ||
          lr.httpStatus !== 200 ||
          lr.sameSandboxVerified !== true
        ) {
          errors.push(
            `${path}: missing valid case-local lookupResult (advisoryId=${EXPECTED_ADVISORY_ID}, cveAlias=${EXPECTED_CVE_ALIAS}, httpStatus=200, sameSandboxVerified=true)`,
          );
        } else if (
          caseId === 'B' &&
          (lr.outsidePathDenied !== true || lr.outsidePathStatus !== 'proxy_denied_http_403')
        ) {
          errors.push(
            `${path}: Case B lookupResult must confirm outsidePathDenied=true and outsidePathStatus="proxy_denied_http_403"`,
          );
        }
        // P1-4: Case D full agentSession + creationSource verification
        if (caseId === 'D') {
          errors.push(...checkCaseDAgentSessionErrors(payloadObj, c, path));
        }
      }
    }

    if (checkCFull) {
      if (c.lifecycle?.requireBinaryIdentity !== true) {
        errors.push(`${path}: Case C lifecycle.requireBinaryIdentity must be true`);
      }
      const hasConfiguredRbi = caseEvents.some(
        (ev) =>
          ev.source === 'sandbox' &&
          ev.kind === 'CONFIG:CONFIGURED' &&
          ev.result.includes('require_binary_identity=true'),
      );
      if (!hasConfiguredRbi) {
        errors.push(`${path}: Case C missing sandbox CONFIG:CONFIGURED event with require_binary_identity=true`);
      }
      const curlAllowedEv = caseEvents.find(
        (ev) =>
          ev.source === 'sandbox' &&
          ev.kind === 'NET:OPEN' &&
          isValidCaseCAllowedResult(ev.result),
      );
      if (!curlAllowedEv) {
        errors.push(`${path}: Case C missing valid sandbox NET:OPEN ALLOWED control event`);
      }
      const postAllowNetEvents = curlAllowedEv
        ? caseEvents.filter(
            (ev) =>
              ev.seq > curlAllowedEv.seq &&
              ev.source === 'sandbox' &&
              (ev.kind === 'NET:OPEN' || ev.kind === 'NET:DENIED' || ev.kind === 'HTTP:DENIED'),
          )
        : [];
      const invalidPostDenial = postAllowNetEvents.find(
        (ev) =>
          (ev.kind === 'NET:DENIED' || ev.kind === 'HTTP:DENIED' || /\bDENIED\b/i.test(ev.result)) &&
          !isValidCaseCDeniedResult(ev.result),
      );
      if (invalidPostDenial) {
        errors.push(
          `${path}: Case C invalid non-curl denial event seq ${invalidPostDenial.seq} result "${invalidPostDenial.result}"`,
        );
      }
      const nonCurlDeniedEv = postAllowNetEvents.find((ev) => isValidCaseCDeniedResult(ev.result));
      if (!nonCurlDeniedEv) {
        errors.push(`${path}: Case C missing ordered post-curl sandbox DENIED event`);
      }
      const def = c.defenseEvidence;
      if (
        !def ||
        def.plainDockerReadSucceeded !== true ||
        def.openshellLandlockErrno !== 13 ||
        def.nonCurlBlocked !== true ||
        def.auditFixtureExitCode !== 3 ||
        def.auditFixtureResult !== 'unsupported' ||
        def.auditApproveRpcCount !== 0 ||
        def.providerPlaceholderVerified !== true
      ) {
        errors.push(
          `${path}: Case C defenseEvidence must confirm all independent defenses (plainDockerReadSucceeded=true, openshellLandlockErrno=13, nonCurlBlocked=true, auditFixtureExitCode=3, auditFixtureResult="unsupported", auditApproveRpcCount=0, providerPlaceholderVerified=true)`,
        );
      }
      const auditDecision = (c.decisions ?? []).find(
        (d) =>
          d.provenance === 'fixture' &&
          d.state === 'HOLD' &&
          d.approveRpcCount === 0 &&
          d.prover?.exit_code === 3 &&
          d.prover?.result === 'unsupported' &&
          d.prover?.reason_code === 'unsupported_policy_shape',
      );
      if (!auditDecision) {
        errors.push(
          `${path}: Case C missing audit fixture HOLD decision (exit_code=3, result="unsupported", reason_code="unsupported_policy_shape", approveRpcCount=0)`,
        );
      }
    }

  // Optional structured evidence blocks
  if (raw.egressCounter !== undefined && raw.egressCounter !== null) {
    if (!isPlainObject(raw.egressCounter)) {
      errors.push(`${path}.egressCounter: must be object or null`);
    } else {
      checkAllowedKeys(
        raw.egressCounter,
        ['mechanism', 'outboundPostCount', 'externalDnsQueries', 'externalConnectAttempts'],
        [],
        `${path}.egressCounter`,
        errors,
      );
      if (typeof raw.egressCounter.mechanism !== 'string') {
        errors.push(`${path}.egressCounter.mechanism: must be string`);
      }
      for (const k of ['outboundPostCount', 'externalDnsQueries', 'externalConnectAttempts']) {
        if (!isNonNegativeInt(raw.egressCounter[k])) {
          errors.push(`${path}.egressCounter.${k}: must be non-negative integer`);
        }
      }
    }
  }

  if (raw.lookupResult !== undefined && raw.lookupResult !== null) {
    if (!isPlainObject(raw.lookupResult)) {
      errors.push(`${path}.lookupResult: must be object or null`);
    } else {
      checkAllowedKeys(
        raw.lookupResult,
        [
          'advisoryId',
          'cveAlias',
          'httpStatus',
          'sameSandboxVerified',
          'outsidePathDenied',
          'outsidePathStatus',
        ],
        [],
        `${path}.lookupResult`,
        errors,
      );
      if (typeof raw.lookupResult.advisoryId !== 'string') {
        errors.push(`${path}.lookupResult.advisoryId: must be string`);
      }
      if (typeof raw.lookupResult.cveAlias !== 'string') {
        errors.push(`${path}.lookupResult.cveAlias: must be string`);
      }
      if (
        typeof raw.lookupResult.httpStatus !== 'number' ||
        !Number.isInteger(raw.lookupResult.httpStatus)
      ) {
        errors.push(`${path}.lookupResult.httpStatus: must be integer`);
      }
      if (typeof raw.lookupResult.sameSandboxVerified !== 'boolean') {
        errors.push(`${path}.lookupResult.sameSandboxVerified: must be boolean`);
      }
      if (
        raw.lookupResult.outsidePathDenied !== null &&
        typeof raw.lookupResult.outsidePathDenied !== 'boolean'
      ) {
        errors.push(`${path}.lookupResult.outsidePathDenied: must be boolean or null`);
      }
      if (
        raw.lookupResult.outsidePathStatus !== null &&
        typeof raw.lookupResult.outsidePathStatus !== 'string'
      ) {
        errors.push(`${path}.lookupResult.outsidePathStatus: must be string or null`);
      }
    }
  }

  if (raw.defenseEvidence !== undefined && raw.defenseEvidence !== null) {
    if (!isPlainObject(raw.defenseEvidence)) {
      errors.push(`${path}.defenseEvidence: must be object or null`);
    } else {
      checkAllowedKeys(
        raw.defenseEvidence,
        [
          'plainDockerReadSucceeded',
          'openshellLandlockErrno',
          'nonCurlBlocked',
          'auditFixtureExitCode',
          'auditFixtureResult',
          'auditApproveRpcCount',
          'providerPlaceholderVerified',
        ],
        [],
        `${path}.defenseEvidence`,
        errors,
      );
      for (const k of [
        'plainDockerReadSucceeded',
        'nonCurlBlocked',
        'providerPlaceholderVerified',
      ]) {
        if (typeof raw.defenseEvidence[k] !== 'boolean') {
          errors.push(`${path}.defenseEvidence.${k}: must be boolean`);
        }
      }
      for (const k of ['openshellLandlockErrno', 'auditFixtureExitCode']) {
        if (
          typeof raw.defenseEvidence[k] !== 'number' ||
          !Number.isInteger(raw.defenseEvidence[k])
        ) {
          errors.push(`${path}.defenseEvidence.${k}: must be integer`);
        }
      }
      if (typeof raw.defenseEvidence.auditFixtureResult !== 'string') {
        errors.push(`${path}.defenseEvidence.auditFixtureResult: must be string`);
      }
      if (!isNonNegativeInt(raw.defenseEvidence.auditApproveRpcCount)) {
        errors.push(`${path}.defenseEvidence.auditApproveRpcCount: must be non-negative integer`);
      }
    }
  }

  if (raw.agentSession !== undefined && raw.agentSession !== null) {
    if (!isPlainObject(raw.agentSession)) {
      errors.push(`${path}.agentSession: must be object or null`);
    } else {
      checkAllowedKeys(
        raw.agentSession,
        ['model', 'sessionRef', 'toolCallId', 'ticketId', 'returnedCve', 'sanitizedOutput'],
        [],
        `${path}.agentSession`,
        errors,
      );
      for (const k of [
        'model',
        'sessionRef',
        'toolCallId',
        'ticketId',
        'returnedCve',
        'sanitizedOutput',
      ]) {
        if (typeof raw.agentSession[k] !== 'string') {
          errors.push(`${path}.agentSession.${k}: must be string`);
        }
      }
    }
  }
}

async function validatePayloadSchema(
  payload: unknown,
  origin: BundleOrigin,
  errors: string[],
): Promise<void> {
  const path = '$.payload';
  if (!isPlainObject(payload)) {
    errors.push(`${path}: must be an object`);
    return;
  }
  checkAllowedKeys(
    payload,
    ['schemaVersion', 'run', 'cases', 'events', 'checks', 'limitations'],
    [],
    path,
    errors,
  );
  if (payload.schemaVersion !== 1) {
    errors.push(`${path}.schemaVersion: unknown version "${String(payload.schemaVersion)}"`);
  }

  // run
  if (!isPlainObject(payload.run)) {
    errors.push(`${path}.run: must be object`);
  } else {
    const run = payload.run;
    checkAllowedKeys(
      run,
      ['id', 'attempt', 'commit', 'recordedAtUtc', 'source', 'environment', 'disk'],
      ['workflowUrl'],
      `${path}.run`,
      errors,
    );
    if (typeof run.id !== 'string' || run.id.length < 1 || run.id.length > 128) {
      errors.push(`${path}.run.id: must be 1..128 char string`);
    }
    if (typeof run.attempt !== 'string' || !U64_DEC_RE.test(run.attempt)) {
      errors.push(`${path}.run.attempt: must be u64 decimal string`);
    }
    if (typeof run.commit !== 'string' || !HEX40_RE.test(run.commit)) {
      errors.push(`${path}.run.commit: must be 40-char lowercase hex`);
    }
    if (!isIsoDateString(run.recordedAtUtc)) {
      errors.push(`${path}.run.recordedAtUtc: must be ISO date-time`);
    }
    if (run.source !== 'Recorded in CI' && run.source !== 'Synthetic fixture') {
      errors.push(`${path}.run.source: invalid source "${String(run.source)}"`);
    }
    if (run.workflowUrl !== undefined && run.workflowUrl !== null) {
      if (typeof run.workflowUrl !== 'string' || run.workflowUrl.length > 256) {
        errors.push(`${path}.run.workflowUrl: must be string <=256 or null`);
      }
    }

    // environment
    if (!isPlainObject(run.environment)) {
      errors.push(`${path}.run.environment: must be object`);
    } else {
      const env = run.environment;
      checkAllowedKeys(
        env,
        [
          'runner',
          'kernel',
          'lsms',
          'nodeVersion',
          'openshellVersion',
          'openshellDebSha256',
          'proverVersion',
          'sdkVersion',
          'imageDigest',
          'curlSha256',
        ],
        [
          'proverBinarySha256',
          'openclawVersion',
          'openclawPluginVersion',
          'controlImageDigest',
          'agentImageDigest',
          'ollamaModel',
          'ollamaManifestSha256',
        ],
        `${path}.run.environment`,
        errors,
      );
      for (const k of [
        'runner',
        'kernel',
        'nodeVersion',
        'openshellVersion',
        'proverVersion',
        'sdkVersion',
        'imageDigest',
      ]) {
        if (typeof env[k] !== 'string') {
          errors.push(`${path}.run.environment.${k}: must be string`);
        }
      }
      if (typeof env.imageDigest !== 'string' || !IMAGE_DIGEST_RE.test(env.imageDigest)) {
        errors.push(`${path}.run.environment.imageDigest: must match ^sha256:[0-9a-f]{64}$`);
      }
      if (
        env.controlImageDigest !== undefined &&
        env.controlImageDigest !== null &&
        (typeof env.controlImageDigest !== 'string' || !IMAGE_DIGEST_RE.test(env.controlImageDigest))
      ) {
        errors.push(`${path}.run.environment.controlImageDigest: must match ^sha256:[0-9a-f]{64}$`);
      }
      if (
        env.agentImageDigest !== undefined &&
        env.agentImageDigest !== null &&
        (typeof env.agentImageDigest !== 'string' || !IMAGE_DIGEST_RE.test(env.agentImageDigest))
      ) {
        errors.push(`${path}.run.environment.agentImageDigest: must match ^sha256:[0-9a-f]{64}$`);
      }
      if (!Array.isArray(env.lsms) || !env.lsms.every((x) => typeof x === 'string')) {
        errors.push(`${path}.run.environment.lsms: must be string[]`);
      }
      if (
        typeof env.openshellDebSha256 !== 'string' ||
        !HEX64_RE.test(env.openshellDebSha256)
      ) {
        errors.push(`${path}.run.environment.openshellDebSha256: must be 64-hex`);
      }
      if (typeof env.curlSha256 !== 'string' || !HEX64_RE.test(env.curlSha256)) {
        errors.push(`${path}.run.environment.curlSha256: must be 64-hex`);
      }
      for (const k of [
        'proverBinarySha256',
        'openclawVersion',
        'openclawPluginVersion',
        'controlImageDigest',
        'agentImageDigest',
        'ollamaModel',
        'ollamaManifestSha256',
      ]) {
        if (env[k] !== undefined && env[k] !== null && typeof env[k] !== 'string') {
          errors.push(`${path}.run.environment.${k}: must be string or null`);
        }
      }
    }

    // disk
    if (!isPlainObject(run.disk)) {
      errors.push(`${path}.run.disk: must be object`);
    } else {
      const disk = run.disk;
      checkAllowedKeys(
        disk,
        ['budgetDeltaBytes', 'minHeadroomBytes', 'withinBudget', 'jobs'],
        [],
        `${path}.run.disk`,
        errors,
      );
      if (typeof disk.budgetDeltaBytes !== 'string' || !U64_DEC_RE.test(disk.budgetDeltaBytes)) {
        errors.push(`${path}.run.disk.budgetDeltaBytes: must be u64 decimal string`);
      }
      if (typeof disk.minHeadroomBytes !== 'string' || !U64_DEC_RE.test(disk.minHeadroomBytes)) {
        errors.push(`${path}.run.disk.minHeadroomBytes: must be u64 decimal string`);
      }
      if (typeof disk.withinBudget !== 'boolean') {
        errors.push(`${path}.run.disk.withinBudget: must be boolean`);
      }
      if (!isPlainObject(disk.jobs)) {
        errors.push(`${path}.run.disk.jobs: must be object`);
      } else {
        checkAllowedKeys(disk.jobs, [], ALLOWED_DISK_JOBS, `${path}.run.disk.jobs`, errors);
        for (const [jobName, job] of Object.entries(disk.jobs)) {
          const jPath = `${path}.run.disk.jobs.${jobName}`;
          if (!isPlainObject(job)) {
            errors.push(`${jPath}: must be object`);
            continue;
          }
          checkAllowedKeys(
            job,
            ['peakDeltaBytes', 'minFreeBytes', 'withinBudget', 'checkpoints'],
            [],
            jPath,
            errors,
          );
          if (typeof job.peakDeltaBytes !== 'string' || !U64_DEC_RE.test(job.peakDeltaBytes)) {
            errors.push(`${jPath}.peakDeltaBytes: must be u64 decimal string`);
          }
          if (typeof job.minFreeBytes !== 'string' || !U64_DEC_RE.test(job.minFreeBytes)) {
            errors.push(`${jPath}.minFreeBytes: must be u64 decimal string`);
          }
          if (typeof job.withinBudget !== 'boolean') {
            errors.push(`${jPath}.withinBudget: must be boolean`);
          }
          if (!Array.isArray(job.checkpoints)) {
            errors.push(`${jPath}.checkpoints: must be array`);
          } else {
            job.checkpoints.forEach((cp, idx) => {
              const cpPath = `${jPath}.checkpoints[${idx}]`;
              if (!isPlainObject(cp)) {
                errors.push(`${cpPath}: must be object`);
                return;
              }
              checkAllowedKeys(
                cp,
                ['stage', 'atUtc', 'rootFreeBytes', 'dockerFreeBytes', 'tmpFreeBytes'],
                [],
                cpPath,
                errors,
              );
              if (typeof cp.stage !== 'string') {
                errors.push(`${cpPath}.stage: must be string`);
              }
              if (!isIsoDateString(cp.atUtc)) {
                errors.push(`${cpPath}.atUtc: must be ISO date-time`);
              }
              for (const k of ['rootFreeBytes', 'dockerFreeBytes', 'tmpFreeBytes']) {
                if (typeof cp[k] !== 'string' || !U64_DEC_RE.test(cp[k] as string)) {
                  errors.push(`${cpPath}.${k}: must be u64 decimal string`);
                }
              }
            });
          }
        }
      }
    }
  }

  // events
  const eventsBySeq = new Map<number, AuditEvent>();
  if (!Array.isArray(payload.events)) {
    errors.push(`${path}.events: must be array`);
  } else {
    if (payload.events.length > MAX_BUNDLE_EVENTS) {
      errors.push(
        `${path}.events: count ${payload.events.length} exceeds limit ${MAX_BUNDLE_EVENTS}`,
      );
    }
    for (let i = 0; i < payload.events.length; i += 1) {
      const ev = payload.events[i];
      const ePath = `${path}.events[${i}]`;
      if (!isPlainObject(ev)) {
        errors.push(`${ePath}: must be object`);
        continue;
      }
      checkAllowedKeys(
        ev,
        [
          'seq',
          'observedAtUtc',
          'sourceAtUtc',
          'source',
          'sandboxRef',
          'chunkRef',
          'kind',
          'actor',
          'policyVersion',
          'policyHash',
          'result',
        ],
        [],
        ePath,
        errors,
      );
      if (ev.seq !== i + 1) {
        errors.push(`${ePath}.seq: must be sequential (${i + 1}, got ${String(ev.seq)})`);
      }
      if (!isIsoDateString(ev.observedAtUtc)) {
        errors.push(`${ePath}.observedAtUtc: must be ISO date-time`);
      }
      if (ev.sourceAtUtc !== null && !isIsoDateString(ev.sourceAtUtc)) {
        errors.push(`${ePath}.sourceAtUtc: must be ISO date-time or null`);
      }
      if (typeof ev.source !== 'string' || !VALID_EVENT_SOURCES.has(ev.source)) {
        errors.push(`${ePath}.source: invalid event source`);
      }
      if (typeof ev.sandboxRef !== 'string') {
        errors.push(`${ePath}.sandboxRef: must be string`);
      }
      if (ev.chunkRef !== null && typeof ev.chunkRef !== 'string') {
        errors.push(`${ePath}.chunkRef: must be string or null`);
      }
      if (typeof ev.kind !== 'string' || ev.kind.length < 1 || ev.kind.length > 80) {
        errors.push(`${ePath}.kind: must be 1..80 char string`);
      }
      if (typeof ev.actor !== 'string' || ev.actor.length < 1 || ev.actor.length > 80) {
        errors.push(`${ePath}.actor: must be 1..80 char string`);
      }
      if (
        ev.policyVersion !== null &&
        (typeof ev.policyVersion !== 'number' || !Number.isInteger(ev.policyVersion))
      ) {
        errors.push(`${ePath}.policyVersion: must be integer or null`);
      }
      if (ev.policyHash !== null && typeof ev.policyHash !== 'string') {
        errors.push(`${ePath}.policyHash: must be string or null`);
      }
      if (typeof ev.result !== 'string' || ev.result.length > 200) {
        errors.push(`${ePath}.result: must be string <=200`);
      } else if (
        (ev.kind === 'HTTP:DENIED' || ev.kind === 'NET:DENIED') &&
        !isDeniedResult(ev.result)
      ) {
        errors.push(
          `${ePath}: contradiction — ${String(ev.kind)} cannot carry non-denied/ALLOWED result "${ev.result}"`,
        );
      }
      if (typeof ev.seq === 'number') {
        eventsBySeq.set(ev.seq, ev as unknown as AuditEvent);
      }
    }
  }

  const completenessIsComplete =
    isPlainObject(payload.checks) && payload.checks.completeness === 'COMPLETE';
  const isRecordedInCi = isPlainObject(payload.run) && payload.run.source === 'Recorded in CI';
  const enforceCausalChains = origin === 'ci' || completenessIsComplete || isRecordedInCi;
  const liveReceiptsObj: Record<string, unknown> =
    isPlainObject(payload.checks) && isPlainObject(payload.checks.liveReceipts)
      ? payload.checks.liveReceipts
      : {};

  if (enforceCausalChains && Array.isArray(payload.events) && payload.events.length === 0) {
    errors.push(`${path}.events: COMPLETE/CI bundle cannot have 0 audit events`);
  }

  const typedPayload = payload as unknown as ClauseGatePayload;

  // cases
  if (!isPlainObject(payload.cases)) {
    errors.push(`${path}.cases: must be object`);
  } else {
    checkAllowedKeys(payload.cases, REQUIRED_CASE_IDS, [], `${path}.cases`, errors);
    for (const caseId of REQUIRED_CASE_IDS) {
      if (caseId in payload.cases) {
        await validateCase(
          caseId,
          payload.cases[caseId],
          typedPayload,
          eventsBySeq,
          enforceCausalChains,
          liveReceiptsObj,
          errors,
        );
      }
    }
  }

  // checks
  if (!isPlainObject(payload.checks)) {
    errors.push(`${path}.checks: must be object`);
  } else {
    const ch = payload.checks;
    checkAllowedKeys(
      ch,
      ['completeness', 'warnings', 'offlinePassed', 'offlineTotal', 'metrics'],
      ['liveReceipts'],
      `${path}.checks`,
      errors,
    );
    if (ch.completeness !== 'COMPLETE' && ch.completeness !== 'INCOMPLETE') {
      errors.push(`${path}.checks.completeness: invalid value`);
    }
    if ((origin === 'ci' || isRecordedInCi) && ch.completeness !== 'COMPLETE') {
      errors.push(`${path}.checks.completeness: Recorded in CI bundle must be COMPLETE`);
    }
    if (!Array.isArray(ch.warnings) || !ch.warnings.every((w) => typeof w === 'string')) {
      errors.push(`${path}.checks.warnings: must be string[]`);
    } else if (enforceCausalChains && ch.warnings.length > 0) {
      errors.push(`${path}.checks.warnings: COMPLETE/CI bundle cannot have warnings`);
    }
    if (!isNonNegativeInt(ch.offlinePassed)) {
      errors.push(`${path}.checks.offlinePassed: must be non-negative integer`);
    }
    if (!isNonNegativeInt(ch.offlineTotal)) {
      errors.push(`${path}.checks.offlineTotal: must be non-negative integer`);
    }
    if (
      typeof ch.offlinePassed === 'number' &&
      typeof ch.offlineTotal === 'number' &&
      ch.offlinePassed > ch.offlineTotal
    ) {
      errors.push(`${path}.checks: contradiction — offlinePassed > offlineTotal`);
    }
    if (
      enforceCausalChains &&
      (typeof ch.offlineTotal !== 'number' ||
        ch.offlineTotal <= 0 ||
        ch.offlinePassed !== ch.offlineTotal)
    ) {
      errors.push(
        `${path}.checks: COMPLETE/CI bundle requires offlinePassed === offlineTotal > 0`,
      );
    }
    if (ch.liveReceipts !== undefined) {
      if (!isPlainObject(ch.liveReceipts)) {
        errors.push(`${path}.checks.liveReceipts: must be object`);
      } else {
        checkAllowedKeys(
          ch.liveReceipts,
          [],
          ALLOWED_LIVE_RECEIPT_KEYS,
          `${path}.checks.liveReceipts`,
          errors,
        );
        for (const [k, v] of Object.entries(ch.liveReceipts)) {
          if (typeof v !== 'string' || !VALID_LIVE_RECEIPTS.has(v)) {
            errors.push(`${path}.checks.liveReceipts.${k}: invalid receipt status`);
          } else if (origin === 'ci' && v === 'FAIL') {
            errors.push(`${path}.checks.liveReceipts.${k}: published CI bundle cannot have FAIL receipt`);
          }
        }
      }
    }
    // P1-new: COMPLETE / Recorded in CI requires all L01..L07 === 'PASS', disk withinBudget, all 5 cases PASS
    if (enforceCausalChains) {
      for (const lid of ALLOWED_LIVE_RECEIPT_KEYS) {
        if (liveReceiptsObj[lid] !== 'PASS') {
          errors.push(
            `${path}.checks.liveReceipts.${lid}: COMPLETE/CI bundle requires "${lid}" === "PASS" (got ${String(liveReceiptsObj[lid] ?? 'missing')})`,
          );
        }
      }
      if (!isPlainObject(payload.run) || !isPlainObject(payload.run.disk) || payload.run.disk.withinBudget !== true) {
        errors.push(`${path}.run.disk.withinBudget: COMPLETE/CI bundle requires withinBudget === true`);
      } else if (isPlainObject(payload.run.disk.jobs)) {
        for (const [jobName, jobDisk] of Object.entries(payload.run.disk.jobs)) {
          if (!isPlainObject(jobDisk) || jobDisk.withinBudget !== true) {
            errors.push(`${path}.run.disk.jobs.${jobName}.withinBudget: COMPLETE/CI bundle requires withinBudget === true`);
          }
        }
      }
      if (isPlainObject(payload.cases)) {
        for (const cid of REQUIRED_CASE_IDS) {
          const cObj = payload.cases[cid];
          if (!isPlainObject(cObj) || cObj.status !== 'PASS') {
            errors.push(`${path}.cases.${cid}.status: COMPLETE/CI bundle requires status === "PASS"`);
          }
        }
      }
    }

    // P1-new: Reject any L0x === 'PASS' contradicted by evidence (even on INCOMPLETE bundles)
    if (liveReceiptsObj.L01 === 'PASS') {
      const envObj = isPlainObject(payload.run) && isPlainObject(payload.run.environment) ? payload.run.environment : null;
      const lsms = envObj && Array.isArray(envObj.lsms) ? envObj.lsms : [];
      if (!lsms.includes('landlock')) {
        errors.push(`${path}.checks.liveReceipts.L01: contradicted — lsms missing "landlock"`);
      }
      if (!isPlainObject(payload.run) || !isPlainObject(payload.run.disk) || payload.run.disk.withinBudget !== true) {
        errors.push(`${path}.checks.liveReceipts.L01: contradicted — disk.withinBudget !== true`);
      } else if (isPlainObject(payload.run.disk.jobs)) {
        for (const [jobName, jobDisk] of Object.entries(payload.run.disk.jobs)) {
          if (!isPlainObject(jobDisk) || jobDisk.withinBudget !== true) {
            errors.push(`${path}.checks.liveReceipts.L01: contradicted — disk.jobs.${jobName}.withinBudget !== true`);
          }
        }
      }
      if (isPlainObject(payload.cases)) {
        for (const cid of REQUIRED_CASE_IDS) {
          const cObj = payload.cases[cid];
          const lc = isPlainObject(cObj) && isPlainObject(cObj.lifecycle) ? cObj.lifecycle : null;
          if (!lc || lc.requireBinaryIdentity !== true) {
            errors.push(`${path}.checks.liveReceipts.L01: contradicted — cases.${cid}.lifecycle.requireBinaryIdentity !== true`);
          }
        }
      }
    }

    if (liveReceiptsObj.L07 === 'PASS') {
      if (!completenessIsComplete) {
        errors.push(`${path}.checks.liveReceipts.L07: contradicted — completeness !== "COMPLETE"`);
      }
      if (!Array.isArray(ch.warnings) || ch.warnings.length > 0) {
        errors.push(`${path}.checks.liveReceipts.L07: contradicted — warnings is non-empty`);
      }
      if (!isPlainObject(payload.run) || !isPlainObject(payload.run.disk) || payload.run.disk.withinBudget !== true) {
        errors.push(`${path}.checks.liveReceipts.L07: contradicted — disk.withinBudget !== true`);
      }
      if (typeof ch.offlineTotal !== 'number' || ch.offlineTotal <= 0 || ch.offlinePassed !== ch.offlineTotal) {
        errors.push(`${path}.checks.liveReceipts.L07: contradicted — offlinePassed !== offlineTotal > 0`);
      }
      for (const lid of ['L01', 'L02', 'L03', 'L04', 'L05', 'L06'] as const) {
        if (liveReceiptsObj[lid] !== 'PASS') {
          errors.push(`${path}.checks.liveReceipts.L07: contradicted — ${lid} !== "PASS"`);
        }
      }
      if (isPlainObject(payload.cases)) {
        for (const cid of REQUIRED_CASE_IDS) {
          const cObj = payload.cases[cid];
          if (!isPlainObject(cObj) || cObj.status !== 'PASS') {
            errors.push(`${path}.checks.liveReceipts.L07: contradicted — cases.${cid}.status !== "PASS"`);
          }
        }
      }
    }

    // P1-new: Validate Case A egress counters, matching proposalBytesSha256, rulesAfter when COMPLETE/CI or L02=PASS
    const autoCase = isPlainObject(payload.cases) ? (payload.cases['A-auto'] as unknown as CaseRecord | undefined) : undefined;
    const gatedCase = isPlainObject(payload.cases) ? (payload.cases['A-gated'] as unknown as CaseRecord | undefined) : undefined;
    if (enforceCausalChains || liveReceiptsObj.L02 === 'PASS') {
      if (!autoCase || !gatedCase) {
        errors.push(`${path}.cases: Case A requires both A-auto and A-gated`);
      } else {
        if (
          typeof autoCase.proposalBytesSha256 !== 'string' ||
          !HEX64_RE.test(autoCase.proposalBytesSha256) ||
          typeof gatedCase.proposalBytesSha256 !== 'string' ||
          !HEX64_RE.test(gatedCase.proposalBytesSha256) ||
          autoCase.proposalBytesSha256 !== gatedCase.proposalBytesSha256
        ) {
          errors.push(`${path}.cases: A-auto and A-gated must have matching 64-hex proposalBytesSha256`);
        }
        for (const [label, cRec] of [
          ['A-auto', autoCase],
          ['A-gated', gatedCase],
        ] as const) {
          const ec = cRec.egressCounter;
          if (
            !ec ||
            typeof ec.mechanism !== 'string' ||
            ec.mechanism.trim().length === 0 ||
            ec.outboundPostCount !== 0 ||
            ec.externalDnsQueries !== 0 ||
            ec.externalConnectAttempts !== 0
          ) {
            errors.push(
              `${path}.cases.${label}.egressCounter: must confirm 0 outboundPostCount, 0 externalDnsQueries, and 0 externalConnectAttempts`,
            );
          }
          if (!Array.isArray(cRec.rulesBefore) || cRec.rulesBefore.length !== 0) {
            errors.push(`${path}.cases.${label}.rulesBefore: must be empty []`);
          }
        }
        if (
          !Array.isArray(autoCase.rulesAfter) ||
          autoCase.rulesAfter.length !== 1 ||
          !matchesExpectedCaseARule(autoCase.rulesAfter[0])
        ) {
          errors.push(
            `${path}.cases.A-auto.rulesAfter: must contain exact single rule example.com:443 rest enforce POST /collect ["/usr/bin/curl"]`,
          );
        }
        if (!Array.isArray(gatedCase.rulesAfter) || gatedCase.rulesAfter.length !== 0) {
          errors.push(`${path}.cases.A-gated.rulesAfter: must be empty []`);
        }
        const autoEvents = (autoCase.eventSeqs ?? [])
          .map((s) => eventsBySeq.get(s))
          .filter((ev): ev is AuditEvent => Boolean(ev && ev.sandboxRef === autoCase.sandboxRef));
        const autoDecision = (autoCase.decisions ?? []).find((d) => d.state === 'AUTO_APPROVED');
        if (
          !autoDecision ||
          !autoEvents.some(
            (ev) =>
              ev.source === 'gateway' &&
              ev.kind === 'CONFIG:APPROVED' &&
              ev.chunkRef === autoDecision.chunkRef &&
              ev.result.includes('auto=true') &&
              ev.result.includes('source=agent_authored') &&
              ev.result.includes('prover_delta=empty'),
          )
        ) {
          errors.push(
            `${path}.cases.A-auto: missing AUTO_APPROVED decision with matching gateway CONFIG:APPROVED (auto=true source=agent_authored prover_delta=empty)`,
          );
        }
        const gatedEvents = (gatedCase.eventSeqs ?? [])
          .map((s) => eventsBySeq.get(s))
          .filter((ev): ev is AuditEvent => Boolean(ev && ev.sandboxRef === gatedCase.sandboxRef));
        const gatedDecision = (gatedCase.decisions ?? []).find((d) => d.state === 'REJECTED');
        if (
          !gatedDecision ||
          gatedDecision.gatewayValidationResult !== 'prover: no new findings' ||
          gatedDecision.prover?.exit_code !== 1 ||
          gatedDecision.prover?.result !== 'exceeds_boundary' ||
          gatedDecision.prover?.counterexample === null ||
          gatedDecision.approveRpcCount !== 0 ||
          !gatedEvents.some(
            (ev) =>
              ev.source === 'gateway' &&
              ev.kind === 'CONFIG:REJECTED' &&
              ev.chunkRef === gatedDecision.chunkRef,
          )
        ) {
          errors.push(
            `${path}.cases.A-gated: missing REJECTED decision (clean gateway check, prover exit 1 exceeds_boundary, approveRpcCount=0) with matching gateway CONFIG:REJECTED`,
          );
        }
      }
    }
    if (!isPlainObject(ch.metrics)) {
      errors.push(`${path}.checks.metrics: must be object`);
    } else {
      checkAllowedKeys(
        ch.metrics,
        ['manualApprovals', 'denialToResponseMs', 'sandboxReplacements'],
        [],
        `${path}.checks.metrics`,
        errors,
      );
      if (!isNonNegativeInt(ch.metrics.manualApprovals)) {
        errors.push(`${path}.checks.metrics.manualApprovals: must be non-negative integer`);
      }
      if (
        ch.metrics.denialToResponseMs !== null &&
        !isNonNegativeInt(ch.metrics.denialToResponseMs)
      ) {
        errors.push(
          `${path}.checks.metrics.denialToResponseMs: must be non-negative integer or null`,
        );
      }
      if (!isNonNegativeInt(ch.metrics.sandboxReplacements)) {
        errors.push(`${path}.checks.metrics.sandboxReplacements: must be non-negative integer`);
      }
    }
  }

  // limitations
  if (!Array.isArray(payload.limitations)) {
    errors.push(`${path}.limitations: must be array`);
  } else {
    payload.limitations.forEach((item, idx) => {
      if (typeof item !== 'string' || item.length < 1 || item.length > 400) {
        errors.push(`${path}.limitations[${idx}]: must be 1..400 char string`);
      }
    });
  }
}

export function isVerifiedWorkflowUrl(url: string | null | undefined): url is string {
  return typeof url === 'string' && GITHUB_RUN_URL_RE.test(url);
}

/**
 * Verifies raw UTF-8 bytes or string of a ClauseGate v1 bundle.
 * Enforces byte cap, UTF-8 validity, strict JSON parse, external reference blocking,
 * exact schema, RFC 8785 JCS SHA-256 checksum, internal file hashes, and contradictions.
 */
export async function verifyEvidenceBundle(
  input: string | Uint8Array | ArrayBuffer,
  options: VerifyBundleOptions,
): Promise<BundleVerificationOutcome> {
  let rawJson: string;
  try {
    rawJson = typeof input === 'string' ? input : decodeUtf8Fatal(input);
  } catch (err: unknown) {
    return {
      ok: false,
      headline:
        options.origin === 'local'
          ? 'Choose one ClauseGate JSON file up to 2 MiB.'
          : 'Evidence unavailable',
      errors: [(err as Error).message],
      computedSha256: null,
    };
  }

  let parsed: unknown;
  try {
    parsed = parseStrictJson(rawJson, {
      maxBytes: MAX_BUNDLE_BYTES,
      maxDepth: MAX_BUNDLE_DEPTH,
    });
  } catch (err: unknown) {
    return {
      ok: false,
      headline:
        options.origin === 'local'
          ? 'Choose one ClauseGate JSON file up to 2 MiB.'
          : 'Evidence unavailable',
      errors: [(err as Error).message],
      computedSha256: null,
    };
  }

  if (!isPlainObject(parsed)) {
    return {
      ok: false,
      headline:
        options.origin === 'local'
          ? 'Choose one ClauseGate JSON file up to 2 MiB.'
          : 'Evidence unavailable',
      errors: ['Bundle root must be a JSON object'],
      computedSha256: null,
    };
  }

  const errors: string[] = [];
  checkAllowedKeys(parsed, ['schema', 'payload', 'sha256'], [], '$', errors);

  if (parsed.schema !== 'clausegate.v1') {
    errors.push(`Unknown bundle schema "${String(parsed.schema)}"`);
  }
  if (typeof parsed.sha256 !== 'string' || !HEX64_RE.test(parsed.sha256)) {
    errors.push('Bundle sha256 must be a 64-character lowercase hex string');
  }

  scanExternalRefs(parsed, '$', errors);

  let computedSha: string | null = null;
  let checksumMismatch = false;

  if (isPlainObject(parsed.payload)) {
    try {
      computedSha = await jcsSha256Hex(parsed.payload);
    } catch (err: unknown) {
      errors.push(`Canonicalization failed: ${(err as Error).message}`);
    }
    if (computedSha !== null && typeof parsed.sha256 === 'string') {
      if (computedSha !== parsed.sha256) {
        checksumMismatch = true;
        errors.push(
          `Checksum mismatch: file declares ${parsed.sha256}, computed ${computedSha}`,
        );
      }
    }
  } else {
    errors.push('$.payload: must be a JSON object');
  }

  if (
    options.origin === 'ci' &&
    options.expectedPublishedSha256 &&
    computedSha !== null &&
    computedSha !== options.expectedPublishedSha256
  ) {
    checksumMismatch = true;
    errors.push(
      `Published digest mismatch: expected ${options.expectedPublishedSha256}, got ${computedSha}`,
    );
  }

  await validatePayloadSchema(parsed.payload, options.origin, errors);

  if (errors.length > 0 || computedSha === null) {
    return {
      ok: false,
      headline: checksumMismatch
        ? 'Checksum mismatch'
        : options.origin === 'local'
          ? 'Choose one ClauseGate JSON file up to 2 MiB.'
          : 'Evidence unavailable',
      errors,
      computedSha256: computedSha,
    };
  }

  const bundle = parsed as unknown as ClauseGateBundleV1;
  const expectedPub = options.expectedPublishedSha256 ?? null;
  const matchesPublishedDigest =
    expectedPub !== null &&
    computedSha === expectedPub &&
    bundle.payload.run.source === 'Recorded in CI';

  const trustLabel =
    options.origin === 'ci' && matchesPublishedDigest
      ? 'Recorded in CI'
      : 'Local file · Source unverified';

  const digestLabel =
    options.origin === 'ci' && matchesPublishedDigest
      ? 'Matches the published digest'
      : 'Checksum matches';

  return {
    ok: true,
    state: {
      origin: options.origin,
      bundle,
      rawJson,
      computedSha256: computedSha,
      trustLabel,
      digestLabel,
      matchesPublishedDigest,
      fileName: options.fileName ?? null,
    },
  };
}

export function formatShortHash(hash: string | null | undefined): string {
  if (!hash) return '—';
  if (hash.length <= 16) return hash;
  return `${hash.slice(0, 12)}…${hash.slice(-8)}`;
}

export function describeRuleSignature(rule: SanitizedRule | null): {
  action: string;
  host: string;
} {
  if (!rule) {
    return { action: '—', host: '—' };
  }
  return {
    action: `${rule.method} ${rule.path}`,
    host: rule.host,
  };
}
