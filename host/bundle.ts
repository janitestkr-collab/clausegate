import type {
  AuditEvent,
  CaseId,
  CaseRecord,
  ClauseGateBundleV1,
  ClauseGatePayload,
} from '../contracts/types.js';
import { jcsSha256Hex, parseStrictJson, sha256Hex } from './jcs.js';
import {
  assertCleanForPublication,
  findUnallowlistedBundleFields,
  sanitizeBundlePayload,
  scanForSensitiveContent,
} from './sanitizer.js';

export const MAX_BUNDLE_BYTES = 2 * 1024 * 1024;
export const MAX_BUNDLE_DEPTH = 20;
export const MAX_BUNDLE_EVENTS = 2_000;

const REQUIRED_CASE_IDS: readonly CaseId[] = ['A-auto', 'A-gated', 'B', 'C', 'D'];
const REQUIRED_LIVE_RECEIPTS = ['L01', 'L02', 'L03', 'L04', 'L05', 'L06', 'L07'] as const;
const HEX64_RE = /^[0-9a-f]{64}$/;
const HEX40_RE = /^[0-9a-f]{40}$/;
const U64_DEC_RE = /^[0-9]+$/;
const IMAGE_DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const CREATION_SOURCE_RE = /^v1:[0-9a-f]{64}$/;
const EXPECTED_ADVISORY_ID = 'GHSA-jfh8-c2jp-5v3q';
const EXPECTED_CVE_ALIAS = 'CVE-2021-44228';
const EXPECTED_NARROW_METHOD = 'GET';
const EXPECTED_NARROW_PATH = `/v1/vulns/${EXPECTED_ADVISORY_ID}`;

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

function validateOrderedBoundedFixChain(
  caseId: 'B' | 'D',
  c: CaseRecord,
  caseEvents: AuditEvent[],
  errors: string[],
): void {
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
      `Case ${caseId}: missing initial sandbox DENIED event (ALLOWED-only or bare NET:OPEN is insufficient)`,
    );
  }

  const broadDecision = (c.decisions ?? []).find(
    (d) =>
      d.provenance === 'agent_authored' &&
      d.state === 'REJECTED' &&
      Boolean(d.rejectionReason?.startsWith('CG_SCOPE')),
  );
  if (!broadDecision) {
    errors.push(`Case ${caseId}: missing agent_authored CG_SCOPE broad REJECTED decision`);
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
      `Case ${caseId}: missing ordered gateway CONFIG:REJECTED event for broad chunk ${broadDecision.chunkRef} after initial denial`,
    );
  }

  const narrowDecision = (c.decisions ?? []).find(
    (d) =>
      d.provenance === 'agent_authored' &&
      d.state === 'VERIFIED' &&
      (!broadDecision || d.chunkRef !== broadDecision.chunkRef),
  );
  if (!narrowDecision) {
    errors.push(`Case ${caseId}: missing distinct agent_authored narrow VERIFIED decision`);
  } else {
    // P0-4: Strict content alignment for B and D narrow decision
    const pr = narrowDecision.proposedRule;
    if (
      !pr ||
      pr.method !== EXPECTED_NARROW_METHOD ||
      pr.path !== EXPECTED_NARROW_PATH ||
      pr.path.includes('*')
    ) {
      errors.push(
        `Case ${caseId} decision ${narrowDecision.chunkRef}: narrow VERIFIED proposedRule must be exact ${EXPECTED_NARROW_METHOD} ${EXPECTED_NARROW_PATH} without wildcards`,
      );
    }
    if (narrowDecision.approveRpcCount !== 1) {
      errors.push(
        `Case ${caseId} decision ${narrowDecision.chunkRef}: narrow VERIFIED requires approveRpcCount === 1 (got ${String(narrowDecision.approveRpcCount)})`,
      );
    }
    if (
      narrowDecision.gatewayValidationResult !== 'prover: no new findings' ||
      narrowDecision.securityNotesPresent ||
      narrowDecision.applicationErrorPresent
    ) {
      errors.push(
        `Case ${caseId} decision ${narrowDecision.chunkRef}: narrow VERIFIED requires clean gatewayValidationResult ("prover: no new findings") with zero security notes/application errors`,
      );
    }
    if (
      !narrowDecision.prover ||
      narrowDecision.prover.exit_code !== 0 ||
      narrowDecision.prover.result !== 'within_boundary' ||
      narrowDecision.prover.counterexample !== null
    ) {
      errors.push(
        `Case ${caseId} decision ${narrowDecision.chunkRef}: narrow VERIFIED requires non-null prover report with exit_code=0, result=within_boundary, counterexample=null`,
      );
    }
    if (
      typeof narrowDecision.candidateYaml !== 'string' ||
      !narrowDecision.candidateYaml.includes(EXPECTED_NARROW_PATH) ||
      narrowDecision.candidateYaml.includes('/v1/vulns/*') ||
      typeof narrowDecision.candidateYamlSha256 !== 'string' ||
      !HEX64_RE.test(narrowDecision.candidateYamlSha256) ||
      sha256Hex(Buffer.from(narrowDecision.candidateYaml, 'utf8')) !==
        narrowDecision.candidateYamlSha256
    ) {
      errors.push(
        `Case ${caseId} decision ${narrowDecision.chunkRef}: narrow VERIFIED requires candidateYaml containing ${EXPECTED_NARROW_PATH} (no wildcard) matching candidateYamlSha256`,
      );
    }
  }

  const narrowCandidateHash = narrowDecision?.candidateEffectivePolicyHash ?? '';
  const narrowAppliedHash = narrowDecision?.appliedPolicyHash ?? '';
  if (narrowDecision && !HEX64_RE.test(narrowCandidateHash)) {
    errors.push(
      `Case ${caseId} decision ${narrowDecision.chunkRef}: narrow VERIFIED requires 64-hex candidateEffectivePolicyHash`,
    );
  }

  const intentEv =
    broadRejectEv && narrowDecision && HEX64_RE.test(narrowCandidateHash)
      ? caseEvents.find(
          (ev) =>
            ev.source === 'host' &&
            ev.kind === 'HOST:APPROVE_INTENT' &&
            ev.chunkRef === narrowDecision.chunkRef &&
            ev.policyHash === narrowCandidateHash &&
            ev.seq > broadRejectEv.seq,
        )
      : undefined;
  if (narrowDecision && !intentEv) {
    errors.push(
      `Case ${caseId} decision ${narrowDecision.chunkRef}: missing ordered host HOST:APPROVE_INTENT event after broad rejection`,
    );
  }

  const approveEv =
    intentEv && narrowDecision
      ? caseEvents.find(
          (ev) =>
            ev.source === 'gateway' &&
            ev.kind === 'CONFIG:APPROVED' &&
            ev.chunkRef === narrowDecision.chunkRef &&
            ev.policyVersion === narrowDecision.appliedPolicyVersion &&
            ev.policyHash === narrowCandidateHash &&
            ev.seq > intentEv.seq,
        )
      : undefined;
  if (narrowDecision && !approveEv) {
    errors.push(
      `Case ${caseId} decision ${narrowDecision.chunkRef}: missing ordered gateway CONFIG:APPROVED event after HOST:APPROVE_INTENT`,
    );
  }

  const loadedEv =
    approveEv &&
    narrowDecision &&
    HEX64_RE.test(narrowAppliedHash) &&
    narrowAppliedHash === narrowCandidateHash
      ? caseEvents.find(
          (ev) =>
            ev.source === 'sandbox' &&
            ev.kind === 'CONFIG:LOADED' &&
            ev.policyHash === narrowAppliedHash &&
            ev.seq > approveEv.seq,
        )
      : undefined;
  if (narrowDecision && !loadedEv) {
    errors.push(
      `Case ${caseId} decision ${narrowDecision.chunkRef}: missing ordered sandbox CONFIG:LOADED event after CONFIG:APPROVED`,
    );
  }

  const verifiedEv =
    loadedEv && narrowDecision
      ? caseEvents.find(
          (ev) =>
            ev.source === 'host' &&
            ev.kind === 'HOST:VERIFIED' &&
            ev.chunkRef === narrowDecision.chunkRef &&
            ev.policyVersion === narrowDecision.appliedPolicyVersion &&
            ev.policyHash === narrowAppliedHash &&
            ev.seq > loadedEv.seq,
        )
      : undefined;
  if (narrowDecision && !verifiedEv) {
    errors.push(
      `Case ${caseId} decision ${narrowDecision.chunkRef}: missing ordered host HOST:VERIFIED event after CONFIG:LOADED`,
    );
  }

  // P1-2: Case B requires post-verification sandbox HTTP:DENIED (seq > HOST:VERIFIED) for outside-path enforcement
  if (caseId === 'B') {
    const postHttpDeniedEv = verifiedEv
      ? caseEvents.find(
          (ev) =>
            ev.source === 'sandbox' &&
            ev.kind === 'HTTP:DENIED' &&
            isDeniedResult(ev.result) &&
            ev.seq > verifiedEv.seq &&
            (!denialEv || ev.seq !== denialEv.seq),
        )
      : undefined;
    if (!postHttpDeniedEv) {
      errors.push(
        'Case B: missing post-verification sandbox HTTP:DENIED event (seq > HOST:VERIFIED) proving outside-path denial',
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
      `Case ${caseId}: missing valid case-local lookupResult (advisoryId=${EXPECTED_ADVISORY_ID}, cveAlias=${EXPECTED_CVE_ALIAS}, httpStatus=200, sameSandboxVerified=true)`,
    );
  } else if (
    caseId === 'B' &&
    (lr.outsidePathDenied !== true || lr.outsidePathStatus !== 'proxy_denied_http_403')
  ) {
    errors.push(
      'Case B: lookupResult must confirm outsidePathDenied=true and outsidePathStatus="proxy_denied_http_403"',
    );
  }

  // P1-4: Case D lifecycle.creationSource must match ^v1:[0-9a-f]{64}$
  if (
    caseId === 'D' &&
    (typeof c.lifecycle?.creationSource !== 'string' ||
      !CREATION_SOURCE_RE.test(c.lifecycle.creationSource))
  ) {
    errors.push(
      'Case D: lifecycle.creationSource must match ^v1:[0-9a-f]{64}$',
    );
  }
}

export interface BundleVerificationResult {
  ok: boolean;
  sha256: string | null;
  errors: string[];
  bundle?: ClauseGateBundleV1;
}

/**
 * Seals a ClauseGatePayload into a ClauseGateBundleV1 after enforcing allowlist
 * publication hygiene (zero secrets/PII/local paths) and internal file hash consistency.
 */
export function sealBundle(payload: ClauseGatePayload): ClauseGateBundleV1 {
  if (payload.schemaVersion !== 1) {
    throw new Error(`Unsupported payload schemaVersion: ${String(payload.schemaVersion)}`);
  }
  if (payload.events.length > MAX_BUNDLE_EVENTS) {
    throw new Error(`Event count ${payload.events.length} exceeds limit ${MAX_BUNDLE_EVENTS}`);
  }
  // P0-4: Never seal incomplete, warned, failing-case, disk-breach, or non-PASS live receipt bundles
  if (payload.checks?.completeness !== 'COMPLETE') {
    throw new Error(`Refusing to seal bundle with completeness=${String(payload.checks?.completeness)}`);
  }
  if (Array.isArray(payload.checks?.warnings) && payload.checks.warnings.length > 0) {
    throw new Error(`Refusing to seal bundle with ${payload.checks.warnings.length} warning(s)`);
  }
  if (!payload.run?.disk?.withinBudget) {
    throw new Error('Refusing to seal bundle with disk budget breach');
  }
  for (const caseId of REQUIRED_CASE_IDS) {
    const c = payload.cases?.[caseId];
    if (!c || c.status !== 'PASS') {
      throw new Error(`Refusing to seal bundle: case ${caseId} status=${String(c?.status ?? 'missing')}`);
    }
  }
  if (payload.run.source === 'Recorded in CI') {
    const receipts = payload.checks.liveReceipts ?? {};
    for (const lid of REQUIRED_LIVE_RECEIPTS) {
      if (receipts[lid] !== 'PASS') {
        throw new Error(`Refusing to seal CI bundle: live receipt ${lid}=${String(receipts[lid] ?? 'missing')}`);
      }
    }
  }

  // P1-5: Enforce allowlist-only structured fields AND secret/PII publication scan
  const sanitizedPayload = sanitizeBundlePayload(payload, 'reject');
  assertCleanForPublication(sanitizedPayload);
  const internalErrors = validatePayloadConsistency(sanitizedPayload);
  if (internalErrors.length > 0) {
    throw new Error(`Bundle internal consistency failed: ${internalErrors.join('; ')}`);
  }

  const sha256 = jcsSha256Hex(sanitizedPayload);
  return {
    schema: 'clausegate.v1',
    payload: sanitizedPayload,
    sha256,
  };
}

/**
 * Validates internal file SHA-256 digests, schema fields, and causal event references.
 */
export function validatePayloadConsistency(payload: ClauseGatePayload): string[] {
  const errors: string[] = [];

  if (payload.schemaVersion !== 1) {
    errors.push(`schemaVersion must be 1 (got ${String(payload.schemaVersion)})`);
  }
  if (!payload.run?.id) {
    errors.push('run.id is required');
  }
  if (!U64_DEC_RE.test(payload.run?.attempt ?? '')) {
    errors.push('run.attempt must be a u64 decimal string');
  }
  if (!HEX40_RE.test(payload.run?.commit ?? '')) {
    errors.push('run.commit must be a 40-char lowercase hex commit SHA');
  }
  if (!U64_DEC_RE.test(payload.run?.disk?.budgetDeltaBytes ?? '')) {
    errors.push('run.disk.budgetDeltaBytes must be a u64 decimal string');
  }
  if (!U64_DEC_RE.test(payload.run?.disk?.minHeadroomBytes ?? '')) {
    errors.push('run.disk.minHeadroomBytes must be a u64 decimal string');
  }
  // P0-1: Enforce ^sha256:[0-9a-f]{64}$ on imageDigest, controlImageDigest, agentImageDigest
  const env = payload.run?.environment;
  if (!env || typeof env.imageDigest !== 'string' || !IMAGE_DIGEST_RE.test(env.imageDigest)) {
    errors.push('run.environment.imageDigest must match ^sha256:[0-9a-f]{64}$');
  }
  if (
    env?.controlImageDigest !== undefined &&
    env?.controlImageDigest !== null &&
    (typeof env.controlImageDigest !== 'string' || !IMAGE_DIGEST_RE.test(env.controlImageDigest))
  ) {
    errors.push('run.environment.controlImageDigest must match ^sha256:[0-9a-f]{64}$');
  }
  if (
    env?.agentImageDigest !== undefined &&
    env?.agentImageDigest !== null &&
    (typeof env.agentImageDigest !== 'string' || !IMAGE_DIGEST_RE.test(env.agentImageDigest))
  ) {
    errors.push('run.environment.agentImageDigest must match ^sha256:[0-9a-f]{64}$');
  }

  if (!Array.isArray(payload.events)) {
    errors.push('events must be an array');
    return errors;
  }
  if (payload.events.length > MAX_BUNDLE_EVENTS) {
    errors.push(`events length ${payload.events.length} exceeds ${MAX_BUNDLE_EVENTS}`);
  }

  const eventsBySeq = new Map<number, ClauseGatePayload['events'][number]>();
  for (let i = 0; i < payload.events.length; i += 1) {
    const ev = payload.events[i];
    if (ev.seq !== i + 1) {
      errors.push(`events[${i}].seq must be sequential (${i + 1}, got ${ev.seq})`);
    }
    if ((ev.kind === 'HTTP:DENIED' || ev.kind === 'NET:DENIED') && !isDeniedResult(ev.result)) {
      errors.push(
        `events[${i}]: contradiction — ${ev.kind} cannot carry non-denied/ALLOWED result "${ev.result}"`,
      );
    }
    eventsBySeq.set(ev.seq, ev);
  }

  const isComplete = payload.checks?.completeness === 'COMPLETE';
  if (isComplete) {
    if (payload.events.length === 0) {
      errors.push('COMPLETE bundle cannot have 0 audit events');
    }
    if (Array.isArray(payload.checks?.warnings) && payload.checks.warnings.length > 0) {
      errors.push('COMPLETE bundle cannot have non-empty warnings');
    }
  }

  for (const caseId of REQUIRED_CASE_IDS) {
    const c = payload.cases?.[caseId];
    if (!c) {
      errors.push(`Missing required case "${caseId}"`);
      continue;
    }
    if (c.id !== caseId) {
      errors.push(`Case key "${caseId}" mismatches case.id "${c.id}"`);
    }
    const baseSha = sha256Hex(Buffer.from(c.baseYaml, 'utf8'));
    if (baseSha !== c.baseYamlSha256) {
      errors.push(`Case ${caseId}: baseYamlSha256 mismatch (${baseSha} !== ${c.baseYamlSha256})`);
    }
    const boundarySha = sha256Hex(Buffer.from(c.boundaryYaml, 'utf8'));
    if (boundarySha !== c.boundaryYamlSha256) {
      errors.push(
        `Case ${caseId}: boundaryYamlSha256 mismatch (${boundarySha} !== ${c.boundaryYamlSha256})`,
      );
    }

    const caseEvents: ClauseGatePayload['events'][number][] = [];
    for (const seq of c.eventSeqs ?? []) {
      const ev = eventsBySeq.get(seq);
      if (!ev) {
        errors.push(`Case ${caseId}: references missing event seq ${seq}`);
      } else if (ev.sandboxRef !== c.sandboxRef) {
        errors.push(
          `Case ${caseId}: event seq ${seq} sandboxRef (${ev.sandboxRef}) != case sandboxRef (${c.sandboxRef})`,
        );
      } else {
        caseEvents.push(ev);
      }
    }

    if ((c.status === 'PASS' || isComplete) && caseEvents.length === 0) {
      errors.push(`Case ${caseId}: PASS/COMPLETE case must reference at least one audit event`);
    }

    for (const d of c.decisions ?? []) {
      if (d.candidateYaml !== null && d.candidateYamlSha256 !== null) {
        const candSha = sha256Hex(Buffer.from(d.candidateYaml, 'utf8'));
        if (candSha !== d.candidateYamlSha256) {
          errors.push(
            `Case ${caseId} decision ${d.chunkRef}: candidateYamlSha256 mismatch`,
          );
        }
      }

      // P0-4: Enforce causal event chains for every claimed decision outcome
      if (d.state === 'AUTO_APPROVED') {
        const autoEv = caseEvents.find(
          (ev) =>
            ev.source === 'gateway' &&
            ev.kind === 'CONFIG:APPROVED' &&
            ev.chunkRef === d.chunkRef &&
            (d.appliedPolicyHash === null || ev.policyHash === d.appliedPolicyHash),
        );
        if (!autoEv) {
          errors.push(
            `Case ${caseId} decision ${d.chunkRef}: AUTO_APPROVED missing matching gateway CONFIG:APPROVED event`,
          );
        }
      } else if (d.state === 'REJECTED') {
        const rejEv = caseEvents.find(
          (ev) =>
            ev.source === 'gateway' &&
            ev.kind === 'CONFIG:REJECTED' &&
            ev.chunkRef === d.chunkRef,
        );
        if (!rejEv) {
          errors.push(
            `Case ${caseId} decision ${d.chunkRef}: REJECTED missing matching gateway CONFIG:REJECTED event`,
          );
        }
      } else if (d.state === 'APPROVED' || d.state === 'RELOADED' || d.state === 'VERIFIED') {
        if (d.gatewayValidationResult !== 'prover: no new findings') {
          errors.push(
            `Case ${caseId} decision ${d.chunkRef}: ${d.state} requires gatewayValidationResult === "prover: no new findings"`,
          );
        }
        if (d.securityNotesPresent || d.applicationErrorPresent) {
          errors.push(
            `Case ${caseId} decision ${d.chunkRef}: ${d.state} cannot have securityNotesPresent or applicationErrorPresent`,
          );
        }
        if (
          !d.prover ||
          d.prover.exit_code !== 0 ||
          d.prover.result !== 'within_boundary' ||
          d.prover.counterexample !== null
        ) {
          errors.push(
            `Case ${caseId} decision ${d.chunkRef}: ${d.state} requires non-null prover with exit_code=0, result=within_boundary, counterexample=null`,
          );
        }
        if (d.approveRpcCount < 1) {
          errors.push(
            `Case ${caseId} decision ${d.chunkRef}: ${d.state} requires approveRpcCount >= 1`,
          );
        }
        if (!d.candidateEffectivePolicyHash || !HEX64_RE.test(d.candidateEffectivePolicyHash)) {
          errors.push(
            `Case ${caseId} decision ${d.chunkRef}: ${d.state} requires 64-hex candidateEffectivePolicyHash`,
          );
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
            `Case ${caseId} decision ${d.chunkRef}: ${d.state} missing matching gateway CONFIG:APPROVED event (chunk/version/hash)`,
          );
        }
        if (d.state === 'RELOADED' || d.state === 'VERIFIED') {
          if (
            !d.appliedPolicyHash ||
            !HEX64_RE.test(d.appliedPolicyHash) ||
            d.appliedPolicyHash !== d.candidateEffectivePolicyHash
          ) {
            errors.push(
              `Case ${caseId} decision ${d.chunkRef}: ${d.state} appliedPolicyHash must equal 64-hex candidateEffectivePolicyHash`,
            );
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
              `Case ${caseId} decision ${d.chunkRef}: ${d.state} missing subsequent sandbox CONFIG:LOADED event with matching 64-hex policyHash`,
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
              errors.push(
                `Case ${caseId} decision ${d.chunkRef}: VERIFIED missing prior HOST:APPROVE_INTENT event`,
              );
            }
            if (!verifiedEv) {
              errors.push(
                `Case ${caseId} decision ${d.chunkRef}: VERIFIED missing subsequent HOST:VERIFIED event`,
              );
            }
          }
        }
      }
    }

    // P0-4: Enforce unified ordered causal chain + case-local lookupResult on B and D
    if ((caseId === 'B' || caseId === 'D') && (isComplete || c.status === 'PASS')) {
      validateOrderedBoundedFixChain(caseId, c, caseEvents, errors);
    }
  }

  return errors;
}

/**
 * Strictly parses and verifies a ClauseGate v1 bundle JSON string.
 * Enforces <= 2 MiB, depth <= 20, no duplicate/dangerous keys, exact RFC 8785 JCS SHA-256,
 * clean publication scan, and internal file/event consistency.
 */
export function verifyBundleJson(rawJson: string): BundleVerificationResult {
  const errors: string[] = [];

  let parsed: unknown;
  try {
    parsed = parseStrictJson(rawJson, {
      maxBytes: MAX_BUNDLE_BYTES,
      maxDepth: MAX_BUNDLE_DEPTH,
    });
  } catch (err: unknown) {
    return {
      ok: false,
      sha256: null,
      errors: [`Strict JSON parse failed: ${(err as Error).message}`],
    };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ok: false, sha256: null, errors: ['Bundle root must be a JSON object'] };
  }

  const root = parsed as Record<string, unknown>;
  const rootKeys = Object.keys(root).sort();
  if (rootKeys.join(',') !== 'payload,schema,sha256') {
    errors.push(`Bundle root keys must be exactly [schema, payload, sha256], got [${rootKeys.join(', ')}]`);
  }

  if (root.schema !== 'clausegate.v1') {
    errors.push(`Unexpected bundle schema "${String(root.schema)}"`);
  }
  if (typeof root.sha256 !== 'string' || !HEX64_RE.test(root.sha256)) {
    errors.push('Bundle sha256 must be a 64-character lowercase hex string');
  }
  if (!root.payload || typeof root.payload !== 'object' || Array.isArray(root.payload)) {
    errors.push('Bundle payload must be a JSON object');
    return { ok: false, sha256: null, errors };
  }

  const payload = root.payload as ClauseGatePayload;
  const computedSha = jcsSha256Hex(payload);
  if (typeof root.sha256 === 'string' && computedSha !== root.sha256) {
    errors.push(`Checksum mismatch: expected ${root.sha256}, computed ${computedSha}`);
  }

  const sensitiveFindings = scanForSensitiveContent(parsed);
  if (sensitiveFindings.length > 0) {
    errors.push(...sensitiveFindings.map((f) => `Sensitive content blocked: ${f}`));
  }

  // P1-5: Reject any unclassified/unknown fields not in the strict allowlist schema
  const allowlistFindings = findUnallowlistedBundleFields(parsed, true);
  if (allowlistFindings.length > 0) {
    errors.push(...allowlistFindings.map((f) => `Allowlist violation: ${f}`));
  }

  errors.push(...validatePayloadConsistency(payload));

  if (errors.length > 0) {
    return { ok: false, sha256: computedSha, errors };
  }

  return {
    ok: true,
    sha256: computedSha,
    errors: [],
    bundle: parsed as ClauseGateBundleV1,
  };
}
