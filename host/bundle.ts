import type {
  CaseId,
  ClauseGateBundleV1,
  ClauseGatePayload,
} from '../contracts/types.js';
import { jcsSha256Hex, parseStrictJson, sha256Hex } from './jcs.js';
import { assertCleanForPublication, scanForSensitiveContent } from './sanitizer.js';

export const MAX_BUNDLE_BYTES = 2 * 1024 * 1024;
export const MAX_BUNDLE_DEPTH = 20;
export const MAX_BUNDLE_EVENTS = 2_000;

const REQUIRED_CASE_IDS: readonly CaseId[] = ['A-auto', 'A-gated', 'B', 'C', 'D'];
const HEX64_RE = /^[0-9a-f]{64}$/;
const HEX40_RE = /^[0-9a-f]{40}$/;
const U64_DEC_RE = /^[0-9]+$/;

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

  assertCleanForPublication(payload);
  const internalErrors = validatePayloadConsistency(payload);
  if (internalErrors.length > 0) {
    throw new Error(`Bundle internal consistency failed: ${internalErrors.join('; ')}`);
  }

  const sha256 = jcsSha256Hex(payload);
  return {
    schema: 'clausegate.v1',
    payload,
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
    eventsBySeq.set(ev.seq, ev);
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
    for (const d of c.decisions ?? []) {
      if (d.candidateYaml !== null && d.candidateYamlSha256 !== null) {
        const candSha = sha256Hex(Buffer.from(d.candidateYaml, 'utf8'));
        if (candSha !== d.candidateYamlSha256) {
          errors.push(
            `Case ${caseId} decision ${d.chunkRef}: candidateYamlSha256 mismatch`,
          );
        }
      }
    }
    for (const seq of c.eventSeqs ?? []) {
      const ev = eventsBySeq.get(seq);
      if (!ev) {
        errors.push(`Case ${caseId}: references missing event seq ${seq}`);
      } else if (ev.sandboxRef !== c.sandboxRef) {
        errors.push(
          `Case ${caseId}: event seq ${seq} sandboxRef (${ev.sandboxRef}) != case sandboxRef (${c.sandboxRef})`,
        );
      }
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
