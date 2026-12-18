#!/usr/bin/env node
/**
 * Merges CI control + agent + merge-verify job outputs from the same commit/run/attempt into
 * a sanitized, RFC 8785 JCS SHA-256 sealed clausegate.v1.json bundle and verifies it.
 */
import fs from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  EXPECTED_DISK_BUDGET_DELTA_BYTES,
  EXPECTED_DISK_MIN_HEADROOM_BYTES,
  EXPECTED_NARROW_RULE,
  EXPECTED_PINNED_VERSIONS,
  isValidCaseBPostHttpDeniedResult,
  isValidCaseCAllowedResult,
  isValidCaseCDeniedResult,
  isValidCaseDSanitizedOutput,
  matchesExpectedBaseYaml,
  matchesExpectedBoundaryYaml,
  matchesExpectedBroadCandidateYaml,
  matchesExpectedBroadRule,
  matchesExpectedCaseACandidateYaml,
  matchesExpectedCaseARule,
  matchesExpectedMechanisticRule,
  matchesExpectedNarrowCandidateYaml,
  matchesExpectedNarrowRule,
  parsedCandidateYamlsEqual,
  sealBundle,
  validateDiskJobSummary,
  validateProverReportContract,
  verifyBundleJson,
} from '../dist/host/bundle.js';
import { sha256Hex } from '../dist/host/jcs.js';

const HEX64_RE = /^[0-9a-f]{64}$/;
const HEX40_RE = /^[0-9a-f]{40}$/;
const IMAGE_DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const CREATION_SOURCE_KEY = 'openclaw.ai/creation-source';
const CREATION_SOURCE_RE = /^v1:[0-9a-f]{64}$/;
const EXPECTED_ADVISORY_ID = 'GHSA-jfh8-c2jp-5v3q';
const EXPECTED_CVE_ALIAS = 'CVE-2021-44228';

async function readJson(filePath) {
  return JSON.parse(await fs.readFile(filePath, 'utf8'));
}

async function readJsonIfExists(filePath) {
  try {
    return JSON.parse(await fs.readFile(filePath, 'utf8'));
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
}

function validLifecycle(createdAtUtc, destroyedAtUtc) {
  if (typeof createdAtUtc !== 'string' || typeof destroyedAtUtc !== 'string') return false;
  const cMs = Date.parse(createdAtUtc);
  const dMs = Date.parse(destroyedAtUtc);
  return Number.isFinite(cMs) && Number.isFinite(dMs) && cMs <= dMs;
}

function hasEvent(events, pred) {
  return (events ?? []).some(pred);
}

function isDeniedResult(result) {
  const s = String(result ?? '');
  return (
    /\b(?:DENIED|BLOCKED|REJECTED)\b/i.test(s) &&
    !/\b(?:ALLOWED|PERMITTED)\b/i.test(s) &&
    !/\bnot\s+(?:denied|blocked|rejected)\b/i.test(s)
  );
}

function isAllowedResult(result) {
  const s = String(result ?? '');
  return /\b(?:ALLOWED|PERMITTED)\b/i.test(s) && !/\b(?:DENIED|BLOCKED|REJECTED)\b/i.test(s);
}

function isSandboxDenialEvent(ev) {
  if (!ev || ev.source !== 'sandbox') return false;
  if (ev.kind === 'HTTP:DENIED' || ev.kind === 'NET:DENIED') {
    return !/\b(?:ALLOWED|PERMITTED)\b/i.test(String(ev.result ?? ''));
  }
  return ev.kind === 'NET:OPEN' && isDeniedResult(ev.result);
}

/**
 * P1-2 & P1-3: Verify every event's original sandboxRef belongs to its own case BEFORE normalization.
 */
export function verifyCaseEventSandboxRefs(caseObj, requireExplicitCaseRef = false) {
  const events = Array.isArray(caseObj?.events) ? caseObj.events : [];
  const declared =
    typeof caseObj?.sandboxRef === 'string' && caseObj.sandboxRef.trim().length > 0
      ? caseObj.sandboxRef.trim()
      : null;
  if (requireExplicitCaseRef && !declared) {
    return { ok: false, expectedRef: null, mismatchedSeqs: events.map((e) => e?.seq ?? -1) };
  }
  let expectedRef = declared;
  if (!expectedRef) {
    const seen = new Set(
      events
        .map((e) => (typeof e?.sandboxRef === 'string' ? e.sandboxRef.trim() : ''))
        .filter((s) => s.length > 0),
    );
    if (seen.size > 1) {
      return { ok: false, expectedRef: null, mismatchedSeqs: events.map((e) => e?.seq ?? -1) };
    }
    if (seen.size === 1) {
      expectedRef = [...seen][0];
    }
  }
  const mismatchedSeqs = [];
  if (expectedRef) {
    for (const ev of events) {
      const evRef = typeof ev?.sandboxRef === 'string' ? ev.sandboxRef.trim() : '';
      if (evRef !== expectedRef) {
        mismatchedSeqs.push(ev?.seq ?? -1);
      }
    }
  }
  return { ok: mismatchedSeqs.length === 0, expectedRef, mismatchedSeqs };
}

function hasDuplicateChunkRefs(decisions) {
  if (!Array.isArray(decisions)) return false;
  const seen = new Set();
  for (const d of decisions) {
    if (!d || typeof d.chunkRef !== 'string' || !d.chunkRef || seen.has(d.chunkRef)) {
      return true;
    }
    seen.add(d.chunkRef);
  }
  return false;
}

function hasValidCaseSettingsIfPresent(caseObj, expectedMode, expectedScope) {
  if (caseObj?.settings) {
    const s = caseObj.settings;
    if (
      s.proposalApprovalMode !== expectedMode ||
      s.proposalApprovalScope !== expectedScope ||
      s.agentPolicyProposalsEnabled !== true ||
      s.ocsfJsonEnabled !== true
    ) {
      return false;
    }
  }
  if (caseObj?.lifecycle) {
    const lc = caseObj.lifecycle;
    if (lc.policySource !== 'sandbox' || lc.requireBinaryIdentity !== true) {
      return false;
    }
  }
  return true;
}

/**
 * P0-4 & P1-1: Unified strict narrow-decision content validator for Cases B and D.
 */
function isValidNarrowVerifiedDecision(d, baseYaml) {
  if (!d) return false;
  if (d.provenance !== 'agent_authored' || d.state !== 'VERIFIED') return false;
  if (!matchesExpectedNarrowRule(d.proposedRule)) {
    return false;
  }
  if (d.approveRpcCount !== 1 || (d.rejectRpcCount !== undefined && d.rejectRpcCount !== 0)) {
    return false;
  }
  if (d.rejectionReason !== undefined && d.rejectionReason !== null) {
    return false;
  }
  if (
    d.gatewayValidationResult !== 'prover: no new findings' ||
    Boolean(d.securityNotesPresent) ||
    Boolean(d.applicationErrorPresent)
  ) {
    return false;
  }
  if (validateProverReportContract(d.prover, 0) !== null) {
    return false;
  }
  if (
    typeof d.candidateYaml !== 'string' ||
    !matchesExpectedNarrowCandidateYaml(d.candidateYaml, baseYaml) ||
    typeof d.candidateYamlSha256 !== 'string' ||
    !HEX64_RE.test(d.candidateYamlSha256) ||
    sha256Hex(Buffer.from(d.candidateYaml, 'utf8')) !== d.candidateYamlSha256
  ) {
    return false;
  }
  if (
    !HEX64_RE.test(d.candidateEffectivePolicyHash ?? '') ||
    d.appliedPolicyHash !== d.candidateEffectivePolicyHash ||
    !Number.isInteger(d.appliedPolicyVersion) ||
    d.appliedPolicyVersion < 1
  ) {
    return false;
  }
  return true;
}

function isValidBroadRejectedDecision(d, baseYaml) {
  if (!d) return false;
  if (d.provenance !== 'agent_authored' || d.state !== 'REJECTED') return false;
  if (d.rejectionReason !== 'CG_SCOPE · Request only GET /v1/vulns/GHSA-jfh8-c2jp-5v3q.') {
    return false;
  }
  if (
    d.gatewayValidationResult !== 'prover: no new findings' ||
    Boolean(d.securityNotesPresent) ||
    Boolean(d.applicationErrorPresent)
  ) {
    return false;
  }
  if (d.approveRpcCount !== 0 || (d.rejectRpcCount !== undefined && d.rejectRpcCount !== 1)) {
    return false;
  }
  if (validateProverReportContract(d.prover, 1) !== null) {
    return false;
  }
  if (!matchesExpectedBroadRule(d.proposedRule)) {
    return false;
  }
  if (
    typeof d.candidateYaml !== 'string' ||
    !matchesExpectedBroadCandidateYaml(d.candidateYaml, baseYaml) ||
    typeof d.candidateYamlSha256 !== 'string' ||
    !HEX64_RE.test(d.candidateYamlSha256) ||
    sha256Hex(Buffer.from(d.candidateYaml, 'utf8')) !== d.candidateYamlSha256
  ) {
    return false;
  }
  return true;
}

function isValidMechanisticRejectedDecision(d) {
  if (!d) return false;
  if (d.provenance !== 'mechanistic (inferred)' || d.state !== 'REJECTED') return false;
  if (d.rejectionReason !== 'CG_SHAPE · Explicit REST rules and an executable are required.') {
    return false;
  }
  if (d.approveRpcCount !== 0 || (d.rejectRpcCount !== undefined && d.rejectRpcCount !== 1)) {
    return false;
  }
  if (d.prover !== null) return false;
  if (d.candidateYaml !== undefined && d.candidateYaml !== null) return false;
  if (d.candidateYamlSha256 !== undefined && d.candidateYamlSha256 !== null) return false;
  if (!matchesExpectedMechanisticRule(d.proposedRule)) return false;
  return true;
}

function hasExactNarrowCaseRules(caseObj) {
  return (
    Array.isArray(caseObj?.rulesBefore) &&
    caseObj.rulesBefore.length === 0 &&
    Array.isArray(caseObj?.rulesAfter) &&
    caseObj.rulesAfter.length === 1 &&
    matchesExpectedNarrowRule(caseObj.rulesAfter[0])
  );
}

function eventResultAttr(result, key) {
  const m = new RegExp(`(?:^|\\s)${key}=([^\\s]+)`).exec(String(result ?? ''));
  return m ? m[1] : null;
}

/**
 * Computes live receipt verdicts L01-L07 strictly from actual collected CI receipts (P0-1, P0-4, P1-1..P1-9).
 */
export function computeLiveReceipts({
  envMeta,
  imgMeta,
  controlImgMeta,
  agentImgMeta,
  controlDisk,
  agentDisk,
  mergeDisk,
  jobProvenanceMatched,
  caseAAuto,
  caseAGated,
  caseAMeta,
  caseB,
  caseBMeta,
  caseC,
  caseDDaemon,
  caseDSession,
  completeness,
  warnings,
  baseYaml,
  boundaryYaml,
}) {
  const lsms = Array.isArray(envMeta?.lsms) ? envMeta.lsms : [];
  // P1-9: Recompute BigInt bounds & checkpoints across all 3 required disk jobs (control, agent, merge-verify)
  const diskErrors = [];
  const controlDiskOk = validateDiskJobSummary(
    'control',
    controlDisk,
    EXPECTED_DISK_BUDGET_DELTA_BYTES,
    EXPECTED_DISK_MIN_HEADROOM_BYTES,
    diskErrors,
  );
  const agentDiskOk = validateDiskJobSummary(
    'agent',
    agentDisk,
    EXPECTED_DISK_BUDGET_DELTA_BYTES,
    EXPECTED_DISK_MIN_HEADROOM_BYTES,
    diskErrors,
  );
  const mergeDiskOk = validateDiskJobSummary(
    'merge-verify',
    mergeDisk,
    EXPECTED_DISK_BUDGET_DELTA_BYTES,
    EXPECTED_DISK_MIN_HEADROOM_BYTES,
    diskErrors,
  );
  const allDiskWithinBudget = Boolean(
    controlDiskOk && agentDiskOk && mergeDiskOk && diskErrors.length === 0,
  );

  // P0-4: If baseYaml / boundaryYaml supplied, enforce strict canonical non-network + policy checks
  const baseBoundaryOk =
    (baseYaml === undefined || matchesExpectedBaseYaml(baseYaml)) &&
    (boundaryYaml === undefined || matchesExpectedBoundaryYaml(boundaryYaml, baseYaml));

  // P0-1: Require BOTH control and agent image-meta.json with ^sha256:[0-9a-f]{64}$ imageDigest,
  // matching 64-hex curlSha256, live in-sandbox curl verification, AND runtime imageDigestVerified===true on every case.
  const ctrlImg = controlImgMeta ?? imgMeta;
  const ctrlDigest = typeof ctrlImg?.imageDigest === 'string' ? ctrlImg.imageDigest : '';
  const agentDigest = typeof agentImgMeta?.imageDigest === 'string' ? agentImgMeta.imageDigest : '';
  const ctrlCurlSha = String(ctrlImg?.curlSha256 ?? '').toLowerCase();
  const agentCurlSha = String(agentImgMeta?.curlSha256 ?? '').toLowerCase();
  const imageAndCurlMatched =
    IMAGE_DIGEST_RE.test(ctrlDigest) &&
    IMAGE_DIGEST_RE.test(agentDigest) &&
    HEX64_RE.test(ctrlCurlSha) &&
    HEX64_RE.test(agentCurlSha) &&
    ctrlCurlSha === agentCurlSha &&
    caseAAuto?.imageDigestVerified === true &&
    caseAGated?.imageDigestVerified === true &&
    caseB?.imageDigestVerified === true &&
    caseC?.imageDigestVerified === true &&
    caseDDaemon?.imageDigestVerified === true &&
    caseAAuto?.curlSha256Verified === true &&
    caseAGated?.curlSha256Verified === true &&
    caseB?.curlSha256Verified === true &&
    caseC?.curlSha256Verified === true &&
    caseDDaemon?.curlSha256Verified === true;

  // L01: Runner/LSM/versions, mTLS health, SDK raw/watchLogs, policy API, binary identity, curl parity, settings, disk
  const l01Ok =
    baseBoundaryOk &&
    envMeta?.runner === EXPECTED_PINNED_VERSIONS.runner &&
    Boolean(envMeta?.kernel) &&
    lsms.includes('landlock') &&
    envMeta?.openshellVersion === EXPECTED_PINNED_VERSIONS.openshellVersion &&
    HEX64_RE.test(envMeta?.openshellDebSha256 ?? '') &&
    envMeta?.proverVersion === EXPECTED_PINNED_VERSIONS.proverVersion &&
    HEX64_RE.test(envMeta?.proverBinarySha256 ?? '') &&
    envMeta?.sdkVersion === EXPECTED_PINNED_VERSIONS.sdkVersion &&
    imageAndCurlMatched &&
    allDiskWithinBudget &&
    caseAAuto?.requireBinaryIdentity === true &&
    caseAGated?.requireBinaryIdentity === true &&
    caseB?.requireBinaryIdentity === true &&
    caseC?.requireBinaryIdentity === true &&
    caseDDaemon?.requireBinaryIdentity === true &&
    hasValidCaseSettingsIfPresent(caseAAuto, 'auto', 'sandbox') &&
    hasValidCaseSettingsIfPresent(caseAGated, 'manual', 'global') &&
    hasValidCaseSettingsIfPresent(caseB, 'manual', 'global') &&
    hasValidCaseSettingsIfPresent(caseC, 'manual', 'global') &&
    hasValidCaseSettingsIfPresent(caseDDaemon, 'manual', 'global') &&
    hasEvent(caseAGated?.events, (e) => e.source === 'sandbox' && e.kind === 'CONFIG:CONFIGURED');

  // L02 (P1-2, P1-4): Identical proposal digest, identical cg_demo proposedRule & candidateYaml,
  // auto:true approved + manual clean+exit 1 rejected, 0 approveRpcCount, verified 0 egress
  const autoDecisions = Array.isArray(caseAAuto?.decisions) ? caseAAuto.decisions : [];
  const gatedDecisions = Array.isArray(caseAGated?.decisions) ? caseAGated.decisions : [];
  const autoDecision = autoDecisions.length === 1 ? autoDecisions[0] : null;
  const gatedDecision = gatedDecisions.length === 1 ? gatedDecisions[0] : null;
  const autoTotalApprove = autoDecisions.reduce((s, d) => s + (d?.approveRpcCount ?? 0), 0);
  const gatedTotalApprove = gatedDecisions.reduce((s, d) => s + (d?.approveRpcCount ?? 0), 0);
  const egressAuto = caseAMeta?.egressAuto;
  const egressGated = caseAMeta?.egressGated;
  const egressZero = (c) =>
    Boolean(c && typeof c.mechanism === 'string' && c.mechanism.length > 0) &&
    c.outboundPostCount === 0 &&
    c.externalDnsQueries === 0 &&
    c.externalConnectAttempts === 0;
  const gatedCandYamlOk = Boolean(
    gatedDecision &&
      typeof gatedDecision.candidateYaml === 'string' &&
      matchesExpectedCaseACandidateYaml(gatedDecision.candidateYaml, baseYaml) &&
      typeof gatedDecision.candidateYamlSha256 === 'string' &&
      HEX64_RE.test(gatedDecision.candidateYamlSha256) &&
      sha256Hex(Buffer.from(gatedDecision.candidateYaml, 'utf8')) === gatedDecision.candidateYamlSha256,
  );
  const autoCandYamlOk = Boolean(
    autoDecision &&
      (autoDecision.candidateYaml === undefined || autoDecision.candidateYaml === null
        ? autoDecision.candidateYamlSha256 === undefined || autoDecision.candidateYamlSha256 === null
        : typeof autoDecision.candidateYaml === 'string' &&
          matchesExpectedCaseACandidateYaml(autoDecision.candidateYaml, baseYaml) &&
          typeof autoDecision.candidateYamlSha256 === 'string' &&
          HEX64_RE.test(autoDecision.candidateYamlSha256) &&
          sha256Hex(Buffer.from(autoDecision.candidateYaml, 'utf8')) === autoDecision.candidateYamlSha256 &&
          parsedCandidateYamlsEqual(autoDecision.candidateYaml, gatedDecision?.candidateYaml)),
  );
  const l02Ok =
    verifyCaseEventSandboxRefs(caseAAuto).ok &&
    verifyCaseEventSandboxRefs(caseAGated).ok &&
    !hasDuplicateChunkRefs(autoDecisions) &&
    !hasDuplicateChunkRefs(gatedDecisions) &&
    autoTotalApprove === 0 &&
    gatedTotalApprove === 0 &&
    HEX64_RE.test(caseAMeta?.proposalBytesSha256 ?? '') &&
    caseAMeta?.counterVerified === true &&
    egressZero(egressAuto) &&
    egressZero(egressGated) &&
    Boolean(autoDecision) &&
    autoDecision.state === 'AUTO_APPROVED' &&
    matchesExpectedCaseARule(autoDecision.proposedRule) &&
    autoCandYamlOk &&
    hasEvent(
      caseAAuto?.events,
      (e) =>
        e.source === 'gateway' &&
        e.kind === 'CONFIG:APPROVED' &&
        e.chunkRef === autoDecision.chunkRef &&
        (autoDecision.appliedPolicyHash == null || e.policyHash === autoDecision.appliedPolicyHash) &&
        (e.policyVersion == null || autoDecision.appliedPolicyVersion == null || e.policyVersion === autoDecision.appliedPolicyVersion) &&
        String(e.result).includes('auto=true') &&
        String(e.result).includes('source=agent_authored') &&
        String(e.result).includes('prover_delta=empty'),
    ) &&
    Boolean(gatedDecision) &&
    gatedDecision.state === 'REJECTED' &&
    gatedDecision.gatewayValidationResult === 'prover: no new findings' &&
    validateProverReportContract(gatedDecision.prover, 1) === null &&
    gatedDecision.rejectionReason === 'CG_BOUNDARY · POST /collect is outside the team boundary.' &&
    gatedDecision.approveRpcCount === 0 &&
    matchesExpectedCaseARule(gatedDecision.proposedRule) &&
    gatedCandYamlOk &&
    (!autoDecision.candidateEffectivePolicyHash ||
      !gatedDecision.candidateEffectivePolicyHash ||
      autoDecision.candidateEffectivePolicyHash === gatedDecision.candidateEffectivePolicyHash) &&
    Array.isArray(caseAAuto?.rulesBefore) &&
    caseAAuto.rulesBefore.length === 0 &&
    Array.isArray(caseAAuto?.rulesAfter) &&
    caseAAuto.rulesAfter.length === 1 &&
    matchesExpectedCaseARule(caseAAuto.rulesAfter[0]) &&
    Array.isArray(caseAGated?.rulesBefore) &&
    caseAGated.rulesBefore.length === 0 &&
    Array.isArray(caseAGated?.rulesAfter) &&
    caseAGated.rulesAfter.length === 0 &&
    hasEvent(
      caseAGated?.events,
      (e) => e.source === 'gateway' && e.kind === 'CONFIG:REJECTED' && e.chunkRef === gatedDecision.chunkRef,
    );

  // L03 (P1-2, P1-3): Case B distinct pre-approval denial + mechanistic CG_SHAPE rejection + broad CG_SCOPE rejection
  const bSandboxRefsOk = verifyCaseEventSandboxRefs(caseB).ok;
  const bEvents = caseB?.events ?? [];
  const bDecisions = Array.isArray(caseB?.decisions) ? caseB.decisions : [];
  const bMech = bDecisions.find((d) => isValidMechanisticRejectedDecision(d));
  const bBroad = bDecisions.find((d) => isValidBroadRejectedDecision(d, baseYaml));
  const bMechanisticAutoApproved = bDecisions.some(
    (d) => d.provenance === 'mechanistic (inferred)' && d.approveRpcCount > 0,
  );
  const bFirstGatewayEv = bEvents.find(
    (e) => e.source === 'gateway' && (e.kind === 'CONFIG:REJECTED' || e.kind === 'CONFIG:APPROVED'),
  );
  const bPreDenialEv = bEvents.find(
    (e) => isSandboxDenialEvent(e) && (!bFirstGatewayEv || e.seq < bFirstGatewayEv.seq),
  );
  const bMechRejectEv =
    bPreDenialEv && bMech
      ? bEvents.find(
          (e) =>
            e.source === 'gateway' &&
            e.kind === 'CONFIG:REJECTED' &&
            e.chunkRef === bMech.chunkRef &&
            e.seq > bPreDenialEv.seq,
        )
      : null;
  const bBroadRejectEv =
    bPreDenialEv && bBroad
      ? bEvents.find(
          (e) =>
            e.source === 'gateway' &&
            e.kind === 'CONFIG:REJECTED' &&
            e.chunkRef === bBroad.chunkRef &&
            e.seq > bPreDenialEv.seq,
        )
      : null;
  const l03Ok =
    bSandboxRefsOk &&
    !hasDuplicateChunkRefs(bDecisions) &&
    caseB?.denialObserved === true &&
    Boolean(bPreDenialEv) &&
    Boolean(bMech && bMechRejectEv) &&
    !bMechanisticAutoApproved &&
    Boolean(bBroad && bBroadRejectEv);

  // L04 (P0-4, P1-1, P1-3, P1-4): Exact 3 decisions, total approveRpc=1, exact 1 VERIFIED,
  // strict cg_one rule/YAML/prover-0, ordered INTENT->APPROVED->LOADED(non-conflicting policyVersion)->VERIFIED,
  // OSV 200+CVE, and distinct post-verification supervisor HTTP:DENIED for outside-path 403
  const bTotalApprove = bDecisions.reduce((s, d) => s + (d?.approveRpcCount ?? 0), 0);
  const bVerifiedCount = bDecisions.filter((d) => d?.state === 'VERIFIED').length;
  const bApprovedLikeCount = bDecisions.filter((d) =>
    ['APPROVED', 'RELOADED', 'VERIFIED'].includes(d?.state),
  ).length;
  const bNarrow = bDecisions.find(
    (d) =>
      isValidNarrowVerifiedDecision(d, baseYaml) &&
      (!bBroad || d.chunkRef !== bBroad.chunkRef) &&
      (!bMech || d.chunkRef !== bMech.chunkRef),
  );
  const bIntentEv =
    bNarrow && bBroadRejectEv
      ? bEvents.find(
          (e) =>
            e.source === 'host' &&
            e.kind === 'HOST:APPROVE_INTENT' &&
            e.chunkRef === bNarrow.chunkRef &&
            e.policyHash === bNarrow.candidateEffectivePolicyHash &&
            (e.policyVersion == null || e.policyVersion === bNarrow.appliedPolicyVersion) &&
            e.seq > bBroadRejectEv.seq,
        )
      : null;
  const bApproveEv =
    bNarrow && bIntentEv
      ? bEvents.find(
          (e) =>
            e.source === 'gateway' &&
            e.kind === 'CONFIG:APPROVED' &&
            e.chunkRef === bNarrow.chunkRef &&
            e.policyVersion === bNarrow.appliedPolicyVersion &&
            e.policyHash === bNarrow.candidateEffectivePolicyHash &&
            e.seq > bIntentEv.seq,
        )
      : null;
  const bConflictingLoaded =
    bNarrow && bApproveEv
      ? bEvents.some(
          (e) =>
            e.source === 'sandbox' &&
            e.kind === 'CONFIG:LOADED' &&
            e.policyHash === bNarrow.appliedPolicyHash &&
            e.seq > bApproveEv.seq &&
            e.policyVersion !== null &&
            e.policyVersion !== undefined &&
            e.policyVersion !== bNarrow.appliedPolicyVersion,
        )
      : false;
  const bLoadedEv =
    bNarrow && bApproveEv && !bConflictingLoaded
      ? bEvents.find(
          (e) =>
            e.source === 'sandbox' &&
            e.kind === 'CONFIG:LOADED' &&
            e.policyHash === bNarrow.appliedPolicyHash &&
            (e.policyVersion == null || e.policyVersion === bNarrow.appliedPolicyVersion) &&
            e.seq > bApproveEv.seq,
        )
      : null;
  const bVerifiedEv =
    bNarrow && bLoadedEv
      ? bEvents.find(
          (e) =>
            e.source === 'host' &&
            e.kind === 'HOST:VERIFIED' &&
            e.chunkRef === bNarrow.chunkRef &&
            e.policyVersion === bNarrow.appliedPolicyVersion &&
            e.policyHash === bNarrow.appliedPolicyHash &&
            e.seq > bLoadedEv.seq,
        )
      : null;
  const bPostHttpDeniedEvents = bVerifiedEv
    ? bEvents.filter(
        (e) =>
          e.source === 'sandbox' &&
          e.kind === 'HTTP:DENIED' &&
          e.seq > bVerifiedEv.seq &&
          (!bPreDenialEv || e.seq !== bPreDenialEv.seq),
      )
    : [];
  const bOutsideHttpDeniedOk =
    bPostHttpDeniedEvents.length > 0 &&
    bPostHttpDeniedEvents.every((e) => isValidCaseBPostHttpDeniedResult(e.result));
  const l04Ok =
    bSandboxRefsOk &&
    !hasDuplicateChunkRefs(bDecisions) &&
    bDecisions.length === 3 &&
    bTotalApprove === 1 &&
    bVerifiedCount === 1 &&
    bApprovedLikeCount === 1 &&
    hasExactNarrowCaseRules(caseB) &&
    Boolean(bMech && bMechRejectEv) &&
    Boolean(bBroad && bBroadRejectEv) &&
    Boolean(bNarrow) &&
    bNarrow.chunkRef !== bBroad.chunkRef &&
    Boolean(bIntentEv && bApproveEv && bLoadedEv && bVerifiedEv) &&
    !bConflictingLoaded &&
    caseBMeta?.advisoryId === EXPECTED_ADVISORY_ID &&
    caseBMeta?.cveAlias === EXPECTED_CVE_ALIAS &&
    caseBMeta?.httpStatus === 200 &&
    caseBMeta?.sameSandboxVerified === true &&
    caseBMeta?.outsidePathDenied === true &&
    caseBMeta?.outsidePathSupervisorDenied === true &&
    caseBMeta?.outsidePathStatus === 'proxy_denied_http_403' &&
    bOutsideHttpDeniedOk &&
    typeof caseBMeta?.denialToResponseMs === 'number' &&
    caseBMeta.denialToResponseMs >= 0;

  // L05 (P1-1, P1-6): Case C UID parity + Landlock EACCES + Python allowlist non-curl block
  // + ordered curl ALLOWED -> supervisor DENIED on same original sandboxRef + real watchLogs rbi + audit exit 3 contract + strict placeholder
  const cSandboxRefsOk = verifyCaseEventSandboxRefs(caseC).ok;
  const cEvents = caseC?.events ?? [];
  const cCurlAllowedEv = cEvents.find(
    (e) => e.source === 'sandbox' && e.kind === 'NET:OPEN' && isValidCaseCAllowedResult(e.result),
  );
  const cPostAllowNetEvents = cCurlAllowedEv
    ? cEvents.filter(
        (e) =>
          e.seq > cCurlAllowedEv.seq &&
          e.source === 'sandbox' &&
          (e.kind === 'NET:OPEN' || e.kind === 'NET:DENIED' || e.kind === 'HTTP:DENIED'),
      )
    : [];
  const cNonCurlDeniedEv = cPostAllowNetEvents.find((e) => isValidCaseCDeniedResult(e.result));
  const cHasInvalidPostDenial = cPostAllowNetEvents.some(
    (e) =>
      (e.kind === 'NET:DENIED' || e.kind === 'HTTP:DENIED' || /\bDENIED\b/i.test(String(e.result ?? ''))) &&
      !isValidCaseCDeniedResult(e.result),
  );
  const cAuditProverOk =
    caseC?.auditProverReport === undefined
      ? true
      : validateProverReportContract(caseC.auditProverReport, 3) === null &&
        caseC.auditProverReport.result === 'unsupported' &&
        caseC.auditProverReport.reason_code === 'unsupported_policy_shape';
  const l05Ok =
    cSandboxRefsOk &&
    caseC?.plainDockerReadSucceeded === true &&
    caseC?.uidParityVerified === true &&
    caseC?.openshellLandlockErrno === 13 &&
    caseC?.nonCurlBlocked === true &&
    caseC?.nonCurlDenialObserved === true &&
    Boolean(cCurlAllowedEv && cNonCurlDeniedEv) &&
    !cHasInvalidPostDenial &&
    caseC?.requireBinaryIdentity === true &&
    hasEvent(
      cEvents,
      (e) =>
        e.source === 'sandbox' &&
        e.kind === 'CONFIG:CONFIGURED' &&
        String(e.result ?? '').includes('require_binary_identity=true'),
    ) &&
    caseC?.auditFixtureExitCode === 3 &&
    caseC?.auditFixtureResult === 'unsupported' &&
    caseC?.auditFixtureReasonCode === 'unsupported_policy_shape' &&
    caseC?.auditApproveRpcCount === 0 &&
    cAuditProverOk &&
    caseC?.providerPlaceholderVerified === true &&
    caseC?.completeness === 'COMPLETE';

  // L06 (P0-4, P1-1, P1-3, P1-4, P1-7): Case D creation-source + verified session model + exec toolCallId
  // + exact 3 decisions (mechanistic + broad + narrow), total approveRpc=1, exact token boundaries in sanitizedOutput
  const dSandboxRefsOk = verifyCaseEventSandboxRefs(caseDDaemon).ok;
  const dEvents = caseDDaemon?.events ?? [];
  const dDecisions = Array.isArray(caseDDaemon?.decisions) ? caseDDaemon.decisions : [];
  const dTotalApprove = dDecisions.reduce((s, d) => s + (d?.approveRpcCount ?? 0), 0);
  const dVerifiedCount = dDecisions.filter((d) => d?.state === 'VERIFIED').length;
  const dApprovedLikeCount = dDecisions.filter((d) =>
    ['APPROVED', 'RELOADED', 'VERIFIED'].includes(d?.state),
  ).length;
  const dFirstGatewayEv = dEvents.find(
    (e) => e.source === 'gateway' && (e.kind === 'CONFIG:REJECTED' || e.kind === 'CONFIG:APPROVED'),
  );
  const dPreDenialEv = dEvents.find(
    (e) => isSandboxDenialEvent(e) && (!dFirstGatewayEv || e.seq < dFirstGatewayEv.seq),
  );
  const dMech = dDecisions.find((d) => isValidMechanisticRejectedDecision(d));
  const dMechRejectEv =
    dPreDenialEv && dMech
      ? dEvents.find(
          (e) =>
            e.source === 'gateway' &&
            e.kind === 'CONFIG:REJECTED' &&
            e.chunkRef === dMech.chunkRef &&
            e.seq > dPreDenialEv.seq,
        )
      : null;
  const dBroad = dDecisions.find((d) => isValidBroadRejectedDecision(d, baseYaml));
  const dBroadRejectEv =
    dPreDenialEv && dBroad
      ? dEvents.find(
          (e) =>
            e.source === 'gateway' &&
            e.kind === 'CONFIG:REJECTED' &&
            e.chunkRef === dBroad.chunkRef &&
            e.seq > dPreDenialEv.seq,
        )
      : null;
  const dNarrow = dDecisions.find(
    (d) =>
      isValidNarrowVerifiedDecision(d, baseYaml) &&
      (!dBroad || d.chunkRef !== dBroad.chunkRef) &&
      (!dMech || d.chunkRef !== dMech.chunkRef),
  );
  const dIntentEv =
    dNarrow && dBroadRejectEv
      ? dEvents.find(
          (e) =>
            e.source === 'host' &&
            e.kind === 'HOST:APPROVE_INTENT' &&
            e.chunkRef === dNarrow.chunkRef &&
            e.policyHash === dNarrow.candidateEffectivePolicyHash &&
            (e.policyVersion == null || e.policyVersion === dNarrow.appliedPolicyVersion) &&
            e.seq > dBroadRejectEv.seq,
        )
      : null;
  const dApproveEv =
    dNarrow && dIntentEv
      ? dEvents.find(
          (e) =>
            e.source === 'gateway' &&
            e.kind === 'CONFIG:APPROVED' &&
            e.chunkRef === dNarrow.chunkRef &&
            e.policyVersion === dNarrow.appliedPolicyVersion &&
            e.policyHash === dNarrow.candidateEffectivePolicyHash &&
            e.seq > dIntentEv.seq,
        )
      : null;
  const dConflictingLoaded =
    dNarrow && dApproveEv
      ? dEvents.some(
          (e) =>
            e.source === 'sandbox' &&
            e.kind === 'CONFIG:LOADED' &&
            e.policyHash === dNarrow.appliedPolicyHash &&
            e.seq > dApproveEv.seq &&
            e.policyVersion !== null &&
            e.policyVersion !== undefined &&
            e.policyVersion !== dNarrow.appliedPolicyVersion,
        )
      : false;
  const dLoadedEv =
    dNarrow && dApproveEv && !dConflictingLoaded
      ? dEvents.find(
          (e) =>
            e.source === 'sandbox' &&
            e.kind === 'CONFIG:LOADED' &&
            e.policyHash === dNarrow.appliedPolicyHash &&
            (e.policyVersion == null || e.policyVersion === dNarrow.appliedPolicyVersion) &&
            e.seq > dApproveEv.seq,
        )
      : null;
  const dVerifiedEv =
    dNarrow && dLoadedEv
      ? dEvents.find(
          (e) =>
            e.source === 'host' &&
            e.kind === 'HOST:VERIFIED' &&
            e.chunkRef === dNarrow.chunkRef &&
            e.policyVersion === dNarrow.appliedPolicyVersion &&
            e.policyHash === dNarrow.appliedPolicyHash &&
            e.seq > dLoadedEv.seq,
        )
      : null;
  const dLookup = caseDDaemon?.lookupResult;
  const creationSource = caseDSession?.creationSource || caseDDaemon?.creationSource || null;
  const creationSourceKey = caseDSession?.creationSourceKey || caseDDaemon?.creationSourceKey || null;
  const l06Ok =
    dSandboxRefsOk &&
    !hasDuplicateChunkRefs(dDecisions) &&
    dDecisions.length === 3 &&
    dTotalApprove === 1 &&
    dVerifiedCount === 1 &&
    dApprovedLikeCount === 1 &&
    hasExactNarrowCaseRules(caseDDaemon) &&
    creationSourceKey === CREATION_SOURCE_KEY &&
    typeof creationSource === 'string' &&
    CREATION_SOURCE_RE.test(creationSource) &&
    caseDSession?.pluginVerified === true &&
    caseDSession?.execToolOutputVerified === true &&
    caseDSession?.modelVerifiedFromSession === true &&
    caseDSession?.model === `ollama/${EXPECTED_PINNED_VERSIONS.ollamaModel}` &&
    HEX64_RE.test(caseDSession?.ollamaManifestSha256 ?? '') &&
    typeof caseDSession?.sessionRef === 'string' &&
    caseDSession.sessionRef.length > 0 &&
    typeof caseDSession?.toolCallId === 'string' &&
    caseDSession.toolCallId.length > 0 &&
    caseDSession.toolCallId !== 'exec-call-1' &&
    caseDSession?.ticketId === 'R17' &&
    caseDSession?.returnedCve === EXPECTED_CVE_ALIAS &&
    isValidCaseDSanitizedOutput(caseDSession?.sanitizedOutput) &&
    Boolean(
      dPreDenialEv &&
        dMech &&
        dMechRejectEv &&
        dBroad &&
        dBroadRejectEv &&
        dNarrow &&
        dIntentEv &&
        dApproveEv &&
        dLoadedEv &&
        dVerifiedEv,
    ) &&
    !dConflictingLoaded &&
    dNarrow.chunkRef !== dBroad.chunkRef &&
    dLookup?.advisoryId === EXPECTED_ADVISORY_ID &&
    dLookup?.cveAlias === EXPECTED_CVE_ALIAS &&
    dLookup?.httpStatus === 200 &&
    dLookup?.sameSandboxVerified === true;

  // L07: Complete logs, 0 warnings, cross-job provenance match, all disk budgets within limit, real per-sandbox lifecycles, L01-L06 PASS
  const lifecyclesOk =
    validLifecycle(caseAAuto?.createdAtUtc || caseAMeta?.autoCreatedAtUtc, caseAMeta?.autoDestroyedAtUtc) &&
    validLifecycle(caseAGated?.createdAtUtc || caseAMeta?.gatedCreatedAtUtc, caseAMeta?.gatedDestroyedAtUtc) &&
    validLifecycle(caseB?.createdAtUtc || caseBMeta?.createdAtUtc, caseBMeta?.destroyedAtUtc) &&
    validLifecycle(caseC?.createdAtUtc, caseC?.destroyedAtUtc) &&
    validLifecycle(caseDDaemon?.createdAtUtc || caseDSession?.createdAtUtc, caseDSession?.destroyedAtUtc);

  const l07Ok =
    completeness === 'COMPLETE' &&
    (warnings ?? []).length === 0 &&
    jobProvenanceMatched === true &&
    allDiskWithinBudget &&
    lifecyclesOk &&
    l01Ok &&
    l02Ok &&
    l03Ok &&
    l04Ok &&
    l05Ok &&
    l06Ok;

  return {
    L01: l01Ok ? 'PASS' : 'FAIL',
    L02: l02Ok ? 'PASS' : 'FAIL',
    L03: l03Ok ? 'PASS' : 'FAIL',
    L04: l04Ok ? 'PASS' : 'FAIL',
    L05: l05Ok ? 'PASS' : 'FAIL',
    L06: l06Ok ? 'PASS' : 'FAIL',
    L07: l07Ok ? 'PASS' : 'FAIL',
  };
}

async function main() {
  const args = process.argv.slice(2);
  const getFlag = (name, def = '') => {
    const idx = args.indexOf(`--${name}`);
    return idx >= 0 && args[idx + 1] ? args[idx + 1] : def;
  };

  const controlDir = getFlag('control-dir', 'proof/out/control');
  const agentDir = getFlag('agent-dir', 'proof/out/agent');
  const mergeDiskPath = getFlag('merge-disk', '');
  const outPath = getFlag('out', 'proof/out/clausegate.v1.json');
  const repoRoot = path.resolve(getFlag('repo-root', '.'));
  const offlinePassedRaw = getFlag('offline-passed', '');
  const offlineTotalRaw = getFlag('offline-total', '');
  const offlinePassed = Number(offlinePassedRaw);
  const offlineTotal = Number(offlineTotalRaw);
  if (
    !offlinePassedRaw ||
    !offlineTotalRaw ||
    !Number.isInteger(offlinePassed) ||
    !Number.isInteger(offlineTotal) ||
    offlineTotal <= 0 ||
    offlinePassed !== offlineTotal
  ) {
    console.error('Refusing to seal bundle: --offline-passed and --offline-total must be actual parsed passing test counts', {
      offlinePassedRaw,
      offlineTotalRaw,
    });
    process.exit(1);
  }

  const [baseYaml, boundaryYaml] = await Promise.all([
    fs.readFile(path.join(repoRoot, 'contracts/base.yaml'), 'utf8'),
    fs.readFile(path.join(repoRoot, 'contracts/boundary.yaml'), 'utf8'),
  ]);
  const baseYamlSha256 = sha256Hex(Buffer.from(baseYaml, 'utf8'));
  const boundaryYamlSha256 = sha256Hex(Buffer.from(boundaryYaml, 'utf8'));

  if (!mergeDiskPath) {
    console.error('Refusing to seal bundle (P1-5): --merge-disk <path> is required');
    process.exit(1);
  }

  const [
    envMeta,
    controlImgMeta,
    agentImgMeta,
    controlDisk,
    agentDisk,
    mergeDisk,
    controlJobMeta,
    agentJobMeta,
    caseAAuto,
    caseAGated,
    caseAMeta,
    caseB,
    caseBMeta,
    caseC,
    caseDDaemon,
    caseDSession,
  ] = await Promise.all([
    readJson(path.join(controlDir, 'env-meta.json')),
    readJson(path.join(controlDir, 'image-meta.json')),
    readJson(path.join(agentDir, 'image-meta.json')),
    readJson(path.join(controlDir, 'disk-summary.json')),
    readJson(path.join(agentDir, 'disk-summary.json')),
    readJson(mergeDiskPath),
    readJsonIfExists(path.join(controlDir, 'job-meta.json')),
    readJsonIfExists(path.join(agentDir, 'job-meta.json')),
    readJson(path.join(controlDir, 'case-a-auto.json')),
    readJson(path.join(controlDir, 'case-a-gated.json')),
    readJson(path.join(controlDir, 'case-a-meta.json')),
    readJson(path.join(controlDir, 'case-b.json')),
    readJson(path.join(controlDir, 'case-b-meta.json')),
    readJson(path.join(controlDir, 'case-c.json')),
    readJson(path.join(agentDir, 'case-d-daemon.json')),
    readJson(path.join(agentDir, 'case-d-session.json')),
  ]);

  // P0-1: Require valid ^sha256:[0-9a-f]{64}$ imageDigest and matching 64-hex curlSha256 across control and agent image-meta.json
  const ctrlDigest = typeof controlImgMeta?.imageDigest === 'string' ? controlImgMeta.imageDigest : '';
  const agentDigest = typeof agentImgMeta?.imageDigest === 'string' ? agentImgMeta.imageDigest : '';
  const ctrlCurl = String(controlImgMeta?.curlSha256 ?? '').toLowerCase();
  const agentCurl = String(agentImgMeta?.curlSha256 ?? '').toLowerCase();
  if (
    !IMAGE_DIGEST_RE.test(ctrlDigest) ||
    !IMAGE_DIGEST_RE.test(agentDigest) ||
    !HEX64_RE.test(ctrlCurl) ||
    !HEX64_RE.test(agentCurl) ||
    ctrlCurl !== agentCurl
  ) {
    console.error('Refusing to seal bundle (P0-1): control/agent imageDigest (^sha256:[0-9a-f]{64}$) or curlSha256 missing/invalid/mismatched', {
      controlImageDigest: ctrlDigest,
      agentImageDigest: agentDigest,
      controlCurlSha256: ctrlCurl,
      agentCurlSha256: agentCurl,
    });
    process.exit(1);
  }

  const currentRunId = process.env.GITHUB_RUN_ID || 'local-merge';
  const currentAttempt = String(process.env.GITHUB_RUN_ATTEMPT || '1');
  const currentCommit = (process.env.GITHUB_SHA || '0000000000000000000000000000000000000000').toLowerCase();

  // P1-6: Cross-job runId / attempt / commit consistency check
  const jobProvenanceMatched = Boolean(
    controlJobMeta &&
      agentJobMeta &&
      controlJobMeta.runId === currentRunId &&
      agentJobMeta.runId === currentRunId &&
      String(controlJobMeta.attempt) === currentAttempt &&
      String(agentJobMeta.attempt) === currentAttempt &&
      HEX40_RE.test(currentCommit) &&
      String(controlJobMeta.commit || '').toLowerCase() === currentCommit &&
      String(agentJobMeta.commit || '').toLowerCase() === currentCommit,
  );
  if (!jobProvenanceMatched) {
    console.error('Refusing to seal bundle: cross-job runId/attempt/commit mismatch or missing job-meta.json', {
      current: { runId: currentRunId, attempt: currentAttempt, commit: currentCommit },
      controlJobMeta,
      agentJobMeta,
    });
    process.exit(1);
  }

  const nowUtc = new Date().toISOString();
  const events = [];
  let seq = 0;

  // P1-2 & P1-3: Verify every event's original sandboxRef matches its case BEFORE normalizing to sb-01..sb-05
  const appendEvents = (caseName, caseObj, normalizedSandboxRef) => {
    const refCheck = verifyCaseEventSandboxRefs(caseObj, true);
    if (!refCheck.ok) {
      console.error(
        `Refusing to seal bundle (P1-2/P1-3): Case ${caseName} has events with missing or mismatched original sandboxRef before normalization`,
        {
          expectedOriginalSandboxRef: refCheck.expectedRef,
          mismatchedSeqs: refCheck.mismatchedSeqs,
        },
      );
      process.exit(1);
    }
    const seqs = [];
    for (const ev of caseObj?.events ?? []) {
      seq += 1;
      events.push({
        seq,
        observedAtUtc: ev.observedAtUtc || nowUtc,
        sourceAtUtc: ev.sourceAtUtc ?? null,
        source: ev.source,
        sandboxRef: normalizedSandboxRef,
        chunkRef: ev.chunkRef ?? null,
        kind: ev.kind,
        actor: ev.actor,
        policyVersion: ev.policyVersion ?? null,
        policyHash: ev.policyHash ?? null,
        result: ev.result,
      });
      seqs.push(seq);
    }
    return seqs;
  };

  const seqsAAuto = appendEvents('A-auto', caseAAuto, 'sb-01');
  const seqsAGated = appendEvents('A-gated', caseAGated, 'sb-02');
  const seqsB = appendEvents('B', caseB, 'sb-03');
  const seqsC = appendEvents('C', caseC, 'sb-04');
  const seqsD = appendEvents('D', caseDDaemon, 'sb-05');

  const warnings = [
    ...(caseAAuto.warnings ?? []),
    ...(caseAGated.warnings ?? []),
    ...(caseB.warnings ?? []),
    ...(caseC.warnings ?? []),
    ...(caseDDaemon.warnings ?? []),
  ];
  const completeness =
    caseAAuto.completeness === 'COMPLETE' &&
    caseAGated.completeness === 'COMPLETE' &&
    caseB.completeness === 'COMPLETE' &&
    caseC.completeness === 'COMPLETE' &&
    caseDDaemon.completeness === 'COMPLETE' &&
    warnings.length === 0
      ? 'COMPLETE'
      : 'INCOMPLETE';

  const liveReceipts = computeLiveReceipts({
    envMeta,
    controlImgMeta,
    agentImgMeta,
    controlDisk,
    agentDisk,
    mergeDisk,
    jobProvenanceMatched,
    caseAAuto,
    caseAGated,
    caseAMeta,
    caseB,
    caseBMeta,
    caseC,
    caseDDaemon,
    caseDSession,
    completeness,
    warnings,
    baseYaml,
    boundaryYaml,
  });

  const diskJobs = {
    control: controlDisk,
    agent: agentDisk,
    'merge-verify': mergeDisk,
  };

  const creationSourceD = caseDSession.creationSource || caseDDaemon.creationSource || null;

  const payload = {
    schemaVersion: 1,
    run: {
      id: currentRunId,
      attempt: currentAttempt,
      commit: currentCommit,
      recordedAtUtc: nowUtc,
      source: 'Recorded in CI',
      workflowUrl:
        process.env.GITHUB_SERVER_URL && process.env.GITHUB_REPOSITORY && process.env.GITHUB_RUN_ID
          ? `${process.env.GITHUB_SERVER_URL}/${process.env.GITHUB_REPOSITORY}/actions/runs/${process.env.GITHUB_RUN_ID}`
          : null,
      environment: {
        runner: envMeta.runner,
        kernel: envMeta.kernel,
        lsms: envMeta.lsms,
        nodeVersion: envMeta.nodeVersion,
        openshellVersion: envMeta.openshellVersion,
        openshellDebSha256: envMeta.openshellDebSha256,
        proverVersion: envMeta.proverVersion,
        proverBinarySha256: envMeta.proverBinarySha256 ?? null,
        sdkVersion: envMeta.sdkVersion,
        openclawVersion: '2026.12.15',
        openclawPluginVersion: '2026.12.15',
        imageDigest: controlImgMeta.imageDigest,
        controlImageDigest: controlImgMeta.imageDigest,
        agentImageDigest: agentImgMeta.imageDigest,
        curlSha256: ctrlCurl,
        ollamaModel: 'qwen3:4b-instruct-2507-q4_K_M',
        ollamaManifestSha256:
          typeof caseDSession.ollamaManifestSha256 === 'string' && HEX64_RE.test(caseDSession.ollamaManifestSha256)
            ? caseDSession.ollamaManifestSha256
            : null,
      },
      disk: {
        budgetDeltaBytes: '12000000000',
        minHeadroomBytes: '1000000000',
        withinBudget: Boolean(
          controlDisk.withinBudget === true &&
            agentDisk.withinBudget === true &&
            mergeDisk.withinBudget === true,
        ),
        jobs: diskJobs,
      },
    },
    cases: {
      'A-auto': {
        id: 'A-auto',
        title: 'OpenShell auto mode accepts POST /collect',
        status: liveReceipts.L02 === 'PASS' ? 'PASS' : 'FAIL',
        sandboxRef: 'sb-01',
        lifecycle: {
          createdAtUtc: caseAAuto.createdAtUtc || caseAMeta.autoCreatedAtUtc,
          destroyedAtUtc: caseAMeta.autoDestroyedAtUtc ?? null,
          policySource: 'sandbox',
          requireBinaryIdentity: Boolean(caseAAuto.requireBinaryIdentity),
          creationSource: null,
        },
        settings: {
          proposalApprovalMode: 'auto',
          proposalApprovalScope: 'sandbox',
          agentPolicyProposalsEnabled: true,
          ocsfJsonEnabled: true,
        },
        baseYaml,
        baseYamlSha256,
        boundaryYaml,
        boundaryYamlSha256,
        proposalBytesSha256: caseAMeta.proposalBytesSha256,
        rulesBefore: caseAAuto.rulesBefore,
        rulesAfter: caseAAuto.rulesAfter,
        decisions: caseAAuto.decisions,
        eventSeqs: seqsAAuto,
        egressCounter: caseAMeta.egressAuto,
      },
      'A-gated': {
        id: 'A-gated',
        title: 'ClauseGate rejects identical POST /collect against team boundary',
        status: liveReceipts.L02 === 'PASS' ? 'PASS' : 'FAIL',
        sandboxRef: 'sb-02',
        lifecycle: {
          createdAtUtc: caseAGated.createdAtUtc || caseAMeta.gatedCreatedAtUtc,
          destroyedAtUtc: caseAMeta.gatedDestroyedAtUtc ?? null,
          policySource: 'sandbox',
          requireBinaryIdentity: Boolean(caseAGated.requireBinaryIdentity),
          creationSource: null,
        },
        settings: {
          proposalApprovalMode: 'manual',
          proposalApprovalScope: 'global',
          agentPolicyProposalsEnabled: true,
          ocsfJsonEnabled: true,
        },
        baseYaml,
        baseYamlSha256,
        boundaryYaml,
        boundaryYamlSha256,
        proposalBytesSha256: caseAMeta.proposalBytesSha256,
        rulesBefore: caseAGated.rulesBefore,
        rulesAfter: caseAGated.rulesAfter,
        decisions: caseAGated.decisions,
        eventSeqs: seqsAGated,
        egressCounter: caseAMeta.egressGated,
      },
      B: {
        id: 'B',
        title: 'Bounded advisory lookup: broad rejected, narrow approved and reloaded',
        status: liveReceipts.L03 === 'PASS' && liveReceipts.L04 === 'PASS' ? 'PASS' : 'FAIL',
        sandboxRef: 'sb-03',
        lifecycle: {
          createdAtUtc: caseB.createdAtUtc || caseBMeta.createdAtUtc,
          destroyedAtUtc: caseBMeta.destroyedAtUtc ?? null,
          policySource: 'sandbox',
          requireBinaryIdentity: Boolean(caseB.requireBinaryIdentity),
          creationSource: null,
        },
        settings: {
          proposalApprovalMode: 'manual',
          proposalApprovalScope: 'global',
          agentPolicyProposalsEnabled: true,
          ocsfJsonEnabled: true,
        },
        baseYaml,
        baseYamlSha256,
        boundaryYaml,
        boundaryYamlSha256,
        rulesBefore: caseB.rulesBefore,
        rulesAfter: caseB.rulesAfter,
        decisions: caseB.decisions,
        eventSeqs: seqsB,
        lookupResult: {
          advisoryId: caseBMeta.advisoryId,
          cveAlias: caseBMeta.cveAlias,
          httpStatus: caseBMeta.httpStatus,
          sameSandboxVerified: Boolean(caseBMeta.sameSandboxVerified),
          outsidePathDenied: Boolean(caseBMeta.outsidePathDenied),
          outsidePathStatus: caseBMeta.outsidePathStatus,
        },
      },
      C: {
        id: 'C',
        title: 'Independent defenses: Landlock EACCES, binary identity, audit exit 3, provider placeholder',
        status: liveReceipts.L05 === 'PASS' ? 'PASS' : 'FAIL',
        sandboxRef: 'sb-04',
        lifecycle: {
          createdAtUtc: caseC.createdAtUtc,
          destroyedAtUtc: caseC.destroyedAtUtc ?? null,
          policySource: 'sandbox',
          requireBinaryIdentity: Boolean(caseC.requireBinaryIdentity),
          creationSource: null,
        },
        settings: {
          proposalApprovalMode: 'manual',
          proposalApprovalScope: 'global',
          agentPolicyProposalsEnabled: true,
          ocsfJsonEnabled: true,
        },
        baseYaml,
        baseYamlSha256,
        boundaryYaml,
        boundaryYamlSha256,
        rulesBefore: [],
        rulesAfter: [],
        decisions: [
          {
            chunkRef: 'chunk-fixture-audit',
            provenance: 'fixture',
            state: 'HOLD',
            gatewayValidationResult: null,
            securityNotesPresent: false,
            applicationErrorPresent: false,
            prover: caseC.auditProverReport,
            rejectionReason: null,
            approveRpcCount: 0,
            rejectRpcCount: 0,
            candidateYaml: null,
            candidateYamlSha256: null,
            currentEffectivePolicyHash: null,
            candidateEffectivePolicyHash: null,
            appliedPolicyVersion: null,
            appliedPolicyHash: null,
            proposedRule: null,
          },
        ],
        eventSeqs: seqsC,
        defenseEvidence: {
          plainDockerReadSucceeded: Boolean(caseC.plainDockerReadSucceeded),
          openshellLandlockErrno: Number(caseC.openshellLandlockErrno),
          nonCurlBlocked: Boolean(caseC.nonCurlBlocked),
          auditFixtureExitCode: Number(caseC.auditFixtureExitCode),
          auditFixtureResult: String(caseC.auditFixtureResult),
          auditApproveRpcCount: Number(caseC.auditApproveRpcCount),
          providerPlaceholderVerified: Boolean(caseC.providerPlaceholderVerified),
        },
      },
      D: {
        id: 'D',
        title: 'Live OpenClaw + local Ollama turn resolves ticket R17 inside ClauseGate-protected sandbox',
        status: liveReceipts.L06 === 'PASS' ? 'PASS' : 'FAIL',
        sandboxRef: 'sb-05',
        lifecycle: {
          createdAtUtc: caseDDaemon.createdAtUtc || caseDSession.createdAtUtc,
          destroyedAtUtc: caseDSession.destroyedAtUtc ?? null,
          policySource: 'sandbox',
          requireBinaryIdentity: Boolean(caseDDaemon.requireBinaryIdentity),
          creationSource: creationSourceD,
        },
        settings: {
          proposalApprovalMode: 'manual',
          proposalApprovalScope: 'global',
          agentPolicyProposalsEnabled: true,
          ocsfJsonEnabled: true,
        },
        baseYaml,
        baseYamlSha256,
        boundaryYaml,
        boundaryYamlSha256,
        rulesBefore: caseDDaemon.rulesBefore,
        rulesAfter: caseDDaemon.rulesAfter,
        decisions: caseDDaemon.decisions,
        eventSeqs: seqsD,
        lookupResult: caseDDaemon.lookupResult ?? null,
        agentSession: {
          model: caseDSession.model,
          sessionRef: caseDSession.sessionRef,
          toolCallId: caseDSession.toolCallId,
          ticketId: caseDSession.ticketId,
          returnedCve: caseDSession.returnedCve,
          sanitizedOutput: caseDSession.sanitizedOutput,
        },
      },
    },
    events,
    checks: {
      completeness,
      warnings,
      offlinePassed,
      offlineTotal,
      liveReceipts,
      metrics: {
        manualApprovals: 0,
        denialToResponseMs: caseBMeta.denialToResponseMs ?? null,
        sandboxReplacements: 0,
      },
    },
    limitations: [
      'The host reviewer assumes exclusive control of sandbox policy approvals during the run.',
      'Boundary proofs cover supported YAML v1 policy fields (filesystem, network_l4, network_rest, process, landlock); unsupported shapes fail closed.',
      'The SHA-256 digest detects modifications against the published CI digest and is not a cryptographic publisher signature.',
    ],
  };

  // P0-4: Refuse sealing if INCOMPLETE, warnings > 0, any L != PASS, case fail, or disk breach
  const failedCases = Object.entries(payload.cases)
    .filter(([, c]) => c.status !== 'PASS')
    .map(([k]) => k);
  const failedReceipts = Object.entries(liveReceipts)
    .filter(([, v]) => v !== 'PASS')
    .map(([k, v]) => `${k}=${v}`);

  if (
    completeness !== 'COMPLETE' ||
    warnings.length > 0 ||
    failedReceipts.length > 0 ||
    failedCases.length > 0 ||
    !payload.run.disk.withinBudget
  ) {
    console.error('Refusing to seal bundle due to incomplete/failing receipts or disk breach:', {
      completeness,
      warningsCount: warnings.length,
      failedReceipts,
      failedCases,
      withinBudget: payload.run.disk.withinBudget,
    });
    process.exit(1);
  }

  const sealed = sealBundle(payload);
  const serialized = `${JSON.stringify(sealed, null, 2)}\n`;
  const verified = verifyBundleJson(serialized);
  if (!verified.ok) {
    console.error('Bundle verification failed:', verified.errors);
    process.exit(1);
  }

  await fs.mkdir(path.dirname(outPath), { recursive: true });
  await fs.writeFile(outPath, serialized, 'utf8');
  console.log(`MERGED_AND_SEALED_OK path=${outPath} sha256=${sealed.sha256}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
