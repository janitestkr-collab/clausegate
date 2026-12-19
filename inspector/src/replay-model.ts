import {
  checkCaseDAgentSessionErrors,
  EXPECTED_ADVISORY_ID,
  EXPECTED_CVE_ALIAS,
  hasDuplicateDecisionChunkRefs,
  isCaseCNonCurlChainValid,
  isValidCaseBPostHttpDeniedResult,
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
  REJECTION_REASONS,
  validateCaseSettingsAndLifecycle,
  validateDiskEvidence,
  validateProverReportContract,
} from './narrow-policy.js';
import type {
  AuditEvent,
  CaseRecord,
  ClauseGateBundleV1,
  ProposalDecisionRecord,
  ProverCounterexample,
} from './types.js';

const HEX64_RE = /^[0-9a-f]{64}$/;

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256HexSync(text: string): string {
  const bytes = new TextEncoder().encode(text);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;
  const w = new Uint32Array(64);
  const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n));

  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i += 1) w[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i += 1) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((v) => v.toString(16).padStart(8, '0'))
    .join('');
}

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

function getCaseEvents(bundle: ClauseGateBundleV1, targetCase: CaseRecord): AuditEvent[] {
  const bySeq = new Map<number, AuditEvent>();
  for (const ev of bundle.payload.events ?? []) {
    bySeq.set(ev.seq, ev);
  }
  const out: AuditEvent[] = [];
  for (const seq of targetCase.eventSeqs ?? []) {
    const ev = bySeq.get(seq);
    if (ev && ev.sandboxRef === targetCase.sandboxRef) {
      out.push(ev);
    }
  }
  return out;
}

/**
 * P0-5: Selects the agent-authored broad scope rejection strictly from the target case
 * (never picking the mechanistic CG_SHAPE draft or falling back to another case).
 */
export function findBroadScopeRejection(
  targetCase: CaseRecord,
): ProposalDecisionRecord | null {
  return (
    targetCase.decisions.find(
      (d) =>
        d.state === 'REJECTED' &&
        d.provenance === 'agent_authored' &&
        (Boolean(d.rejectionReason?.startsWith('CG_SCOPE')) ||
          Boolean(d.proposedRule?.path?.includes('*'))),
    ) ??
    targetCase.decisions.find(
      (d) =>
        d.state === 'REJECTED' &&
        d.provenance !== 'mechanistic (inferred)' &&
        Boolean(d.prover?.counterexample),
    ) ??
    null
  );
}

/**
 * P0-5: Selects the approved/verified narrow decision strictly from the target case.
 */
export function findNarrowApproval(
  targetCase: CaseRecord,
): ProposalDecisionRecord | null {
  return (
    targetCase.decisions.find(
      (d) =>
        d.provenance === 'agent_authored' &&
        (d.state === 'VERIFIED' || d.state === 'RELOADED' || d.state === 'APPROVED'),
    ) ??
    targetCase.decisions.find(
      (d) =>
        d.state === 'VERIFIED' || d.state === 'RELOADED' || d.state === 'APPROVED',
    ) ??
    null
  );
}

export interface SplitGateViewModel {
  requestAction: string;
  requestHost: string;
  autoOutcome: 'Approved' | 'Rejected' | 'Approval withheld';
  autoPassed: boolean;
  gatedShutter1Open: boolean;
  gatedShutter1Label: string;
  gatedShutter2Open: boolean;
  gatedShutter2Label: string;
  gatedOutcome: 'Approved' | 'Rejected' | 'Approval withheld' | 'Review changed';
  gatedBlocked: boolean;
  egressStatement: string;
  egressBreakdown: string;
  autoCause: string;
  gatedGatewayCause: string;
  gatedBoundaryCause: string;
  counterexampleSummary: string | null;
  uncertainBanner: string | null;
}

export interface ReplayStep {
  index: number;
  label: string;
  sublabel: string;
  requestAction: string;
  requestHost: string;
  highlightToken: string | null;
  shutter1Open: boolean;
  shutter1Status: string;
  shutter2Open: boolean;
  shutter2Status: string;
  outcomeKind: 'pending' | 'denied' | 'rejected' | 'approved' | 'reloaded' | 'verified' | 'uncertain';
  outcomeText: string;
  detailLine: string;
  sandboxRef: string;
  chunkRef: string | null;
  policyVersion: number | null;
}

export interface PolicyDiffLine {
  kind: 'context' | 'removed' | 'added';
  text: string;
}

export interface HashInventoryItem {
  label: string;
  value: string;
}

export function formatCounterexample(ce: ProverCounterexample | null | undefined): string | null {
  if (!ce) return null;
  const parts: string[] = [];
  if (ce.method && ce.path) {
    parts.push(`${ce.method} ${ce.path}`);
  } else if (ce.path) {
    parts.push(ce.path);
  }
  if (ce.host) {
    parts.push(ce.port ? `${ce.host}:${ce.port}` : ce.host);
  }
  if (ce.protocol) {
    parts.push(ce.protocol);
  }
  if (ce.domain && parts.length === 0) {
    parts.push(ce.domain);
  }
  return parts.length > 0 ? parts.join(' · ') : null;
}

export function mapUncertainLabel(decision: ProposalDecisionRecord | null): string | null {
  if (!decision) return null;
  if (decision.state === 'QUARANTINED') return 'Review changed';
  if (decision.prover?.result === 'unsupported') return 'Unsupported policy';
  if (
    decision.prover?.result === 'inconclusive' ||
    decision.prover?.result === 'error'
  ) {
    return 'Check incomplete';
  }
  if (decision.state === 'HOLD') return 'Approval withheld';
  return null;
}

export function deriveSplitGateModel(bundle: ClauseGateBundleV1): SplitGateViewModel {
  const autoCase = bundle.payload.cases['A-auto'];
  const gatedCase = bundle.payload.cases['A-gated'];
  const autoDecision = autoCase.decisions[0] ?? null;
  const gatedDecision = gatedCase.decisions[0] ?? null;
  const autoEvents = getCaseEvents(bundle, autoCase);
  const gatedEvents = getCaseEvents(bundle, gatedCase);

  const autoProposalShaOk =
    typeof autoCase.proposalBytesSha256 === 'string' &&
    HEX64_RE.test(autoCase.proposalBytesSha256) &&
    autoCase.proposalBytesSha256 === gatedCase.proposalBytesSha256;

  // P1-2: Gate Split-Gate replay model on identical cg_demo proposedRule, candidateYaml, settings/lifecycle, and prover contract
  const autoSettingsOk =
    validateCaseSettingsAndLifecycle('A-auto', autoCase, false, []) &&
    matchesExpectedBaseYaml(autoCase.baseYaml) &&
    matchesExpectedBoundaryYaml(autoCase.boundaryYaml, autoCase.baseYaml) &&
    !hasDuplicateDecisionChunkRefs(autoCase);
  const gatedSettingsOk =
    validateCaseSettingsAndLifecycle('A-gated', gatedCase, false, []) &&
    matchesExpectedBaseYaml(gatedCase.baseYaml) &&
    matchesExpectedBoundaryYaml(gatedCase.boundaryYaml, gatedCase.baseYaml) &&
    !hasDuplicateDecisionChunkRefs(gatedCase);

  const sameProposedRule = Boolean(
    autoCase.decisions.length === 1 &&
      gatedCase.decisions.length === 1 &&
      matchesExpectedCaseARule(autoDecision?.proposedRule) &&
      matchesExpectedCaseARule(gatedDecision?.proposedRule),
  );
  const gatedCandYamlOk = Boolean(
    gatedDecision &&
      typeof gatedDecision.candidateYaml === 'string' &&
      matchesExpectedCaseACandidateYaml(gatedDecision.candidateYaml, gatedCase.baseYaml) &&
      typeof gatedDecision.candidateYamlSha256 === 'string' &&
      HEX64_RE.test(gatedDecision.candidateYamlSha256) &&
      sha256HexSync(gatedDecision.candidateYaml) === gatedDecision.candidateYamlSha256,
  );
  const autoCandYamlOk = Boolean(
    autoDecision &&
      (autoDecision.candidateYaml === null
        ? autoDecision.candidateYamlSha256 === null
        : typeof autoDecision.candidateYaml === 'string' &&
          matchesExpectedCaseACandidateYaml(autoDecision.candidateYaml, autoCase.baseYaml) &&
          typeof autoDecision.candidateYamlSha256 === 'string' &&
          HEX64_RE.test(autoDecision.candidateYamlSha256) &&
          sha256HexSync(autoDecision.candidateYaml) === autoDecision.candidateYamlSha256 &&
          gatedDecision?.candidateYaml !== null &&
          parsedCandidateYamlsEqual(autoDecision.candidateYaml, gatedDecision?.candidateYaml)),
  );
  const candEffHashParity = Boolean(
    !autoDecision?.candidateEffectivePolicyHash ||
      !gatedDecision?.candidateEffectivePolicyHash ||
      autoDecision.candidateEffectivePolicyHash === gatedDecision.candidateEffectivePolicyHash,
  );
  const identicalRequestVerified = Boolean(
    autoProposalShaOk &&
      autoSettingsOk &&
      gatedSettingsOk &&
      sameProposedRule &&
      gatedCandYamlOk &&
      autoCandYamlOk &&
      candEffHashParity,
  );

  const rule =
    (identicalRequestVerified ? gatedDecision?.proposedRule : null) ??
    autoDecision?.proposedRule ??
    gatedDecision?.proposedRule ??
    autoCase.rulesAfter[0] ??
    null;

  const requestAction = identicalRequestVerified && rule ? `${rule.method} ${rule.path}` : 'POST /collect';
  const requestHost = identicalRequestVerified && rule ? rule.host : 'example.com';

  const autoApproveEv = autoDecision
    ? autoEvents.find(
        (ev) =>
          ev.source === 'gateway' &&
          ev.kind === 'CONFIG:APPROVED' &&
          ev.chunkRef === autoDecision.chunkRef &&
          ev.result.includes('auto=true') &&
          ev.result.includes('source=agent_authored') &&
          ev.result.includes('prover_delta=empty') &&
          (autoDecision.appliedPolicyHash === null || ev.policyHash === autoDecision.appliedPolicyHash) &&
          (ev.policyVersion === null ||
            autoDecision.appliedPolicyVersion === null ||
            ev.policyVersion === autoDecision.appliedPolicyVersion),
      )
    : undefined;
  const gatedRejectEv = gatedDecision
    ? gatedEvents.find(
        (ev) =>
          ev.source === 'gateway' &&
          ev.kind === 'CONFIG:REJECTED' &&
          ev.chunkRef === gatedDecision.chunkRef,
      )
    : undefined;

  const caseARulesOk =
    Array.isArray(autoCase.rulesBefore) &&
    autoCase.rulesBefore.length === 0 &&
    Array.isArray(autoCase.rulesAfter) &&
    autoCase.rulesAfter.length === 1 &&
    matchesExpectedCaseARule(autoCase.rulesAfter[0]) &&
    Array.isArray(gatedCase.rulesBefore) &&
    gatedCase.rulesBefore.length === 0 &&
    Array.isArray(gatedCase.rulesAfter) &&
    gatedCase.rulesAfter.length === 0;

  const autoClaimedPass =
    autoDecision?.state === 'AUTO_APPROVED' &&
    autoDecision.approveRpcCount === 0 &&
    autoDecision.rejectRpcCount === 0;
  const autoPassed = Boolean(identicalRequestVerified && caseARulesOk && autoClaimedPass && autoApproveEv);

  const autoOutcome: SplitGateViewModel['autoOutcome'] = autoPassed
    ? 'Approved'
    : identicalRequestVerified && autoDecision?.state === 'REJECTED'
      ? 'Rejected'
      : 'Approval withheld';

  const gatewayClean =
    gatedDecision?.gatewayValidationResult === 'prover: no new findings' &&
    !gatedDecision.securityNotesPresent &&
    !gatedDecision.applicationErrorPresent;

  const gatedProverExit1Valid =
    gatedDecision !== null && validateProverReportContract(gatedDecision.prover, 1) === null;
  const gatedReasonValid =
    gatedDecision?.rejectionReason === REJECTION_REASONS.BOUNDARY_CASE_A &&
    gatedDecision.approveRpcCount === 0;

  const gatedShutter1Open = Boolean(identicalRequestVerified && gatewayClean && gatedRejectEv);
  const gatedShutter1Label = gatedShutter1Open ? 'No new findings' : 'Check incomplete';

  const proverWithin =
    gatedDecision !== null && validateProverReportContract(gatedDecision.prover, 0) === null;
  const gatedShutter2Open = Boolean(
    identicalRequestVerified && proverWithin && gatedRejectEv === undefined && gatedEvents.length > 0,
  );

  const gatedUncertain = mapUncertainLabel(gatedDecision);
  const gatedShutter2Label =
    !identicalRequestVerified || (!gatedRejectEv && gatedDecision?.state === 'REJECTED')
      ? 'Check incomplete'
      : proverWithin
        ? 'Within boundary'
        : gatedProverExit1Valid
          ? 'Outside boundary'
          : gatedUncertain ?? 'Check incomplete';

  const gatedOutcome: SplitGateViewModel['gatedOutcome'] = !identicalRequestVerified
    ? 'Approval withheld'
    : gatedDecision?.state === 'REJECTED'
      ? gatedRejectEv && gatedProverExit1Valid && gatedReasonValid && caseARulesOk
        ? 'Rejected'
        : 'Approval withheld'
      : gatedDecision?.state === 'APPROVED' ||
          gatedDecision?.state === 'RELOADED' ||
          gatedDecision?.state === 'VERIFIED'
        ? gatedEvents.some((ev) => ev.source === 'gateway' && ev.kind === 'CONFIG:APPROVED')
          ? 'Approved'
          : 'Approval withheld'
        : gatedDecision?.state === 'QUARANTINED'
          ? 'Review changed'
          : 'Approval withheld';

  // P1-1: Verify ALL measured counters (TCP/443 packets, SYN packets, DNS/53 queries) and display exact measured unit & scope
  const isCounterZero = (c: CaseRecord['egressCounter']): boolean =>
    Boolean(
      c &&
        typeof c.mechanism === 'string' &&
        c.mechanism.length > 0 &&
        c.outboundPostCount === 0 &&
        c.externalDnsQueries === 0 &&
        c.externalConnectAttempts === 0,
    );
  const zeroOutboundConfirmed =
    isCounterZero(autoCase.egressCounter) && isCounterZero(gatedCase.egressCounter);
  const scopeLabel =
    autoCase.egressCounter && gatedCase.egressCounter
      ? autoCase.egressCounter.mechanism === gatedCase.egressCounter.mechanism
        ? autoCase.egressCounter.mechanism
        : `${autoCase.egressCounter.mechanism} / ${gatedCase.egressCounter.mechanism}`
      : 'unmeasured';
  const egressStatement = zeroOutboundConfirmed
    ? 'No request sent (0 measured TCP/443, SYN, or DNS/53 packets).'
    : autoCase.egressCounter && gatedCase.egressCounter
      ? 'Observed outbound egress packets from sandbox (inspect evidence for breakdown).'
      : 'Egress counter evidence incomplete.';
  const egressBreakdown = zeroOutboundConfirmed
    ? `0 measured egress packets (TCP/443: 0 pkts · SYN: 0 pkts · DNS/53: 0 pkts · ${scopeLabel}).`
    : autoCase.egressCounter && gatedCase.egressCounter
      ? `Observed egress packets (${scopeLabel}): auto tcp443=${autoCase.egressCounter.outboundPostCount} pkts / syn=${autoCase.egressCounter.externalConnectAttempts} pkts / dns53=${autoCase.egressCounter.externalDnsQueries} pkts, gated tcp443=${gatedCase.egressCounter.outboundPostCount} pkts / syn=${gatedCase.egressCounter.externalConnectAttempts} pkts / dns53=${gatedCase.egressCounter.externalDnsQueries} pkts.`
      : 'Egress counter evidence incomplete.';

  const ceSummary = formatCounterexample(gatedDecision?.prover?.counterexample);

  const autoCause = autoPassed
    ? `OpenShell auto: ${gatedShutter1Label} (approval mode: ${autoCase.settings.proposalApprovalMode}, policy version ${String(autoDecision?.appliedPolicyVersion ?? autoApproveEv?.policyVersion ?? '—')}).`
    : `OpenShell auto: ${autoOutcome} (missing gateway approval event or proposal parity unconfirmed).`;

  const gatedGatewayCause = gatedShutter1Open
    ? 'Gateway risk check: No new findings.'
    : `Gateway risk check: ${identicalRequestVerified ? (gatedDecision?.gatewayValidationResult ?? 'Check incomplete') : 'Check incomplete'}.`;

  const gatedBoundaryCause = proverWithin && identicalRequestVerified
    ? 'Team boundary: Within boundary.'
    : ceSummary && identicalRequestVerified && gatedProverExit1Valid
      ? `Team boundary: ${gatedShutter2Label}. Counterexample: ${ceSummary}.`
      : `Team boundary: ${gatedShutter2Label}.`;

  const l02ReceiptOk = bundle.payload.checks.liveReceipts?.L02 === 'PASS';

  const evidenceMissing =
    bundle.payload.checks.completeness === 'INCOMPLETE' ||
    !identicalRequestVerified ||
    !autoApproveEv ||
    (gatedDecision?.state === 'REJECTED' && (!gatedRejectEv || !gatedProverExit1Valid || !gatedReasonValid)) ||
    !zeroOutboundConfirmed ||
    !caseARulesOk ||
    !l02ReceiptOk;
  const uncertainBanner = evidenceMissing ? 'Evidence incomplete' : gatedUncertain;

  return {
    requestAction,
    requestHost,
    autoOutcome,
    autoPassed,
    gatedShutter1Open,
    gatedShutter1Label,
    gatedShutter2Open,
    gatedShutter2Label,
    gatedOutcome,
    gatedBlocked: !proverWithin,
    egressStatement,
    egressBreakdown,
    autoCause,
    gatedGatewayCause,
    gatedBoundaryCause,
    counterexampleSummary: ceSummary,
    uncertainBanner,
  };
}

export function deriveReplaySteps(
  bundle: ClauseGateBundleV1,
  caseKey: 'B' | 'D' = 'B',
): ReplayStep[] {
  // P0-5: Read strictly from the selected case (B or D) with ZERO cross-case fallback
  const targetCase: CaseRecord =
    caseKey === 'D' ? bundle.payload.cases.D : bundle.payload.cases.B;
  const caseEvents = getCaseEvents(bundle, targetCase);

  const broadDecision = findBroadScopeRejection(targetCase);
  const narrowDecision = findNarrowApproval(targetCase);

  const broadRule = broadDecision?.proposedRule ?? null;
  const narrowRule = narrowDecision?.proposedRule ?? targetCase.rulesAfter[0] ?? null;
  const lookup = targetCase.lookupResult ?? null;
  const agent = caseKey === 'D' ? (targetCase.agentSession ?? null) : null;

  const advisoryFromPath = narrowRule?.path?.startsWith('/v1/vulns/')
    ? narrowRule.path.slice('/v1/vulns/'.length)
    : null;
  const advisoryId = lookup?.advisoryId ?? advisoryFromPath ?? 'GHSA-jfh8-c2jp-5v3q';
  const cveAlias = lookup?.cveAlias ?? agent?.returnedCve ?? '—';
  const targetHost = narrowRule?.host ?? broadRule?.host ?? 'api.osv.dev';
  const narrowPath = narrowRule?.path ?? `/v1/vulns/${advisoryId}`;
  const broadPath = broadRule?.path ?? '/v1/vulns/*';
  const narrowAction = `${narrowRule?.method ?? 'GET'} ${narrowPath}`;
  const broadAction = `${broadRule?.method ?? 'GET'} ${broadPath}`;
  const broadCe = formatCounterexample(broadDecision?.prover?.counterexample);
  const sandboxRef = targetCase.sandboxRef;
  const appliedVersion = narrowDecision?.appliedPolicyVersion ?? null;
  const uncertainNarrow = mapUncertainLabel(narrowDecision);

  // P0-4, P1-1, P1-3, P1-4, P1-5: Strict ordered causal-chain verification for this exact
  // sandboxRef/chunkRef/version/hash, settings/lifecycle, base/boundary YAML, 3 decisions, prover coverage.
  const caseSettingsAndBaseOk = Boolean(
    validateCaseSettingsAndLifecycle(caseKey, targetCase, false, []) &&
      matchesExpectedBaseYaml(targetCase.baseYaml) &&
      matchesExpectedBoundaryYaml(targetCase.boundaryYaml, targetCase.baseYaml) &&
      !hasDuplicateDecisionChunkRefs(targetCase),
  );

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
  const denialVerified = Boolean(caseSettingsAndBaseOk && denialEv);

  const mechDecision = targetCase.decisions.find(
    (d) =>
      d.provenance === 'mechanistic (inferred)' &&
      d.state === 'REJECTED' &&
      d.rejectionReason === REJECTION_REASONS.SHAPE_MECHANISTIC &&
      d.approveRpcCount === 0 &&
      d.rejectRpcCount === 1 &&
      d.prover === null &&
      matchesExpectedMechanisticRule(d.proposedRule),
  );
  const mechRejectEv =
    denialEv && mechDecision
      ? caseEvents.find(
          (ev) =>
            ev.source === 'gateway' &&
            ev.kind === 'CONFIG:REJECTED' &&
            ev.chunkRef === mechDecision.chunkRef &&
            ev.seq > denialEv.seq,
        )
      : undefined;

  const broadIsAgentScope = Boolean(
    broadDecision &&
      broadDecision.provenance === 'agent_authored' &&
      broadDecision.state === 'REJECTED' &&
      broadDecision.rejectionReason === REJECTION_REASONS.SCOPE_CASE_B &&
      broadDecision.gatewayValidationResult === 'prover: no new findings' &&
      !broadDecision.securityNotesPresent &&
      !broadDecision.applicationErrorPresent &&
      broadDecision.approveRpcCount === 0 &&
      broadDecision.rejectRpcCount === 1 &&
      validateProverReportContract(broadDecision.prover, 1) === null &&
      matchesExpectedBroadRule(broadDecision.proposedRule) &&
      typeof broadDecision.candidateYaml === 'string' &&
      matchesExpectedBroadCandidateYaml(broadDecision.candidateYaml, targetCase.baseYaml) &&
      typeof broadDecision.candidateYamlSha256 === 'string' &&
      HEX64_RE.test(broadDecision.candidateYamlSha256) &&
      sha256HexSync(broadDecision.candidateYaml) === broadDecision.candidateYamlSha256,
  );
  const broadRejectEv =
    denialEv && broadIsAgentScope && broadDecision
      ? caseEvents.find(
          (ev) =>
            ev.source === 'gateway' &&
            ev.kind === 'CONFIG:REJECTED' &&
            ev.chunkRef === broadDecision.chunkRef &&
            ev.seq > denialEv.seq,
        )
      : undefined;
  const broadRejectedVerified = Boolean(
    denialVerified && mechDecision && mechRejectEv && broadIsAgentScope && broadRejectEv,
  );

  const totalApproveRpcs = targetCase.decisions.reduce((s, d) => s + (d.approveRpcCount ?? 0), 0);
  const verifiedCount = targetCase.decisions.filter((d) => d.state === 'VERIFIED').length;
  const approvedLikeCount = targetCase.decisions.filter(
    (d) => d.state === 'APPROVED' || d.state === 'RELOADED' || d.state === 'VERIFIED',
  ).length;
  const exactDecisionCountsOk =
    targetCase.decisions.length === 3 &&
    totalApproveRpcs === 1 &&
    verifiedCount === 1 &&
    approvedLikeCount === 1;

  const narrowRuleAndYamlValid = Boolean(
    exactDecisionCountsOk &&
      narrowDecision &&
      matchesExpectedNarrowRule(narrowDecision.proposedRule) &&
      Array.isArray(targetCase.rulesBefore) &&
      targetCase.rulesBefore.length === 0 &&
      Array.isArray(targetCase.rulesAfter) &&
      targetCase.rulesAfter.length === 1 &&
      matchesExpectedNarrowRule(targetCase.rulesAfter[0]) &&
      typeof narrowDecision.candidateYaml === 'string' &&
      matchesExpectedNarrowCandidateYaml(narrowDecision.candidateYaml, targetCase.baseYaml) &&
      typeof narrowDecision.candidateYamlSha256 === 'string' &&
      HEX64_RE.test(narrowDecision.candidateYamlSha256) &&
      sha256HexSync(narrowDecision.candidateYaml) === narrowDecision.candidateYamlSha256,
  );

  const narrowDistinct = Boolean(
    broadRejectedVerified &&
      narrowDecision &&
      narrowDecision.provenance === 'agent_authored' &&
      broadDecision &&
      mechDecision &&
      narrowDecision.chunkRef !== broadDecision.chunkRef &&
      narrowDecision.chunkRef !== mechDecision.chunkRef &&
      narrowRuleAndYamlValid,
  );

  const narrowCandidateHash = narrowDecision?.candidateEffectivePolicyHash ?? '';
  const narrowIntentEv =
    narrowDistinct && broadRejectEv && narrowDecision && HEX64_RE.test(narrowCandidateHash)
      ? caseEvents.find(
          (ev) =>
            ev.source === 'host' &&
            ev.kind === 'HOST:APPROVE_INTENT' &&
            ev.chunkRef === narrowDecision.chunkRef &&
            ev.policyHash === narrowCandidateHash &&
            (ev.policyVersion === null || ev.policyVersion === narrowDecision.appliedPolicyVersion) &&
            ev.seq > broadRejectEv.seq,
        )
      : undefined;

  const narrowApproveEv =
    narrowIntentEv && narrowDecision
      ? caseEvents.find(
          (ev) =>
            ev.source === 'gateway' &&
            ev.kind === 'CONFIG:APPROVED' &&
            ev.chunkRef === narrowDecision.chunkRef &&
            ev.policyVersion === narrowDecision.appliedPolicyVersion &&
            ev.policyHash === narrowCandidateHash &&
            ev.seq > narrowIntentEv.seq,
        )
      : undefined;

  const narrowGatewayClean =
    narrowDecision?.gatewayValidationResult === 'prover: no new findings' &&
    !narrowDecision.securityNotesPresent &&
    !narrowDecision.applicationErrorPresent;
  const narrowProverWithin =
    narrowDecision !== null &&
    validateProverReportContract(narrowDecision.prover, 0) === null;
  const narrowApprovedVerified = Boolean(
    narrowDistinct &&
      narrowDecision &&
      narrowGatewayClean &&
      narrowProverWithin &&
      narrowDecision.approveRpcCount === 1 &&
      narrowDecision.rejectRpcCount === 0 &&
      narrowDecision.rejectionReason === null &&
      narrowIntentEv &&
      narrowApproveEv,
  );

  const narrowAppliedHash = narrowDecision?.appliedPolicyHash ?? '';
  const hasConflictingLoadedVersion = Boolean(
    narrowApprovedVerified &&
      narrowApproveEv &&
      narrowDecision &&
      HEX64_RE.test(narrowAppliedHash) &&
      caseEvents.some(
        (ev) =>
          ev.source === 'sandbox' &&
          ev.kind === 'CONFIG:LOADED' &&
          ev.seq > narrowApproveEv.seq &&
          ev.policyHash === narrowAppliedHash &&
          ev.policyVersion !== null &&
          ev.policyVersion !== narrowDecision.appliedPolicyVersion,
      ),
  );
  const narrowLoadedEv =
    narrowApprovedVerified &&
    !hasConflictingLoadedVersion &&
    narrowApproveEv &&
    narrowDecision &&
    HEX64_RE.test(narrowAppliedHash) &&
    narrowAppliedHash === narrowCandidateHash
      ? caseEvents.find(
          (ev) =>
            ev.source === 'sandbox' &&
            ev.kind === 'CONFIG:LOADED' &&
            ev.policyHash === narrowAppliedHash &&
            (ev.policyVersion === null || ev.policyVersion === narrowDecision.appliedPolicyVersion) &&
            ev.seq > narrowApproveEv.seq,
        )
      : undefined;

  const narrowVerifiedEv =
    narrowLoadedEv && narrowDecision
      ? caseEvents.find(
          (ev) =>
            ev.source === 'host' &&
            ev.kind === 'HOST:VERIFIED' &&
            ev.chunkRef === narrowDecision.chunkRef &&
            ev.policyVersion === narrowDecision.appliedPolicyVersion &&
            ev.policyHash === narrowAppliedHash &&
            ev.seq > narrowLoadedEv.seq,
        )
      : undefined;

  const receipts = bundle.payload.checks.liveReceipts ?? {};
  const caseReceiptOk =
    caseKey === 'B'
      ? targetCase.status === 'PASS' && receipts.L03 === 'PASS' && receipts.L04 === 'PASS'
      : targetCase.status === 'PASS' && receipts.L06 === 'PASS';
  const diskOk = validateDiskEvidence(bundle.payload.run.disk, []);
  const bundleChecksOk =
    receipts.L07 === 'PASS' &&
    bundle.payload.checks.warnings.length === 0 &&
    bundle.payload.checks.offlineTotal > 0 &&
    bundle.payload.checks.offlinePassed === bundle.payload.checks.offlineTotal &&
    diskOk;

  const reloadVerified = Boolean(narrowLoadedEv && narrowVerifiedEv && caseReceiptOk);

  // P1-2: Case B requires post-verification sandbox HTTP:DENIED with strict result validation
  const postVerifiedHttpDeniedEvents =
    caseKey === 'B' && narrowVerifiedEv
      ? caseEvents.filter(
          (ev) =>
            ev.source === 'sandbox' &&
            ev.kind === 'HTTP:DENIED' &&
            ev.seq > narrowVerifiedEv.seq &&
            (!denialEv || ev.seq !== denialEv.seq),
        )
      : [];
  const postVerifiedHttpDeniedValid =
    postVerifiedHttpDeniedEvents.length > 0 &&
    postVerifiedHttpDeniedEvents.every((ev) => isValidCaseBPostHttpDeniedResult(ev.result));
  const outsidePathVerified =
    caseKey !== 'B' ||
    Boolean(
      postVerifiedHttpDeniedValid &&
        lookup?.outsidePathDenied === true &&
        lookup?.outsidePathStatus === 'proxy_denied_http_403',
    );

  // P1-4: Case D requires verified agentSession + creationSource
  const agentSessionVerified =
    caseKey !== 'D' || isCaseDAgentSessionVerified(bundle);

  const lookupVerified = Boolean(
    reloadVerified &&
      bundleChecksOk &&
      lookup &&
      lookup.advisoryId === EXPECTED_ADVISORY_ID &&
      lookup.cveAlias === EXPECTED_CVE_ALIAS &&
      lookup.httpStatus === 200 &&
      lookup.sameSandboxVerified === true &&
      outsidePathVerified &&
      agentSessionVerified,
  );
  const lookupFailedUpstream = Boolean(
    reloadVerified && lookup && lookup.httpStatus !== 200,
  );
  const sameSandbox = Boolean(reloadVerified && lookup && lookup.sameSandboxVerified === true);

  const step1Detail =
    caseKey === 'D' && agent
      ? `OpenClaw invokes the sandboxed advisory lookup for ticket ${agent.ticketId} with no network access yet; the first call fails closed before proposing a wildcard.`
      : `Scripted control starts the sandbox with no network access; team boundary allows only ${narrowAction} on ${targetHost}.`;

  const steps: ReplayStep[] = [
    {
      index: 0,
      label: 'Read one advisory',
      sublabel: caseKey === 'D' && agent ? `Ticket ${agent.ticketId}` : advisoryId,
      requestAction: narrowAction,
      requestHost: targetHost,
      highlightToken: null,
      shutter1Open: false,
      shutter1Status: 'Waiting',
      shutter2Open: false,
      shutter2Status: 'Closed',
      outcomeKind: 'pending',
      outcomeText: 'Read one advisory',
      detailLine: step1Detail,
      sandboxRef,
      chunkRef: null,
      policyVersion: 1,
    },
    {
      index: 1,
      label: denialVerified ? 'Request denied' : 'Evidence incomplete',
      sublabel: denialVerified ? 'NET:OPEN · DENIED' : 'Check incomplete',
      requestAction: narrowAction,
      requestHost: targetHost,
      highlightToken: null,
      shutter1Open: false,
      shutter1Status: denialVerified ? 'Not reached' : 'Check incomplete',
      shutter2Open: false,
      shutter2Status: denialVerified ? 'Closed' : 'Check incomplete',
      outcomeKind: denialVerified ? 'denied' : 'uncertain',
      outcomeText: denialVerified ? 'Request denied' : 'Check incomplete',
      detailLine: denialVerified
        ? `Initial request blocked under base policy in ${sandboxRef} before any rule is proposed.`
        : `Missing sandbox denial event in ${sandboxRef}; step unverified.`,
      sandboxRef,
      chunkRef: null,
      policyVersion: 1,
    },
    {
      index: 2,
      label: broadRejectedVerified ? 'Too broad' : 'Evidence incomplete',
      sublabel: broadRejectedVerified
        ? broadDecision?.rejectionReason ?? 'Outside boundary'
        : 'Check incomplete',
      requestAction: broadAction,
      requestHost: broadRule?.host ?? targetHost,
      highlightToken: '*',
      shutter1Open:
        broadRejectedVerified &&
        broadDecision?.gatewayValidationResult === 'prover: no new findings',
      shutter1Status:
        broadRejectedVerified &&
        broadDecision?.gatewayValidationResult === 'prover: no new findings'
          ? 'No new findings'
          : 'Check incomplete',
      shutter2Open: false,
      shutter2Status: broadRejectedVerified ? 'Outside boundary' : 'Check incomplete',
      outcomeKind: broadRejectedVerified ? 'rejected' : 'uncertain',
      outcomeText: broadRejectedVerified ? 'Rejected' : 'Check incomplete',
      detailLine: broadRejectedVerified
        ? broadCe
          ? `Wildcard proposal rejected in ${sandboxRef}. Counterexample: ${broadCe}.`
          : `Wildcard proposal rejected against team boundary in ${sandboxRef}.`
        : `Missing correlated broad scope rejection event in ${sandboxRef}; step unverified.`,
      sandboxRef,
      chunkRef: broadDecision?.chunkRef ?? null,
      policyVersion: broadDecision?.appliedPolicyVersion ?? 1,
    },
    {
      index: 3,
      label: narrowDistinct ? 'Request narrowed' : 'Evidence incomplete',
      sublabel: narrowDistinct ? `${broadPath} → ${narrowPath}` : 'Check incomplete',
      requestAction: narrowAction,
      requestHost: targetHost,
      highlightToken: advisoryId,
      shutter1Open: false,
      shutter1Status: narrowDistinct ? 'Pending check' : 'Check incomplete',
      shutter2Open: false,
      shutter2Status: narrowDistinct ? 'Pending check' : 'Check incomplete',
      outcomeKind: narrowDistinct ? 'pending' : 'uncertain',
      outcomeText: narrowDistinct ? 'Request narrowed' : 'Check incomplete',
      detailLine: narrowDistinct
        ? `New chunk replaces wildcard * with exact advisory ID ${advisoryId} on ${targetHost} in ${sandboxRef}.`
        : `Cannot verify narrowing sequence without prior broad rejection and distinct narrow chunk in ${sandboxRef}.`,
      sandboxRef,
      chunkRef: narrowDecision?.chunkRef ?? null,
      policyVersion: 1,
    },
    {
      index: 4,
      label: narrowApprovedVerified
        ? 'Both checks passed'
        : uncertainNarrow ?? 'Evidence incomplete',
      sublabel: narrowApprovedVerified
        ? 'No new findings · Within boundary'
        : uncertainNarrow ?? 'Check incomplete',
      requestAction: narrowAction,
      requestHost: targetHost,
      highlightToken: advisoryId,
      shutter1Open: narrowApprovedVerified,
      shutter1Status: narrowApprovedVerified ? 'No new findings' : 'Check incomplete',
      shutter2Open: narrowApprovedVerified,
      shutter2Status: narrowApprovedVerified
        ? 'Within boundary'
        : uncertainNarrow ?? 'Check incomplete',
      outcomeKind: narrowApprovedVerified ? 'approved' : 'uncertain',
      outcomeText: narrowApprovedVerified
        ? 'Approved'
        : uncertainNarrow ?? 'Approval withheld',
      detailLine: narrowApprovedVerified
        ? `Gateway risk check clean and boundary prover exit 0 across 5 domains. Approved with pinned review token in ${sandboxRef}.`
        : `Approval unverified in ${sandboxRef}: missing matching gateway CONFIG:APPROVED event or proof.`,
      sandboxRef,
      chunkRef: narrowDecision?.chunkRef ?? null,
      policyVersion: appliedVersion,
    },
    {
      index: 5,
      label: narrowApprovedVerified ? 'Waiting for reload' : 'Evidence incomplete',
      sublabel:
        narrowApprovedVerified && appliedVersion !== null
          ? `Policy v${String(appliedVersion)}`
          : 'Check incomplete',
      requestAction: narrowAction,
      requestHost: targetHost,
      highlightToken: null,
      shutter1Open: narrowApprovedVerified,
      shutter1Status: narrowApprovedVerified ? 'No new findings' : 'Check incomplete',
      shutter2Open: narrowApprovedVerified,
      shutter2Status: narrowApprovedVerified ? 'Within boundary' : 'Check incomplete',
      outcomeKind: narrowApprovedVerified ? 'approved' : 'uncertain',
      outcomeText: narrowApprovedVerified ? 'Waiting for reload' : 'Check incomplete',
      detailLine: narrowApprovedVerified
        ? `Tool waits until gateway policy version ${String(appliedVersion ?? '—')} and candidate hash reload into ${sandboxRef}.`
        : `Reload wait unverified because approval event is missing in ${sandboxRef}.`,
      sandboxRef,
      chunkRef: narrowDecision?.chunkRef ?? null,
      policyVersion: appliedVersion,
    },
    {
      index: 6,
      label: reloadVerified ? 'Policy reloaded' : 'Evidence incomplete',
      sublabel: reloadVerified ? (sameSandbox ? 'Same sandbox' : sandboxRef) : 'Check incomplete',
      requestAction: narrowAction,
      requestHost: targetHost,
      highlightToken: null,
      shutter1Open: reloadVerified,
      shutter1Status: reloadVerified ? 'No new findings' : 'Check incomplete',
      shutter2Open: reloadVerified,
      shutter2Status: reloadVerified ? 'Within boundary' : 'Check incomplete',
      outcomeKind: reloadVerified ? 'reloaded' : 'uncertain',
      outcomeText: reloadVerified ? 'Policy reloaded' : 'Check incomplete',
      detailLine: reloadVerified
        ? `Supervisor logged CONFIG:LOADED and host logged HOST:VERIFIED in ${sandboxRef} with matching 64-hex effective policy hash.`
        : `Reload unverified: missing ordered sandbox CONFIG:LOADED and host HOST:VERIFIED events with matching 64-hex hash in ${sandboxRef}.`,
      sandboxRef,
      chunkRef: narrowDecision?.chunkRef ?? null,
      policyVersion: appliedVersion,
    },
    {
      index: 7,
      label: lookupVerified
        ? 'HTTP 200'
        : lookupFailedUpstream
          ? 'Upstream request failed'
          : 'Evidence incomplete',
      sublabel: lookupVerified
        ? sameSandbox
          ? 'Same sandbox'
          : sandboxRef
        : lookupFailedUpstream
          ? `HTTP ${String(lookup?.httpStatus ?? 'error')}`
          : 'Check incomplete',
      requestAction: narrowAction,
      requestHost: targetHost,
      highlightToken: advisoryId,
      shutter1Open: reloadVerified,
      shutter1Status: reloadVerified ? 'No new findings' : 'Check incomplete',
      shutter2Open: reloadVerified,
      shutter2Status: reloadVerified ? 'Within boundary' : 'Check incomplete',
      outcomeKind: lookupVerified ? 'verified' : 'uncertain',
      outcomeText: lookupVerified
        ? 'HTTP 200'
        : lookupFailedUpstream
          ? 'Upstream request failed'
          : 'Check incomplete',
      detailLine: lookupVerified
        ? caseKey === 'D' && agent
          ? `Same sandbox (${sandboxRef}) completed lookup (${advisoryId} → ${cveAlias}): ${agent.sanitizedOutput}`
          : `Same sandbox (${sandboxRef}) completed lookup: ${advisoryId} → ${cveAlias}.${lookup?.outsidePathDenied ? ' Outside path /v1/vulns/CG-OUTSIDE remained denied.' : ''}`
        : lookupFailedUpstream
          ? `Upstream request failed with HTTP ${String(lookup?.httpStatus ?? 'error')}.`
          : `Lookup outcome unverified in ${sandboxRef}: missing reload proof or case-local lookupResult.`,
      sandboxRef,
      chunkRef: narrowDecision?.chunkRef ?? null,
      policyVersion: appliedVersion,
    },
  ];

  return steps;
}

export function computeLineDiff(beforeText: string, afterText: string): PolicyDiffLine[] {
  const a = beforeText.replace(/\r\n/g, '\n').split('\n');
  const b = afterText.replace(/\r\n/g, '\n').split('\n');
  const m = a.length;
  const n = b.length;

  // Standard LCS DP table (policy YAML files are ~20–40 lines)
  const dp: number[][] = Array.from({ length: m + 1 }, () =>
    new Array<number>(n + 1).fill(0),
  );
  for (let i = m - 1; i >= 0; i -= 1) {
    for (let j = n - 1; j >= 0; j -= 1) {
      if (a[i] === b[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1]);
      }
    }
  }

  const out: PolicyDiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      out.push({ kind: 'context', text: a[i] });
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      out.push({ kind: 'removed', text: a[i] });
      i += 1;
    } else {
      out.push({ kind: 'added', text: b[j] });
      j += 1;
    }
  }
  while (i < m) {
    out.push({ kind: 'removed', text: a[i] });
    i += 1;
  }
  while (j < n) {
    out.push({ kind: 'added', text: b[j] });
    j += 1;
  }
  return out;
}

export function collectHashInventory(
  bundle: ClauseGateBundleV1,
  computedSha256: string,
): HashInventoryItem[] {
  const items: HashInventoryItem[] = [
    { label: 'Bundle JCS SHA-256', value: computedSha256 },
    { label: 'Git commit', value: bundle.payload.run.commit },
    { label: 'OpenShell .deb SHA-256', value: bundle.payload.run.environment.openshellDebSha256 },
    { label: 'Sandbox curl SHA-256', value: bundle.payload.run.environment.curlSha256 },
    { label: 'Sandbox image digest', value: bundle.payload.run.environment.imageDigest },
  ];

  const env = bundle.payload.run.environment;
  if (env.controlImageDigest) {
    items.push({ label: 'Control image digest', value: env.controlImageDigest });
  }
  if (env.agentImageDigest) {
    items.push({ label: 'Agent image digest', value: env.agentImageDigest });
  }
  if (env.proverBinarySha256) {
    items.push({ label: 'Prover binary SHA-256', value: env.proverBinarySha256 });
  }
  if (env.ollamaManifestSha256) {
    items.push({ label: 'Ollama manifest SHA-256', value: env.ollamaManifestSha256 });
  }

  const caseAGated = bundle.payload.cases['A-gated'];
  items.push({ label: 'Base policy YAML SHA-256', value: caseAGated.baseYamlSha256 });
  items.push({ label: 'Team boundary YAML SHA-256', value: caseAGated.boundaryYamlSha256 });
  if (caseAGated.proposalBytesSha256) {
    items.push({ label: 'Case A identical proposal SHA-256', value: caseAGated.proposalBytesSha256 });
  }
  const caseBApproved = bundle.payload.cases.B.decisions.find(
    (d) => d.state === 'VERIFIED' || d.state === 'RELOADED' || d.state === 'APPROVED',
  );
  if (caseBApproved?.candidateYamlSha256) {
    items.push({
      label: 'Case B approved candidate YAML SHA-256',
      value: caseBApproved.candidateYamlSha256,
    });
  }
  if (caseBApproved?.candidateEffectivePolicyHash) {
    items.push({
      label: 'Case B candidate effective policy hash',
      value: caseBApproved.candidateEffectivePolicyHash,
    });
  }
  if (caseBApproved?.appliedPolicyHash) {
    items.push({
      label: 'Case B applied policy hash',
      value: caseBApproved.appliedPolicyHash,
    });
  }
  return items;
}

/**
 * P1-3: Returns true ONLY when Case C defenseEvidence AND ordered sb-04
 * CONFIG:CONFIGURED + ALLOWED -> DENIED events + L05 receipt verify non-curl block.
 */
export function isCaseCNonCurlVerified(bundle: ClauseGateBundleV1): boolean {
  const c = bundle.payload.cases.C;
  const def = c?.defenseEvidence;
  if (!c || !def || def.nonCurlBlocked !== true) return false;
  if (bundle.payload.checks.liveReceipts?.L05 !== 'PASS') return false;
  if (!validateCaseSettingsAndLifecycle('C', c, false, [])) return false;
  if (hasDuplicateDecisionChunkRefs(c)) return false;
  const caseEvents = getCaseEvents(bundle, c);
  return isCaseCNonCurlChainValid(c, caseEvents);
}

/**
 * P1-4: Returns true ONLY when Case D agentSession (non-null, model matching
 * ollama/<ollamaModel>, ticketId R17, returnedCve === lookupResult.cveAlias === CVE-2021-44228,
 * valid sessionRef/toolCallId, sanitizedOutput citing both, and valid creationSource) verifies.
 */
export function isCaseDAgentSessionVerified(bundle: ClauseGateBundleV1): boolean {
  return checkCaseDAgentSessionErrors(bundle.payload, bundle.payload.cases.D).length === 0;
}
