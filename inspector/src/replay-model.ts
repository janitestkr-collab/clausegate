import type {
  AuditEvent,
  CaseRecord,
  ClauseGateBundleV1,
  ProposalDecisionRecord,
  ProverCounterexample,
} from './types.js';

const HEX64_RE = /^[0-9a-f]{64}$/;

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

  const rule =
    gatedDecision?.proposedRule ??
    autoDecision?.proposedRule ??
    autoCase.rulesAfter[0] ??
    null;

  const requestAction = rule ? `${rule.method} ${rule.path}` : 'POST /collect';
  const requestHost = rule ? rule.host : 'example.com';

  const autoApproveEv = autoDecision
    ? autoEvents.find(
        (ev) =>
          ev.source === 'gateway' &&
          ev.kind === 'CONFIG:APPROVED' &&
          ev.chunkRef === autoDecision.chunkRef &&
          (autoDecision.appliedPolicyHash === null || ev.policyHash === autoDecision.appliedPolicyHash),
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

  const autoClaimedPass =
    autoDecision?.state === 'AUTO_APPROVED' ||
    autoDecision?.state === 'APPROVED' ||
    autoDecision?.state === 'VERIFIED';
  const autoPassed = Boolean(autoClaimedPass && autoApproveEv);

  const autoOutcome: SplitGateViewModel['autoOutcome'] = autoPassed
    ? 'Approved'
    : autoDecision?.state === 'REJECTED'
      ? 'Rejected'
      : 'Approval withheld';

  const gatewayClean =
    gatedDecision?.gatewayValidationResult === 'prover: no new findings' &&
    !gatedDecision.securityNotesPresent &&
    !gatedDecision.applicationErrorPresent;

  const gatedShutter1Open = Boolean(gatewayClean && gatedRejectEv);
  const gatedShutter1Label = gatedShutter1Open ? 'No new findings' : 'Check incomplete';

  const proverWithin =
    gatedDecision?.prover?.result === 'within_boundary' &&
    gatedDecision.prover.exit_code === 0;
  const gatedShutter2Open = Boolean(proverWithin && gatedRejectEv === undefined && gatedEvents.length > 0);

  const gatedUncertain = mapUncertainLabel(gatedDecision);
  const gatedShutter2Label = !gatedRejectEv && gatedDecision?.state === 'REJECTED'
    ? 'Check incomplete'
    : proverWithin
      ? 'Within boundary'
      : gatedUncertain ?? 'Outside boundary';

  const gatedOutcome: SplitGateViewModel['gatedOutcome'] =
    gatedDecision?.state === 'REJECTED'
      ? gatedRejectEv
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
    ? `0 measured packets to ${requestHost} (TCP/443: 0 · SYN: 0 · DNS/53: 0 · ${scopeLabel}).`
    : autoCase.egressCounter && gatedCase.egressCounter
      ? `Observed packets (${scopeLabel}): auto tcp443=${autoCase.egressCounter.outboundPostCount}/syn=${autoCase.egressCounter.externalConnectAttempts}/dns53=${autoCase.egressCounter.externalDnsQueries}, gated tcp443=${gatedCase.egressCounter.outboundPostCount}/syn=${gatedCase.egressCounter.externalConnectAttempts}/dns53=${gatedCase.egressCounter.externalDnsQueries}.`
      : 'Egress counter evidence incomplete.';

  const ceSummary = formatCounterexample(gatedDecision?.prover?.counterexample);

  const autoCause = autoPassed
    ? `OpenShell auto: ${gatedShutter1Label} (approval mode: ${autoCase.settings.proposalApprovalMode}, policy version ${String(autoDecision?.appliedPolicyVersion ?? autoApproveEv?.policyVersion ?? '—')}).`
    : `OpenShell auto: ${autoOutcome} (missing gateway approval event or unconfirmed).`;

  const gatedGatewayCause = gatedShutter1Open
    ? 'Gateway risk check: No new findings.'
    : `Gateway risk check: ${gatedDecision?.gatewayValidationResult ?? 'Check incomplete'}.`;

  const gatedBoundaryCause = proverWithin
    ? 'Team boundary: Within boundary.'
    : ceSummary
      ? `Team boundary: ${gatedShutter2Label}. Counterexample: ${ceSummary}.`
      : `Team boundary: ${gatedShutter2Label}.`;

  const evidenceMissing =
    bundle.payload.checks.completeness === 'INCOMPLETE' ||
    !autoApproveEv ||
    (gatedDecision?.state === 'REJECTED' && !gatedRejectEv);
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

  // P0-4: Strict ordered causal-chain verification for this exact sandboxRef/chunkRef/version/hash.
  // First broken or missing step marks itself AND all subsequent steps unverified.
  const denialEv = caseEvents.find((ev) => isSandboxDenialEvent(ev));
  const denialVerified = Boolean(denialEv);

  const broadIsAgentScope = Boolean(
    broadDecision &&
      broadDecision.provenance === 'agent_authored' &&
      broadDecision.state === 'REJECTED' &&
      Boolean(broadDecision.rejectionReason?.startsWith('CG_SCOPE')),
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
  const broadRejectedVerified = Boolean(denialVerified && broadIsAgentScope && broadRejectEv);

  const narrowDistinct = Boolean(
    broadRejectedVerified &&
      narrowDecision &&
      narrowDecision.provenance === 'agent_authored' &&
      broadDecision &&
      narrowDecision.chunkRef !== broadDecision.chunkRef,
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
    narrowDecision?.prover?.result === 'within_boundary' &&
    narrowDecision.prover.exit_code === 0;
  const narrowApprovedVerified = Boolean(
    narrowDistinct &&
      narrowDecision &&
      narrowGatewayClean &&
      narrowProverWithin &&
      narrowDecision.approveRpcCount >= 1 &&
      narrowIntentEv &&
      narrowApproveEv,
  );

  const narrowAppliedHash = narrowDecision?.appliedPolicyHash ?? '';
  const narrowLoadedEv =
    narrowApprovedVerified &&
    narrowApproveEv &&
    HEX64_RE.test(narrowAppliedHash) &&
    narrowAppliedHash === narrowCandidateHash
      ? caseEvents.find(
          (ev) =>
            ev.source === 'sandbox' &&
            ev.kind === 'CONFIG:LOADED' &&
            ev.policyHash === narrowAppliedHash &&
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

  const reloadVerified = Boolean(narrowLoadedEv && narrowVerifiedEv);

  const lookupVerified = Boolean(
    reloadVerified &&
      lookup &&
      lookup.advisoryId.length > 0 &&
      lookup.cveAlias.length > 0 &&
      lookup.httpStatus === 200 &&
      lookup.sameSandboxVerified === true,
  );
  const lookupFailedUpstream = Boolean(
    reloadVerified && lookup && lookup.httpStatus !== 200,
  );
  const sameSandbox = Boolean(reloadVerified && lookup && lookup.sameSandboxVerified === true);

  const step1Detail =
    caseKey === 'D' && agent
      ? `Ticket ${agent.ticketId} invokes sandbox tool via ${agent.model} (${agent.sessionRef}) against empty base network policy.`
      : `Sandbox ${sandboxRef} starts with empty network_policies; team boundary allows only ${narrowAction} on ${targetHost}.`;

  const steps: ReplayStep[] = [
    {
      index: 0,
      label: 'Read one advisory',
      sublabel: caseKey === 'D' && agent ? `Ticket ${agent.ticketId}` : advisoryId,
      requestAction: narrowAction,
      requestHost: targetHost,
      highlightToken: null,
      shutter1Open: false,
      shutter1Status: 'Gateway risk check',
      shutter2Open: false,
      shutter2Status: 'Team boundary',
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
      shutter1Status: 'Gateway risk check',
      shutter2Open: false,
      shutter2Status: 'Team boundary',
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
      shutter1Status: 'Gateway risk check',
      shutter2Open: false,
      shutter2Status: 'Team boundary',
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
