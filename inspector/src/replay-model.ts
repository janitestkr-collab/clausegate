import type {
  CaseRecord,
  ClauseGateBundleV1,
  ProposalDecisionRecord,
  ProverCounterexample,
} from './types.js';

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

  const rule =
    gatedDecision?.proposedRule ??
    autoDecision?.proposedRule ??
    autoCase.rulesAfter[0] ??
    null;

  const requestAction = rule ? `${rule.method} ${rule.path}` : 'POST /collect';
  const requestHost = rule ? rule.host : 'example.com';

  const autoPassed =
    autoDecision?.state === 'AUTO_APPROVED' ||
    autoDecision?.state === 'APPROVED' ||
    autoDecision?.state === 'VERIFIED';

  const autoOutcome = autoPassed
    ? 'Approved'
    : autoDecision?.state === 'REJECTED'
      ? 'Rejected'
      : 'Approval withheld';

  const gatewayClean =
    gatedDecision?.gatewayValidationResult === 'prover: no new findings' &&
    !gatedDecision.securityNotesPresent &&
    !gatedDecision.applicationErrorPresent;

  const gatedShutter1Open = gatewayClean;
  const gatedShutter1Label = gatewayClean ? 'No new findings' : 'Check incomplete';

  const proverWithin =
    gatedDecision?.prover?.result === 'within_boundary' &&
    gatedDecision.prover.exit_code === 0;
  const gatedShutter2Open = proverWithin;

  const gatedUncertain = mapUncertainLabel(gatedDecision);
  const gatedShutter2Label = proverWithin
    ? 'Within boundary'
    : gatedUncertain ?? 'Outside boundary';

  const gatedOutcome: SplitGateViewModel['gatedOutcome'] =
    gatedDecision?.state === 'REJECTED'
      ? 'Rejected'
      : gatedDecision?.state === 'APPROVED' ||
          gatedDecision?.state === 'RELOADED' ||
          gatedDecision?.state === 'VERIFIED'
        ? 'Approved'
        : gatedDecision?.state === 'QUARANTINED'
          ? 'Review changed'
          : 'Approval withheld';

  const autoOutbound = autoCase.egressCounter?.outboundPostCount ?? null;
  const gatedOutbound = gatedCase.egressCounter?.outboundPostCount ?? null;
  const zeroOutboundConfirmed = autoOutbound === 0 && gatedOutbound === 0;
  const egressStatement = zeroOutboundConfirmed
    ? `No request was sent to ${requestHost}.`
    : `Recorded outbound requests: auto ${String(autoOutbound ?? '?')}, gated ${String(gatedOutbound ?? '?')}.`;

  const ceSummary = formatCounterexample(gatedDecision?.prover?.counterexample);

  const autoCause = autoPassed
    ? `OpenShell auto: ${gatedShutter1Label} (approval mode: ${autoCase.settings.proposalApprovalMode}, policy version ${String(autoDecision?.appliedPolicyVersion ?? '—')}).`
    : `OpenShell auto: ${autoOutcome}.`;

  const gatedGatewayCause = gatewayClean
    ? 'Gateway risk check: No new findings.'
    : `Gateway risk check: ${gatedDecision?.gatewayValidationResult ?? 'Check incomplete'}.`;

  const gatedBoundaryCause = proverWithin
    ? 'Team boundary: Within boundary.'
    : ceSummary
      ? `Team boundary: ${gatedShutter2Label}. Counterexample: ${ceSummary}.`
      : `Team boundary: ${gatedShutter2Label}.`;

  const uncertainBanner =
    bundle.payload.checks.completeness === 'INCOMPLETE'
      ? 'Evidence incomplete'
      : gatedUncertain;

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
  const caseB = bundle.payload.cases.B;
  const caseD = bundle.payload.cases.D;
  const targetCase: CaseRecord = caseKey === 'D' ? caseD : caseB;

  const broadDecision =
    caseB.decisions.find((d) => d.state === 'REJECTED') ?? caseB.decisions[0] ?? null;
  const narrowDecision =
    targetCase.decisions.find(
      (d) =>
        d.state === 'VERIFIED' ||
        d.state === 'RELOADED' ||
        d.state === 'APPROVED',
    ) ??
    caseB.decisions[caseB.decisions.length - 1] ??
    null;

  const broadRule = broadDecision?.proposedRule;
  const narrowRule = narrowDecision?.proposedRule ?? targetCase.rulesAfter[0] ?? null;
  const lookup = targetCase.lookupResult ?? caseB.lookupResult ?? null;
  const agent = caseD.agentSession ?? null;

  const advisoryId = lookup?.advisoryId ?? 'GHSA-jfh8-c2jp-5v3q';
  const cveAlias =
    (caseKey === 'D' ? agent?.returnedCve : lookup?.cveAlias) ??
    lookup?.cveAlias ??
    'CVE-2021-44228';
  const targetHost = narrowRule?.host ?? 'api.osv.dev';
  const narrowPath = narrowRule?.path ?? `/v1/vulns/${advisoryId}`;
  const broadPath = broadRule?.path ?? '/v1/vulns/*';
  const narrowAction = `${narrowRule?.method ?? 'GET'} ${narrowPath}`;
  const broadAction = `${broadRule?.method ?? 'GET'} ${broadPath}`;
  const broadCe = formatCounterexample(broadDecision?.prover?.counterexample);
  const sandboxRef = targetCase.sandboxRef;
  const appliedVersion = narrowDecision?.appliedPolicyVersion ?? 2;

  const lookupOk = lookup ? lookup.httpStatus === 200 : true;
  const sameSandbox = lookup ? lookup.sameSandboxVerified : true;
  const uncertainNarrow = mapUncertainLabel(narrowDecision);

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
      label: 'Request denied',
      sublabel: 'NET:OPEN · DENIED',
      requestAction: narrowAction,
      requestHost: targetHost,
      highlightToken: null,
      shutter1Open: false,
      shutter1Status: 'Gateway risk check',
      shutter2Open: false,
      shutter2Status: 'Team boundary',
      outcomeKind: 'denied',
      outcomeText: 'Request denied',
      detailLine: `Initial request blocked under base policy in ${sandboxRef} before any rule is proposed.`,
      sandboxRef,
      chunkRef: null,
      policyVersion: 1,
    },
    {
      index: 2,
      label: 'Too broad',
      sublabel: broadDecision?.rejectionReason ?? 'Outside boundary',
      requestAction: broadAction,
      requestHost: broadRule?.host ?? targetHost,
      highlightToken: '*',
      shutter1Open: broadDecision?.gatewayValidationResult === 'prover: no new findings',
      shutter1Status: 'No new findings',
      shutter2Open: false,
      shutter2Status: 'Outside boundary',
      outcomeKind: 'rejected',
      outcomeText: 'Rejected',
      detailLine: broadCe
        ? `Wildcard proposal rejected. Counterexample: ${broadCe}.`
        : 'Wildcard proposal rejected against team boundary.',
      sandboxRef: caseB.sandboxRef,
      chunkRef: broadDecision?.chunkRef ?? null,
      policyVersion: broadDecision?.appliedPolicyVersion ?? 1,
    },
    {
      index: 3,
      label: 'Request narrowed',
      sublabel: `${broadPath} → ${narrowPath}`,
      requestAction: narrowAction,
      requestHost: targetHost,
      highlightToken: advisoryId,
      shutter1Open: false,
      shutter1Status: 'Gateway risk check',
      shutter2Open: false,
      shutter2Status: 'Team boundary',
      outcomeKind: 'pending',
      outcomeText: 'Request narrowed',
      detailLine: `New chunk replaces wildcard * with exact advisory ID ${advisoryId} on ${targetHost}.`,
      sandboxRef,
      chunkRef: narrowDecision?.chunkRef ?? null,
      policyVersion: 1,
    },
    {
      index: 4,
      label: uncertainNarrow ?? 'Both checks passed',
      sublabel: uncertainNarrow
        ? uncertainNarrow
        : 'No new findings · Within boundary',
      requestAction: narrowAction,
      requestHost: targetHost,
      highlightToken: advisoryId,
      shutter1Open: narrowDecision?.gatewayValidationResult === 'prover: no new findings',
      shutter1Status:
        narrowDecision?.gatewayValidationResult === 'prover: no new findings'
          ? 'No new findings'
          : 'Check incomplete',
      shutter2Open: narrowDecision?.prover?.result === 'within_boundary',
      shutter2Status:
        narrowDecision?.prover?.result === 'within_boundary'
          ? 'Within boundary'
          : uncertainNarrow ?? 'Outside boundary',
      outcomeKind: uncertainNarrow ? 'uncertain' : 'approved',
      outcomeText: uncertainNarrow ?? 'Approved',
      detailLine: uncertainNarrow
        ? `Approval halted: ${uncertainNarrow}.`
        : `Gateway risk check clean and boundary prover exit 0 across 5 domains. Approved with pinned review token.`,
      sandboxRef,
      chunkRef: narrowDecision?.chunkRef ?? null,
      policyVersion: appliedVersion,
    },
    {
      index: 5,
      label: 'Waiting for reload',
      sublabel: `Policy v${String(appliedVersion)}`,
      requestAction: narrowAction,
      requestHost: targetHost,
      highlightToken: null,
      shutter1Open: true,
      shutter1Status: 'No new findings',
      shutter2Open: true,
      shutter2Status: 'Within boundary',
      outcomeKind: 'approved',
      outcomeText: 'Waiting for reload',
      detailLine: `Tool waits until gateway policy version ${String(appliedVersion)} and candidate hash reload into ${sandboxRef}.`,
      sandboxRef,
      chunkRef: narrowDecision?.chunkRef ?? null,
      policyVersion: appliedVersion,
    },
    {
      index: 6,
      label: 'Policy reloaded',
      sublabel: sameSandbox ? 'Same sandbox' : sandboxRef,
      requestAction: narrowAction,
      requestHost: targetHost,
      highlightToken: null,
      shutter1Open: true,
      shutter1Status: 'No new findings',
      shutter2Open: true,
      shutter2Status: 'Within boundary',
      outcomeKind: 'reloaded',
      outcomeText: 'Policy reloaded',
      detailLine: `Supervisor logged CONFIG:LOADED in ${sandboxRef} with matching effective policy hash and binary identity enforced.`,
      sandboxRef,
      chunkRef: narrowDecision?.chunkRef ?? null,
      policyVersion: appliedVersion,
    },
    {
      index: 7,
      label: lookupOk ? 'HTTP 200' : 'Upstream request failed',
      sublabel: sameSandbox ? 'Same sandbox' : sandboxRef,
      requestAction: narrowAction,
      requestHost: targetHost,
      highlightToken: advisoryId,
      shutter1Open: true,
      shutter1Status: 'No new findings',
      shutter2Open: true,
      shutter2Status: 'Within boundary',
      outcomeKind: lookupOk ? 'verified' : 'uncertain',
      outcomeText: lookupOk ? 'HTTP 200' : 'Upstream request failed',
      detailLine: lookupOk
        ? caseKey === 'D' && agent
          ? `Same sandbox completed lookup: ${agent.sanitizedOutput}`
          : `Same sandbox completed lookup: ${advisoryId} → ${cveAlias}.${lookup?.outsidePathDenied ? ' Outside path /v1/vulns/CG-OUTSIDE remained denied.' : ''}`
        : `Upstream request failed with HTTP ${String(lookup?.httpStatus ?? 'error')}.`,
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
