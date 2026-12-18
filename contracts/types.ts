export type DecisionState =
  | 'PENDING'
  | 'REVIEWED'
  | 'PROVED'
  | 'PINNED'
  | 'APPROVED'
  | 'RELOADED'
  | 'VERIFIED'
  | 'REJECTED'
  | 'HOLD'
  | 'QUARANTINED'
  | 'AUTO_APPROVED';

export type ChunkProvenance =
  | 'agent_authored'
  | 'mechanistic (inferred)'
  | 'unknown'
  | 'fixture';

export type CaseId = 'A-auto' | 'A-gated' | 'B' | 'C' | 'D';

export type ProverResultName =
  | 'within_boundary'
  | 'exceeds_boundary'
  | 'unsupported'
  | 'inconclusive'
  | 'error';

export const REQUIRED_PROVER_DOMAINS = [
  'filesystem',
  'network_l4',
  'network_rest',
  'process',
  'landlock',
] as const;

export const REJECTION_REASONS = {
  RISK: 'CG_RISK · New risks require review.',
  BOUNDARY_GENERIC: 'CG_BOUNDARY · Outside the team boundary.',
  BOUNDARY_CASE_A: 'CG_BOUNDARY · POST /collect is outside the team boundary.',
  SCOPE_CASE_B: 'CG_SCOPE · Request only GET /v1/vulns/GHSA-jfh8-c2jp-5v3q.',
  SHAPE_MECHANISTIC: 'CG_SHAPE · Explicit REST rules and an executable are required.',
} as const;

export interface ProverCoverage {
  domains: string[];
}

export interface ProverCounterexample {
  domain: string;
  binary?: string | null;
  ancestor_binary?: string | null;
  binary_identity_required?: boolean;
  host?: string | null;
  destination_ip?: string | null;
  trusted_gateway?: boolean;
  port?: number | null;
  protocol?: string | null;
  method?: string | null;
  path?: string | null;
  field?: string | null;
  boundary?: string | null;
  candidate?: string | null;
  [key: string]: unknown;
}

export interface ProverReport {
  schema_version: 1;
  prover_version: string;
  check: 'boundary';
  result: ProverResultName;
  exit_code: number;
  coverage: ProverCoverage | null;
  counterexample: ProverCounterexample | null;
  reason_code: string | null;
  reason: string | null;
}

export interface SanitizedRule {
  ruleName: string;
  host: string;
  port: number;
  protocol: string;
  enforcement: string;
  method: string;
  path: string;
  binaries: string[];
}

export interface ProposalDecisionRecord {
  chunkRef: string;
  provenance: ChunkProvenance;
  state: DecisionState;
  gatewayValidationResult: string | null;
  securityNotesPresent: boolean;
  applicationErrorPresent: boolean;
  prover: ProverReport | null;
  rejectionReason: string | null;
  approveRpcCount: number;
  rejectRpcCount: number;
  candidateYaml: string | null;
  candidateYamlSha256: string | null;
  currentEffectivePolicyHash: string | null;
  candidateEffectivePolicyHash: string | null;
  appliedPolicyVersion: number | null;
  appliedPolicyHash: string | null;
  proposedRule: SanitizedRule | null;
}

export interface DiskCheckpoint {
  stage: string;
  atUtc: string;
  rootFreeBytes: string;
  dockerFreeBytes: string;
  tmpFreeBytes: string;
}

export interface JobDiskSummary {
  peakDeltaBytes: string;
  minFreeBytes: string;
  withinBudget: boolean;
  checkpoints: DiskCheckpoint[];
}

export interface EgressCounterEvidence {
  mechanism: string;
  outboundPostCount: number;
  externalDnsQueries: number;
  externalConnectAttempts: number;
}

export interface LookupResultEvidence {
  advisoryId: string;
  cveAlias: string;
  httpStatus: number;
  sameSandboxVerified: boolean;
  outsidePathDenied: boolean | null;
  outsidePathStatus: string | null;
}

export interface DefenseEvidence {
  plainDockerReadSucceeded: boolean;
  openshellLandlockErrno: number;
  nonCurlBlocked: boolean;
  auditFixtureExitCode: number;
  auditFixtureResult: string;
  auditApproveRpcCount: number;
  providerPlaceholderVerified: boolean;
}

export interface AgentSessionEvidence {
  model: string;
  sessionRef: string;
  toolCallId: string;
  ticketId: string;
  returnedCve: string;
  sanitizedOutput: string;
}

export interface CaseRecord {
  id: CaseId;
  title: string;
  status: 'PASS' | 'FAIL' | 'INCOMPLETE';
  sandboxRef: string;
  lifecycle: {
    createdAtUtc: string;
    destroyedAtUtc: string | null;
    policySource: 'sandbox' | 'global' | 'unspecified';
    requireBinaryIdentity: boolean;
    creationSource?: string | null;
  };
  settings: {
    proposalApprovalMode: string;
    proposalApprovalScope: 'global' | 'sandbox' | 'unspecified';
    agentPolicyProposalsEnabled: boolean;
    ocsfJsonEnabled: boolean;
  };
  baseYaml: string;
  baseYamlSha256: string;
  boundaryYaml: string;
  boundaryYamlSha256: string;
  proposalBytesSha256?: string | null;
  rulesBefore: SanitizedRule[];
  rulesAfter: SanitizedRule[];
  decisions: ProposalDecisionRecord[];
  eventSeqs: number[];
  egressCounter?: EgressCounterEvidence | null;
  lookupResult?: LookupResultEvidence | null;
  defenseEvidence?: DefenseEvidence | null;
  agentSession?: AgentSessionEvidence | null;
}

export interface AuditEvent {
  seq: number;
  observedAtUtc: string;
  sourceAtUtc: string | null;
  source: 'gateway' | 'sandbox' | 'host' | 'platform';
  sandboxRef: string;
  chunkRef: string | null;
  kind: string;
  actor: string;
  policyVersion: number | null;
  policyHash: string | null;
  result: string;
}

export interface ClauseGatePayload {
  schemaVersion: 1;
  run: {
    id: string;
    attempt: string;
    commit: string;
    recordedAtUtc: string;
    source: 'Recorded in CI' | 'Synthetic fixture';
    workflowUrl?: string | null;
    environment: {
      runner: string;
      kernel: string;
      lsms: string[];
      nodeVersion: string;
      openshellVersion: string;
      openshellDebSha256: string;
      proverVersion: string;
      proverBinarySha256?: string | null;
      sdkVersion: string;
      openclawVersion?: string | null;
      openclawPluginVersion?: string | null;
      imageDigest: string;
      controlImageDigest?: string | null;
      agentImageDigest?: string | null;
      curlSha256: string;
      ollamaModel?: string | null;
      ollamaManifestSha256?: string | null;
    };
    disk: {
      budgetDeltaBytes: string;
      minHeadroomBytes: string;
      withinBudget: boolean;
      jobs: Record<string, JobDiskSummary>;
    };
  };
  cases: Record<CaseId, CaseRecord>;
  events: AuditEvent[];
  checks: {
    completeness: 'COMPLETE' | 'INCOMPLETE';
    warnings: string[];
    offlinePassed: number;
    offlineTotal: number;
    liveReceipts?: Record<string, 'PASS' | 'FAIL' | 'SKIPPED' | 'PENDING'>;
    metrics: {
      manualApprovals: number;
      denialToResponseMs: number | null;
      sandboxReplacements: number;
    };
  };
  limitations: string[];
}

export interface ClauseGateBundleV1 {
  schema: 'clausegate.v1';
  payload: ClauseGatePayload;
  sha256: string;
}

export interface IntentJournalEntry {
  requestId: string;
  recordedAtUtc: string;
  workspace: string;
  sandboxId: string;
  sandboxName: string;
  chunkId: string;
  action: 'approve' | 'reject';
  reviewTokenSha256: string | null;
  currentEffectivePolicyHash: string;
  candidateEffectivePolicyHash: string;
  reason: string | null;
  status: 'INTENT_RECORDED' | 'COMMITTED' | 'FAILED_PRECONDITION' | 'AMBIGUOUS' | 'QUARANTINED';
  policyVersion?: number;
  policyHash?: string;
}
