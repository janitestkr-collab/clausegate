import path from 'node:path';
import type {
  ExecResult,
  Health,
  ProviderRef,
  SandboxConfig,
  SandboxRef,
  WatchEvent,
} from '@ai-openshell/sdk';
import {
  NetworkAccessPreset,
  NetworkEnforcementMode,
  NetworkTlsMode,
  PolicyStatus,
  type ApproveDraftChunkResponse,
  type GetDraftPolicyResponse,
  type GetSandboxPolicyStatusResponse,
  type NetworkEndpoint,
  type NetworkPolicyRule,
  type PolicyChunk,
  type RejectDraftChunkResponse,
  type SandboxPolicy,
} from '@ai-openshell/sdk/raw';
import {
  REQUIRED_PROVER_DOMAINS,
  type ProverReport,
} from '../../contracts/types.js';
import type { ProverEvaluation, ProverRunner } from '../../host/prover.js';
import type { GatewayAdapter } from '../../host/sdk-adapter.js';
import { EXACT_CLEAN_VALIDATION } from '../../host/engine.js';

export const BOUNDARY_FILE_PATH = path.resolve(process.cwd(), 'contracts/boundary.yaml');
export const BASE_FILE_PATH = path.resolve(process.cwd(), 'contracts/base.yaml');

export function makeBasePolicy(extraNetwork: Record<string, NetworkPolicyRule> = {}): SandboxPolicy {
  return {
    $typeName: 'openshell.sandbox.v1.SandboxPolicy',
    version: 1,
    filesystem: {
      $typeName: 'openshell.sandbox.v1.FilesystemPolicy',
      includeWorkdir: false,
      readOnly: ['/usr', '/lib', '/lib64', '/bin', '/etc', '/proc', '/dev/urandom'],
      readWrite: ['/sandbox', '/agent', '/tmp', '/dev/null'],
    },
    landlock: {
      $typeName: 'openshell.sandbox.v1.LandlockPolicy',
      compatibility: 'hard_requirement',
    },
    process: {
      $typeName: 'openshell.sandbox.v1.ProcessPolicy',
      runAsUser: 'sandbox',
      runAsGroup: 'sandbox',
    },
    networkPolicies: { ...extraNetwork },
    networkMiddlewares: {},
    providerCredentialRules: {},
    endpointSettings: [],
  };
}

export function makeRestEndpoint(overrides: Partial<NetworkEndpoint> = {}): NetworkEndpoint {
  return {
    $typeName: 'openshell.sandbox.v1.NetworkEndpoint',
    host: 'api.osv.dev',
    port: 443,
    ports: [443],
    protocol: 'rest',
    tls: NetworkTlsMode.UNSPECIFIED,
    enforcement: NetworkEnforcementMode.ENFORCE,
    access: NetworkAccessPreset.UNSPECIFIED,
    rules: [
      {
        $typeName: 'openshell.sandbox.v1.L7Rule',
        allow: {
          $typeName: 'openshell.sandbox.v1.L7Allow',
          method: 'GET',
          path: '/v1/vulns/GHSA-jfh8-c2jp-5v3q',
          command: '',
          query: {},
          operationType: '',
          operationName: '',
          fields: [],
          params: {},
        },
      },
    ],
    allowedIps: [],
    denyRules: [],
    allowEncodedSlash: false,
    persistedQueries: '',
    graphqlPersistedQueries: {},
    graphqlMaxBodyBytes: 0,
    path: '',
    websocketCredentialRewrite: false,
    requestBodyCredentialRewrite: false,
    advisorProposed: true,
    credentialSigning: '',
    signingService: '',
    signingRegion: '',
    jsonRpcMaxBodyBytes: 0,
    allowUninspectedCredentials: false,
    providerCredentialed: false,
    tokenGrantOwner: '',
    forwardRequestId: false,
    forwardTraceContext: false,
    ...overrides,
  };
}

export function makeRule(
  ruleName: string,
  endpointOverrides: Partial<NetworkEndpoint> = {},
  binaries: string[] = ['/usr/bin/curl'],
): NetworkPolicyRule {
  return {
    $typeName: 'openshell.sandbox.v1.NetworkPolicyRule',
    name: ruleName,
    endpoints: [makeRestEndpoint(endpointOverrides)],
    binaries: binaries.map((p) => ({
      $typeName: 'openshell.sandbox.v1.NetworkBinary',
      path: p,
    })),
  };
}

export function makeChunk(overrides: Partial<PolicyChunk> = {}): PolicyChunk {
  const ruleName = overrides.ruleName ?? 'cg_one';
  const proposedRule = overrides.proposedRule ?? makeRule(ruleName);
  const currentEffectivePolicy = overrides.currentEffectivePolicy ?? makeBasePolicy();
  const candidateEffectivePolicy =
    'candidateEffectivePolicy' in overrides
      ? overrides.candidateEffectivePolicy
      : makeBasePolicy({ [ruleName]: proposedRule });

  return {
    $typeName: 'openshell.v1.PolicyChunk',
    id: overrides.id ?? '11111111-1111-4111-8111-111111111111',
    status: overrides.status ?? 'pending',
    ruleName,
    proposedRule,
    rationale: overrides.rationale ?? 'Look up single advisory',
    securityNotes: overrides.securityNotes ?? '',
    confidence: overrides.confidence ?? 0.9,
    denialSummaryIds: overrides.denialSummaryIds ?? [],
    stage: overrides.stage ?? 'initial',
    supersedesChunkId: overrides.supersedesChunkId ?? '',
    hitCount: overrides.hitCount ?? 1,
    binary: overrides.binary ?? '/usr/bin/curl',
    validationResult: overrides.validationResult ?? EXACT_CLEAN_VALIDATION,
    rejectionReason: overrides.rejectionReason ?? '',
    applicationError: overrides.applicationError ?? '',
    reviewToken: overrides.reviewToken ?? 'tok-pin-001',
    currentEffectivePolicyHash:
      overrides.currentEffectivePolicyHash ?? 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    candidateEffectivePolicyHash:
      overrides.candidateEffectivePolicyHash ?? 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
    currentEffectivePolicy,
    candidateEffectivePolicy,
  };
}

export function makeSandboxRef(overrides: Partial<SandboxRef> = {}): SandboxRef {
  return {
    id: 'sb-uuid-001',
    name: 'cg-test-sb',
    workspace: 'default',
    phase: 'ready',
    labels: {},
    resourceVersion: '1',
    serviceUrls: {},
    restartCount: 0,
    ...overrides,
  };
}

export function makeSandboxConfig(overrides: Partial<SandboxConfig> = {}): SandboxConfig {
  return {
    policy: makeBasePolicy(),
    version: 1,
    policyHash: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    settings: {
      proposal_approval_mode: {
        scope: 'global',
        value: {
          $typeName: 'openshell.sandbox.v1.SettingValue',
          value: { case: 'stringValue', value: 'manual' },
        },
      },
      agent_policy_proposals_enabled: {
        scope: 'global',
        value: {
          $typeName: 'openshell.sandbox.v1.SettingValue',
          value: { case: 'boolValue', value: true },
        },
      },
    },
    configRevision: '10',
    policySource: 'sandbox',
    globalPolicyVersion: 0,
    providerEnvRevision: '1',
    ...overrides,
  };
}

export function makeProverReport(overrides: Partial<ProverReport> = {}): ProverReport {
  return {
    schema_version: 1,
    prover_version: '0.1.12',
    check: 'boundary',
    result: 'within_boundary',
    exit_code: 0,
    coverage: { domains: [...REQUIRED_PROVER_DOMAINS] },
    counterexample: null,
    reason_code: null,
    reason: null,
    ...overrides,
  };
}

export class MockProverRunner implements ProverRunner {
  calls = 0;
  binarySha256: string | null = 'e'.repeat(64);
  handler: (candidateYaml: string, boundaryPath: string) => Promise<ProverEvaluation>;

  constructor(
    handler?: (candidateYaml: string, boundaryPath: string) => Promise<ProverEvaluation>,
  ) {
    this.handler =
      handler ??
      (async (_cand, _boundary) => ({
        status: 'WITHIN_BOUNDARY',
        report: makeProverReport(),
        candidateSha256: 'c'.repeat(64),
        boundarySha256: 'd'.repeat(64),
        proverBinarySha256: this.binarySha256,
      }));
  }

  async getBinarySha256(): Promise<string | null> {
    return this.binarySha256;
  }

  async checkBoundary(candidateYaml: string, boundaryPath: string): Promise<ProverEvaluation> {
    this.calls += 1;
    return this.handler(candidateYaml, boundaryPath);
  }
}

export function ingestConfiguredRbi(
  logs: { ingest: (ev: WatchEvent, fallbackSandboxId: string) => void },
  sandboxId = 'sb-uuid-001',
): void {
  logs.ingest(
    {
      kind: 'log',
      cursor: `cur-rbi-${sandboxId}`,
      line: {
        sandboxId,
        timestampMs: Date.now(),
        level: 'INFO',
        target: 'ocsf',
        source: 'sandbox',
        message: 'CONFIG:CONFIGURED [source:proto require_binary_identity:true]',
        fields: { source: 'proto', require_binary_identity: 'true' },
      },
    },
    sandboxId,
  );
}

export class MockGatewayAdapter implements GatewayAdapter {
  sandboxes: SandboxRef[];
  config: SandboxConfig;
  providers: ProviderRef[] = [];
  chunks: PolicyChunk[] = [];
  policyStatus: Pick<GetSandboxPolicyStatusResponse, 'revision' | 'activeVersion'>;

  approveCalls: Array<{
    workspace: string;
    sandboxName: string;
    chunkId: string;
    reviewToken: string;
    requestId: string;
  }> = [];
  rejectCalls: Array<{
    workspace: string;
    sandboxName: string;
    chunkId: string;
    reason: string;
    requestId: string;
  }> = [];
  getDraftPolicyCalls: Array<{ statusFilter: string }> = [];
  getSandboxPolicyStatusCalls = 0;

  onApprove?: (input: {
    workspace: string;
    sandboxName: string;
    chunkId: string;
    reviewToken: string;
    requestId: string;
  }) => Promise<Pick<ApproveDraftChunkResponse, 'policyVersion' | 'policyHash'>>;

  onReject?: (input: {
    workspace: string;
    sandboxName: string;
    chunkId: string;
    reason: string;
    requestId: string;
  }) => Promise<RejectDraftChunkResponse | Record<string, never>>;

  constructor(initial?: {
    sandboxes?: SandboxRef[];
    config?: SandboxConfig;
    chunks?: PolicyChunk[];
  }) {
    this.sandboxes = initial?.sandboxes ?? [makeSandboxRef()];
    this.config = initial?.config ?? makeSandboxConfig();
    this.chunks = initial?.chunks ?? [];
    this.policyStatus = {
      activeVersion: 2,
      revision: {
        $typeName: 'openshell.v1.SandboxPolicyRevision',
        version: 2,
        policyHash: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
        status: PolicyStatus.LOADED,
        loadError: '',
        provenance: {},
      },
    };
  }

  async health(): Promise<Health> {
    return { status: 'healthy', version: '0.1.12' };
  }

  async listSandboxes(workspace: string): Promise<SandboxRef[]> {
    return this.sandboxes.filter((s) => s.workspace === workspace);
  }

  async getSandboxConfig(_workspace: string, _sandboxName: string): Promise<SandboxConfig> {
    return this.config;
  }

  async listSandboxProviders(_workspace: string, _sandboxName: string): Promise<ProviderRef[]> {
    return this.providers;
  }

  async getDraftPolicy(
    _workspace: string,
    _sandboxName: string,
    statusFilter: 'pending' | 'approved' | 'rejected' | '',
  ): Promise<Pick<GetDraftPolicyResponse, 'chunks' | 'draftVersion'>> {
    this.getDraftPolicyCalls.push({ statusFilter });
    const filtered = statusFilter
      ? this.chunks.filter((c) => c.status === statusFilter)
      : [...this.chunks];
    return { chunks: filtered, draftVersion: 1n };
  }

  async approveDraftChunk(input: {
    workspace: string;
    sandboxName: string;
    chunkId: string;
    reviewToken: string;
    requestId: string;
  }): Promise<Pick<ApproveDraftChunkResponse, 'policyVersion' | 'policyHash'>> {
    this.approveCalls.push(input);
    if (this.onApprove) {
      return this.onApprove(input);
    }
    const ch = this.chunks.find((c) => c.id === input.chunkId);
    if (ch) {
      ch.status = 'approved';
      this.config = {
        ...this.config,
        version: 2,
        policyHash: ch.candidateEffectivePolicyHash,
        policy: ch.candidateEffectivePolicy,
      };
    }
    return {
      policyVersion: 2,
      policyHash: ch?.candidateEffectivePolicyHash ?? 'b'.repeat(64),
    };
  }

  async rejectDraftChunk(input: {
    workspace: string;
    sandboxName: string;
    chunkId: string;
    reason: string;
    requestId: string;
  }): Promise<RejectDraftChunkResponse | Record<string, never>> {
    this.rejectCalls.push(input);
    if (this.onReject) {
      return this.onReject(input);
    }
    const ch = this.chunks.find((c) => c.id === input.chunkId);
    if (ch) {
      ch.status = 'rejected';
      ch.rejectionReason = input.reason;
    }
    return {};
  }

  async getSandboxPolicyStatus(
    _workspace: string,
    _sandboxName: string,
    _version: number,
  ): Promise<Pick<GetSandboxPolicyStatusResponse, 'revision' | 'activeVersion'>> {
    this.getSandboxPolicyStatusCalls += 1;
    return this.policyStatus;
  }

  async *watchLogs(): AsyncIterable<WatchEvent> {
    // Offline tests feed LogStreamCollector directly
  }

  async execInSandbox(): Promise<ExecResult> {
    return { exitCode: 0, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0) };
  }
}
