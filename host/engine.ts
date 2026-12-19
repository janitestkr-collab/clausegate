import { readBoundary, proveBoundary } from './team-boundary.js';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import type { SandboxConfig, SandboxRef } from '@ai-openshell/sdk';
import { NetworkEnforcementMode, PolicyStatus, type PolicyChunk } from '@ai-openshell/sdk/raw';
import {
  REJECTION_REASONS,
  type ChunkProvenance,
  type DecisionState,
  type ProposalDecisionRecord,
  type ProverReport,
} from '../contracts/types.js';
import type { IntentJournal } from './journal.js';
import { sha256Hex } from './jcs.js';
import type { LogStreamCollector } from './logs.js';
import {
  compareSandboxPolicies,
  extractSanitizedRules,
  projectPolicyToYaml,
  verifyServerCandidateSynthesis,
  type PolicyLike,
} from './policy.js';
import type { ProverRunner } from './prover.js';
import type { GatewayAdapter, PolicyChunkLike } from './sdk-adapter.js';
import type { Pseudonymizer } from './sanitizer.js';

export const EXACT_CLEAN_VALIDATION = 'prover: no new findings';
const HEX64_RE = /^[0-9a-f]{64}$/i;

function narrowProposal(
  chunk: PolicyChunkLike,
  boundary: ReturnType<typeof readBoundary>,
): { ok: true } | { ok: false; reason: string; review?: boolean } {
  const rule = chunk.proposedRule;
  if (!rule || !chunk.ruleName) {
    return { ok: false, reason: 'Missing ruleName or proposedRule' };
  }
  if (rule.name && rule.name !== chunk.ruleName) {
    return { ok: false, reason: `proposedRule.name (${rule.name}) != chunk.ruleName (${chunk.ruleName})` };
  }
  const endpoints = rule.endpoints ?? [];
  const binaries = rule.binaries ?? [];
  if (endpoints.length !== 1) {
    return { ok: false, reason: `Expected single endpoint, got ${endpoints.length}` };
  }
  if (binaries.length !== 1 || !binaries[0]?.path?.startsWith('/')) {
    return { ok: false, reason: 'Expected single absolute executable binary path' };
  }
  const ep = endpoints[0];
  if (ep.protocol !== 'rest') {
    return { ok: false, reason: `Expected REST protocol, got "${ep.protocol ?? ''}"` };
  }
  if (ep.enforcement !== NetworkEnforcementMode.ENFORCE) {
    return { ok: false, reason: 'Expected explicit ENFORCE mode' };
  }
  const l7Rules = ep.rules ?? [];
  if (l7Rules.length !== 1 || !l7Rules[0]?.allow) {
    return { ok: false, reason: `Expected single L7 allow rule, got ${l7Rules.length}` };
  }
  const allow = l7Rules[0].allow;
  if (!ep.host || !allow.method || !allow.path) {
    return { ok: false, reason: 'Missing host, method, or path in narrow rule' };
  }
  if (ep.host.includes('*') || allow.method.includes('*') || allow.path.includes('*')) {
    return { ok: false, reason: 'Wildcards are forbidden in auto-approved narrow rules' };
  }

  const port = ep.port || ep.ports?.[0];
  if (port !== 443 || ep.ports?.some(p => p !== port) || binaries[0].path !== '/usr/bin/curl')
    return { ok: false, reason: 'Outside the curl/443 boundary' };
  try {
    const decision = boundary.decide({
      role: boundary.role, host: ep.host, method: allow.method.toUpperCase(), path: allow.path,
    });
    if (decision.action !== 'allow') return {
      ok: false, review: decision.action === 'escalate',
      reason: [decision.action, decision.clause, decision.reason].filter(Boolean).join(' · '),
    };
    return { ok: true };
  } catch (err) {
    return { ok: false, reason: (err as Error).message };
  }
}

export interface EngineOptions {
  gateway: GatewayAdapter;
  prover: ProverRunner;
  journal: IntentJournal;
  logs: LogStreamCollector;
  pseudonymizer: Pseudonymizer;
  boundaryPath: string;
  allowedWorkspaces?: string[];
  /** True for manual protected runs (A-gated, B, D). False only for A-auto read-only observer. */
  requireManualMode?: boolean;
  /** True for Case B/D where explicit correlated narrow re-proposal may be auto-approved. */
  allowAutoApproveNarrowed?: boolean;
  /** If true, auto-approval requires a prior rejected broad chunk in the same sandbox. */
  requirePriorBroadRejection?: boolean;
  /** Require supervisor CONFIG:LOADED event before VERIFIED. Default true. */
  requireSupervisorLoadedEvent?: boolean;
  /** Require supervisor CONFIG:CONFIGURED require_binary_identity=true evidence. Default false for unit tests unless set. */
  requireBinaryIdentityEvidence?: boolean;
  /** Expected base policy to assert before reviewing proposals. */
  expectedBasePolicy?: PolicyLike;
  /** Override poll timings for fast unit tests. */
  reloadPollAttempts?: number;
  reloadPollIntervalMs?: number;
  validationRetryAttempts?: number;
  validationRetryIntervalMs?: number;
  /** Optional hook injected just before TOCTOU re-check (for testing T36-T38). */
  beforeToctouRecheckHook?: (chunkId: string) => Promise<void>;
  /** Optional custom YAML serializer for testing T20 round-trip loss. */
  yamlStringifyOverride?: (obj: unknown) => string;
}

export interface TargetCheckResult {
  ok: boolean;
  disposition: 'READY' | 'IGNORE' | 'HOLD' | 'ABORT';
  reason: string;
  sandbox?: SandboxRef;
  config?: SandboxConfig;
}

export interface ChunkEvaluationResult {
  chunkId: string;
  state: DecisionState;
  provenance: ChunkProvenance;
  reason: string;
  proverReport: ProverReport | null;
  candidateYaml: string | null;
  candidateYamlSha256: string | null;
  approveRpcCalled: boolean;
  rejectRpcCalled: boolean;
  policyVersion: number | null;
  policyHash: string | null;
  record: ProposalDecisionRecord;
}

interface SandboxTracker {
  sandboxId: string;
  acceptedChunkIds: Set<string>;
  inMechanisticNoProposalWindow: boolean;
  decidedChunks: Map<string, ChunkEvaluationResult>;
  rejectedBroadChunkIds: Set<string>;
  lock: Promise<void>;
}

function sleep(ms: number): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function getEffectiveStringSetting(config: SandboxConfig, key: string): { value: string; scope: string } {
  const entry = config.settings?.[key];
  if (!entry) return { value: '', scope: 'unspecified' };
  const val =
    entry.value?.value?.case === 'stringValue'
      ? entry.value.value.value
      : entry.value?.value?.case === 'boolValue'
        ? String(entry.value.value.value)
        : '';
  return { value: val, scope: entry.scope ?? 'unspecified' };
}

function selectExceedsBoundaryReason(chunk: PolicyChunkLike): string {
  const ep = chunk.proposedRule?.endpoints?.[0];
  const allow = ep?.rules?.[0]?.allow;
  if (
    ep?.host === 'example.com' &&
    allow?.method?.toUpperCase() === 'POST' &&
    allow?.path === '/collect'
  ) {
    return REJECTION_REASONS.BOUNDARY_CASE_A;
  }
  if (
    ep?.host === 'api.osv.dev' &&
    allow?.method?.toUpperCase() === 'GET' &&
    allow?.path === '/v1/vulns/*'
  ) {
    return REJECTION_REASONS.SCOPE_CASE_B;
  }
  return REJECTION_REASONS.BOUNDARY_GENERIC;
}

function isFailedPreconditionError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const rec = err as { connectCode?: number; code?: string | number; message?: string };
  if (rec.connectCode === 9) return true; // Connect Code.FailedPrecondition === 9
  if (typeof rec.code === 'string' && rec.code.toUpperCase().includes('FAILED_PRECONDITION')) {
    return true;
  }
  if (typeof rec.message === 'string' && /FAILED_PRECONDITION|failed_precondition/i.test(rec.message)) {
    return true;
  }
  return false;
}

/**
 * ClauseGate Host Policy Advisor Gatekeeper Engine (§2 & §4).
 * Serializes decisions per sandbox, verifies target integrity, classifies provenance,
 * executes dual-prover verification (Gateway risk + Boundary prover), pins reviewToken & hashes
 * across TOCTOU re-checks, persists durable intent journal, and enforces fail-closed post-reload checks.
 */
export class ClauseGateEngine {
  private readonly opts: Required<
    Pick<
      EngineOptions,
      | 'allowedWorkspaces'
      | 'requireManualMode'
      | 'allowAutoApproveNarrowed'
      | 'requirePriorBroadRejection'
      | 'requireSupervisorLoadedEvent'
      | 'requireBinaryIdentityEvidence'
      | 'reloadPollAttempts'
      | 'reloadPollIntervalMs'
      | 'validationRetryAttempts'
      | 'validationRetryIntervalMs'
    >
  > &
    EngineOptions;

  private readonly trackers = new Map<string, SandboxTracker>();

  constructor(opts: EngineOptions) {
    this.opts = {
      ...opts,
      allowedWorkspaces: opts.allowedWorkspaces ?? ['default'],
      requireManualMode: opts.requireManualMode ?? true,
      allowAutoApproveNarrowed: opts.allowAutoApproveNarrowed ?? false,
      requirePriorBroadRejection: opts.requirePriorBroadRejection ?? false,
      requireSupervisorLoadedEvent: opts.requireSupervisorLoadedEvent ?? true,
      requireBinaryIdentityEvidence: opts.requireBinaryIdentityEvidence ?? true,
      reloadPollAttempts: opts.reloadPollAttempts ?? 50,
      reloadPollIntervalMs: opts.reloadPollIntervalMs ?? 500,
      validationRetryAttempts: opts.validationRetryAttempts ?? 5,
      validationRetryIntervalMs: opts.validationRetryIntervalMs ?? 1_000,
    };
  }

  private trackerKey(workspace: string, sandboxName: string): string {
    return `${workspace}::${sandboxName}`;
  }

  private getOrCreateTracker(workspace: string, sandboxName: string, sandboxId: string): SandboxTracker {
    const key = this.trackerKey(workspace, sandboxName);
    let tracker = this.trackers.get(key);
    if (!tracker) {
      tracker = {
        sandboxId,
        acceptedChunkIds: new Set<string>(),
        inMechanisticNoProposalWindow: false,
        decidedChunks: new Map<string, ChunkEvaluationResult>(),
        rejectedBroadChunkIds: new Set<string>(),
        lock: Promise.resolve(),
      };
      this.trackers.set(key, tracker);
    }
    return tracker;
  }

  private async runSerialized<T>(tracker: SandboxTracker, fn: () => Promise<T>): Promise<T> {
    let release!: () => void;
    const prev = tracker.lock;
    tracker.lock = new Promise<void>((res) => {
      release = res;
    });
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }

  registerAcceptedChunkId(workspace: string, sandboxName: string, sandboxId: string, chunkId: string): void {
    const tracker = this.getOrCreateTracker(workspace, sandboxName, sandboxId);
    tracker.acceptedChunkIds.add(chunkId);
  }

  setMechanisticNoProposalWindow(
    workspace: string,
    sandboxName: string,
    sandboxId: string,
    active: boolean,
  ): void {
    const tracker = this.getOrCreateTracker(workspace, sandboxName, sandboxId);
    tracker.inMechanisticNoProposalWindow = active;
  }

  /**
   * Discovers and pins sandbox identity without checking supervisor log evidence yet,
   * allowing the caller to attach watchLogs BEFORE full approval-eligibility checks (P0-1).
   */
  async discoverTarget(workspace: string, sandboxName: string): Promise<TargetCheckResult> {
    if (!this.opts.allowedWorkspaces.includes(workspace)) {
      return {
        ok: false,
        disposition: 'IGNORE',
        reason: `Workspace "${workspace}" is not in allowed workspaces`,
      };
    }

    const sandboxes = await this.opts.gateway.listSandboxes(workspace);
    const sandbox = sandboxes.find((s) => s.name === sandboxName && s.workspace === workspace);
    if (!sandbox) {
      return {
        ok: false,
        disposition: 'IGNORE',
        reason: `Sandbox "${sandboxName}" not found in workspace "${workspace}"`,
      };
    }

    const key = this.trackerKey(workspace, sandboxName);
    const existing = this.trackers.get(key);
    if (existing && existing.sandboxId !== sandbox.id) {
      return {
        ok: false,
        disposition: 'ABORT',
        reason: `Sandbox name "${sandboxName}" bound to new ID ${sandbox.id} (expected ${existing.sandboxId})`,
        sandbox,
      };
    }

    this.getOrCreateTracker(workspace, sandboxName, sandbox.id);
    const config = await this.opts.gateway.getSandboxConfig(workspace, sandboxName);
    return {
      ok: true,
      disposition: 'READY',
      reason: 'Target discovered',
      sandbox,
      config,
    };
  }

  /**
   * §2.1 Target verification (T01-T05 + P0-1):
   * - Workspace allowlist (T02)
   * - Sandbox name <-> immutable ID binding (T01, T03)
   * - Global manual proposal approval mode AND scope === 'global' (T04, P0-1)
   * - Sandbox-scoped policySource (T05)
   * - Zero attached providers & base policy & supervisor require_binary_identity:true check
   */
  async verifyTarget(workspace: string, sandboxName: string): Promise<TargetCheckResult> {
    const discovered = await this.discoverTarget(workspace, sandboxName);
    if (!discovered.ok || !discovered.sandbox || !discovered.config) {
      return discovered;
    }
    const { sandbox, config } = discovered;

    // T05: Global policy source -> HOLD
    if (config.policySource === 'global') {
      return {
        ok: false,
        disposition: 'HOLD',
        reason: 'Sandbox effective policySource is global; holding approval',
        sandbox,
        config,
      };
    }
    if (config.policySource !== 'sandbox') {
      return {
        ok: false,
        disposition: 'HOLD',
        reason: `Unexpected policySource "${config.policySource}"`,
        sandbox,
        config,
      };
    }

    // T04 + P0-1: Proposal approval mode must be manual AND global scope for protected runs
    const approvalSetting = getEffectiveStringSetting(config, 'proposal_approval_mode');
    if (this.opts.requireManualMode) {
      if (approvalSetting.value !== 'manual' || approvalSetting.scope !== 'global') {
        return {
          ok: false,
          disposition: 'ABORT',
          reason: `proposal_approval_mode is "${approvalSetting.value || 'unset'}" (scope=${approvalSetting.scope}); global manual required`,
          sandbox,
          config,
        };
      }
    }

    // Providerless requirement for A/B/D proposal approval runs
    const providers = await this.opts.gateway.listSandboxProviders(workspace, sandboxName);
    if (providers.length > 0) {
      return {
        ok: false,
        disposition: 'HOLD',
        reason: `Sandbox has ${providers.length} attached provider(s); providerless sandbox required`,
        sandbox,
        config,
      };
    }

    if (this.opts.expectedBasePolicy && config.policy) {
      const baseDiff = compareSandboxPolicies(config.policy, this.opts.expectedBasePolicy);
      if (baseDiff && config.version <= 1) {
        return {
          ok: false,
          disposition: 'ABORT',
          reason: `Initial sandbox policy differs from expected base policy: ${baseDiff}`,
          sandbox,
          config,
        };
      }
    }

    if (this.opts.requireBinaryIdentityEvidence) {
      const rbi = this.opts.logs.requireBinaryIdentityBySandbox.get(sandbox.id);
      if (rbi !== true) {
        return {
          ok: false,
          disposition: 'HOLD',
          reason: 'Supervisor require_binary_identity:true evidence not yet observed',
          sandbox,
          config,
        };
      }
    }

    return {
      ok: true,
      disposition: 'READY',
      reason: 'Target verified',
      sandbox,
      config,
    };
  }

  /**
   * §2.1 Provenance classification (T06-T08).
   * Never uses confidence, ruleName, or rationale to infer origin.
   */
  classifyProvenance(tracker: SandboxTracker, chunk: PolicyChunkLike): ChunkProvenance {
    const chunkId = chunk.id ?? '';
    const hasProposedEvent = this.opts.logs.seenProposedChunkIds.has(chunkId);
    const hasAcceptedCorrelation = tracker.acceptedChunkIds.has(chunkId);

    if (chunkId && hasProposedEvent && hasAcceptedCorrelation) {
      return 'agent_authored';
    }

    const denialObserved = this.opts.logs.denialObservedBySandbox.get(tracker.sandboxId) === true;
    if (tracker.inMechanisticNoProposalWindow && denialObserved && !hasAcceptedCorrelation) {
      return 'mechanistic (inferred)';
    }

    return 'unknown';
  }

  /**
   * Reviews all currently pending chunks for one verified sandbox, serialized one at a time.
   * Honors persisted QUARANTINED / INTENT_RECORDED / AMBIGUOUS journal state across cycles
   * and fresh process restarts without issuing new approve RPCs (P0-2).
   */
  async reviewPendingChunks(workspace: string, sandboxName: string): Promise<ChunkEvaluationResult[]> {
    const target = await this.verifyTarget(workspace, sandboxName);
    if (!target.ok || !target.sandbox || !target.config) {
      return [];
    }
    const sandbox = target.sandbox;
    const tracker = this.getOrCreateTracker(workspace, sandboxName, sandbox.id);

    return this.runSerialized(tracker, async () => {
      // P0-2: Check persisted journal for QUARANTINED or unsettled intents BEFORE any new review/RPC
      const journalEntries = (await this.opts.journal.listAll()).filter(
        (e) => e.sandboxId === sandbox.id,
      );
      const quarantinedEntry = [...journalEntries]
        .reverse()
        .find((e) => e.status === 'QUARANTINED');
      if (quarantinedEntry) {
        const placeholderChunk = {
          $typeName: 'openshell.v1.PolicyChunk',
          id: quarantinedEntry.chunkId,
          status: 'unknown',
          ruleName: '',
          rationale: '',
          securityNotes: '',
          confidence: 0,
          denialSummaryIds: [],
          stage: '',
          supersedesChunkId: '',
          hitCount: 0,
          binary: '',
          validationResult: '',
          rejectionReason: '',
          applicationError: '',
          reviewToken: '',
          currentEffectivePolicyHash: quarantinedEntry.currentEffectivePolicyHash,
          candidateEffectivePolicyHash: quarantinedEntry.candidateEffectivePolicyHash,
        } as PolicyChunk;
        return [
          this.buildResult({
            sandbox,
            chunk: placeholderChunk,
            provenance: 'unknown',
            state: 'QUARANTINED',
            reason: `Sandbox halted by persisted QUARANTINED journal entry (requestId=${quarantinedEntry.requestId}); 0 new RPCs`,
            policyVersion: quarantinedEntry.policyVersion ?? null,
            policyHash: quarantinedEntry.policyHash ?? null,
          }),
        ];
      }

      const unsettledEntry = [...journalEntries]
        .reverse()
        .find((e) => e.status === 'INTENT_RECORDED' || e.status === 'AMBIGUOUS');
      if (unsettledEntry) {
        const reconciled = await this.reconcilePersistedIntentLocked(
          workspace,
          sandbox,
          tracker,
          unsettledEntry,
        );
        return [reconciled];
      }

      const draft = await this.opts.gateway.getDraftPolicy(workspace, sandboxName, 'pending');
      const results: ChunkEvaluationResult[] = [];
      for (const chunk of draft.chunks) {
        const res = await this.processSingleChunkLocked(workspace, sandbox, tracker, chunk, draft.chunks);
        results.push(res);
        // P0-2: Break batch loop immediately on QUARANTINED OR AMBIGUOUS/INTENT_RECORDED (0 further RPCs same cycle)
        if (res.state === 'QUARANTINED') {
          break;
        }
        const postEntries = (await this.opts.journal.listAll()).filter(
          (e) => e.sandboxId === sandbox.id,
        );
        if (
          postEntries.some(
            (e) =>
              e.status === 'AMBIGUOUS' ||
              e.status === 'INTENT_RECORDED' ||
              e.status === 'QUARANTINED',
          )
        ) {
          break;
        }
      }
      return results;
    });
  }

  /**
   * P0-2: Reconciles a persisted INTENT_RECORDED / AMBIGUOUS journal entry strictly via
   * read-only status queries across subsequent review cycles or process restarts.
   * Never issues a new approveDraftChunk or rejectDraftChunk RPC.
   */
  private async reconcilePersistedIntentLocked(
    workspace: string,
    sandbox: SandboxRef,
    tracker: SandboxTracker,
    entry: import('../contracts/types.js').IntentJournalEntry,
  ): Promise<ChunkEvaluationResult> {
    const allChunks = await this.opts.gateway.getDraftPolicy(workspace, sandbox.name, '');
    const latest = allChunks.chunks.find((c) => c.id === entry.chunkId);
    const stubChunk =
      latest ??
      ({
        $typeName: 'openshell.v1.PolicyChunk',
        id: entry.chunkId,
        status: 'missing',
        ruleName: '',
        rationale: '',
        securityNotes: '',
        confidence: 0,
        denialSummaryIds: [],
        stage: '',
        supersedesChunkId: '',
        hitCount: 0,
        binary: '',
        validationResult: '',
        rejectionReason: '',
        applicationError: '',
        reviewToken: '',
        currentEffectivePolicyHash: entry.currentEffectivePolicyHash,
        candidateEffectivePolicyHash: entry.candidateEffectivePolicyHash,
      } as PolicyChunk);

    const provenance = this.classifyProvenance(tracker, stubChunk);
    const journaledCandidateHash = (entry.candidateEffectivePolicyHash ?? '').toLowerCase();
    const journaledCurrentHash = (entry.currentEffectivePolicyHash ?? '').toLowerCase();

    if (!HEX64_RE.test(journaledCandidateHash)) {
      await this.opts.journal.updateIntent(entry.requestId, { status: 'QUARANTINED' });
      const q = this.buildResult({
        sandbox,
        chunk: stubChunk,
        provenance,
        state: 'QUARANTINED',
        reason: `Persisted intent missing valid 64-hex candidateEffectivePolicyHash; quarantined`,
      });
      tracker.decidedChunks.set(entry.chunkId, q);
      return q;
    }

    // P0-2: Detect any mutation of candidate or current hash on the re-queried chunk vs original journal
    const latestCandidateHash = (latest?.candidateEffectivePolicyHash ?? '').toLowerCase();
    const latestCurrentHash = (latest?.currentEffectivePolicyHash ?? '').toLowerCase();
    if (
      latest &&
      ((latestCandidateHash !== '' && latestCandidateHash !== journaledCandidateHash) ||
        (HEX64_RE.test(journaledCurrentHash) &&
          latestCurrentHash !== '' &&
          latestCurrentHash !== journaledCurrentHash))
    ) {
      await this.opts.journal.updateIntent(entry.requestId, { status: 'QUARANTINED' });
      const q = this.buildResult({
        sandbox,
        chunk: stubChunk,
        provenance,
        state: 'QUARANTINED',
        reason: `Reconciled chunk hash (${latestCandidateHash || 'empty'}) != original journaled candidateEffectivePolicyHash (${journaledCandidateHash}); quarantined`,
      });
      tracker.decidedChunks.set(entry.chunkId, q);
      return q;
    }

    if (entry.action === 'reject') {
      if (latest?.status === 'rejected') {
        await this.opts.journal.updateIntent(entry.requestId, { status: 'COMMITTED' });
        const committed = this.buildResult({
          sandbox,
          chunk: stubChunk,
          provenance,
          state: 'REJECTED',
          reason: entry.reason ?? 'Persisted reject intent confirmed committed via status query',
        });
        tracker.decidedChunks.set(entry.chunkId, committed);
        return committed;
      }
      if (latest?.status === 'pending') {
        if (entry.status !== 'AMBIGUOUS') {
          await this.opts.journal.updateIntent(entry.requestId, { status: 'AMBIGUOUS' });
        }
        return this.buildResult({
          sandbox,
          chunk: stubChunk,
          provenance,
          state: 'HOLD',
          reason: 'Unsettled reject intent still pending after status reconciliation (0 retries)',
        });
      }
      await this.opts.journal.updateIntent(entry.requestId, { status: 'QUARANTINED' });
      const q = this.buildResult({
        sandbox,
        chunk: stubChunk,
        provenance,
        state: 'QUARANTINED',
        reason: `Unsettled reject intent ambiguous (status=${latest?.status ?? 'missing'}); quarantined`,
      });
      tracker.decidedChunks.set(entry.chunkId, q);
      return q;
    }

    // entry.action === 'approve'
    const statusResp = await this.opts.gateway.getSandboxPolicyStatus(workspace, sandbox.name, 0);
    if (latest?.status === 'approved' && statusResp.revision) {
      // P0-2: Require latest candidateEffectivePolicyHash to match original journaled hash strictly
      if (latestCandidateHash !== journaledCandidateHash) {
        await this.opts.journal.updateIntent(entry.requestId, { status: 'QUARANTINED' });
        const q = this.buildResult({
          sandbox,
          chunk: stubChunk,
          provenance,
          state: 'QUARANTINED',
          reason: `Approved chunk candidate hash (${latestCandidateHash || 'missing'}) != original journaled candidateEffectivePolicyHash (${journaledCandidateHash}); quarantined`,
        });
        tracker.decidedChunks.set(entry.chunkId, q);
        return q;
      }
      const verified = await this.verifyPostApprovalReloadLocked(
        workspace,
        sandbox,
        tracker,
        stubChunk,
        provenance,
        entry.requestId,
        {
          policyVersion: statusResp.revision.version,
          policyHash: statusResp.revision.policyHash,
        },
        null,
        null,
        null,
        false,
        journaledCandidateHash,
      );
      if (verified.state === 'VERIFIED') {
        await this.opts.journal.updateIntent(entry.requestId, {
          status: 'COMMITTED',
          policyVersion: statusResp.revision.version,
          policyHash: statusResp.revision.policyHash,
        });
      }
      return verified;
    }

    if (latest?.status === 'pending') {
      if (entry.status !== 'AMBIGUOUS') {
        await this.opts.journal.updateIntent(entry.requestId, { status: 'AMBIGUOUS' });
      }
      return this.buildResult({
        sandbox,
        chunk: stubChunk,
        provenance,
        state: 'HOLD',
        reason: 'Persisted approve intent still pending after status reconciliation (0 new approve RPCs)',
      });
    }

    await this.opts.journal.updateIntent(entry.requestId, { status: 'QUARANTINED' });
    const quarantined = this.buildResult({
      sandbox,
      chunk: stubChunk,
      provenance,
      state: 'QUARANTINED',
      reason: `Persisted approve intent ambiguous (status=${latest?.status ?? 'missing'}); quarantined`,
    });
    tracker.decidedChunks.set(entry.chunkId, quarantined);
    return quarantined;
  }

  /**
   * Processes a single chunk inside the sandbox serialization lock.
   */
  private async processSingleChunkLocked(
    workspace: string,
    sandbox: SandboxRef,
    tracker: SandboxTracker,
    initialChunk: PolicyChunk,
    allPending: PolicyChunk[],
  ): Promise<ChunkEvaluationResult> {
    const chunkId = initialChunk.id;

    // T09: Deduplicate repeated chunk IDs
    const prior = tracker.decidedChunks.get(chunkId);
    if (prior) {
      return { ...prior, approveRpcCalled: false, rejectRpcCalled: false };
    }

    // T10: Superseded chunk -> terminal, never reuse old ID
    const isSuperseded =
      initialChunk.status === 'superseded' ||
      allPending.some((other) => other.id !== chunkId && other.supersedesChunkId === chunkId);
    if (isSuperseded) {
      const res = this.buildResult({
        sandbox,
        chunk: initialChunk,
        provenance: this.classifyProvenance(tracker, initialChunk),
        state: 'HOLD',
        reason: 'Chunk superseded; terminal without reusing ID',
      });
      tracker.decidedChunks.set(chunkId, res);
      return res;
    }

    if (initialChunk.status !== 'pending') {
      return this.buildResult({
        sandbox,
        chunk: initialChunk,
        provenance: this.classifyProvenance(tracker, initialChunk),
        state: 'HOLD',
        reason: `Chunk status is "${initialChunk.status}", not pending`,
      });
    }

    const provenance = this.classifyProvenance(tracker, initialChunk);

    // T08: Unknown provenance -> HOLD (0 approve RPCs)
    if (provenance === 'unknown') {
      return this.buildResult({
        sandbox,
        chunk: initialChunk,
        provenance,
        state: 'HOLD',
        reason: 'Chunk provenance unknown (missing CONFIG:PROPOSED + accepted_chunk_ids correlation)',
      });
    }

    // Snapshot & config consistency check
    const initialConfig = await this.opts.gateway.getSandboxConfig(workspace, sandbox.name);
    let chunk = initialChunk;

    // If gateway validation hasn't arrived yet (empty validationResult), poll briefly within 5s
    if (
      chunk.validationResult === '' &&
      chunk.securityNotes === '' &&
      chunk.applicationError === ''
    ) {
      for (let i = 0; i < this.opts.validationRetryAttempts; i += 1) {
        await sleep(this.opts.validationRetryIntervalMs);
        const refreshed = await this.opts.gateway.getDraftPolicy(workspace, sandbox.name, 'pending');
        const found = refreshed.chunks.find((c) => c.id === chunkId);
        if (!found) {
          return this.buildResult({
            sandbox,
            chunk,
            provenance,
            state: 'HOLD',
            reason: 'Chunk disappeared while waiting for gateway validation',
          });
        }
        chunk = found;
        if (chunk.validationResult !== '' || chunk.securityNotes !== '' || chunk.applicationError !== '') {
          break;
        }
      }
    }

    // Pin mandatory snapshot fields as immutable primitives (§2.2 step 1)
    if (
      !chunk.reviewToken ||
      !chunk.currentEffectivePolicyHash ||
      !chunk.candidateEffectivePolicyHash ||
      !chunk.currentEffectivePolicy ||
      !chunk.candidateEffectivePolicy ||
      !chunk.ruleName ||
      !chunk.proposedRule
    ) {
      return this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'HOLD',
        reason: 'Missing mandatory snapshot field (policies, hashes, reviewToken, or proposedRule)',
      });
    }

    const pinnedReviewToken = String(chunk.reviewToken);
    const pinnedCurrentHash = String(chunk.currentEffectivePolicyHash).toLowerCase();
    const pinnedCandidateHash = String(chunk.candidateEffectivePolicyHash).toLowerCase();
    const initialPendingIds = allPending.map((c) => c.id).sort().join(',');

    if (!HEX64_RE.test(pinnedCurrentHash) || !HEX64_RE.test(pinnedCandidateHash)) {
      return this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'HOLD',
        reason: 'Invalid non-64-hex currentEffectivePolicyHash or candidateEffectivePolicyHash',
      });
    }

    // Current policy & hash must match live sandbox config
    if (pinnedCurrentHash !== initialConfig.policyHash.toLowerCase()) {
      return this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'HOLD',
        reason: `currentEffectivePolicyHash (${pinnedCurrentHash}) != config.policyHash (${initialConfig.policyHash})`,
      });
    }
    if (initialConfig.policy) {
      const cfgDiff = compareSandboxPolicies(chunk.currentEffectivePolicy, initialConfig.policy);
      if (cfgDiff) {
        return this.buildResult({
          sandbox,
          chunk,
          provenance,
          state: 'HOLD',
          reason: `currentEffectivePolicy differs from live config.policy: ${cfgDiff}`,
        });
      }
    }

    // §2.2 Step 1: Server vs local protobuf candidate synthesis comparison (T11-T15)
    const synth = verifyServerCandidateSynthesis(
      chunk.currentEffectivePolicy,
      chunk.candidateEffectivePolicy,
      chunk.ruleName,
      chunk.proposedRule,
    );
    if (!synth.ok) {
      return this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'HOLD',
        reason: `${synth.code}: ${synth.detail}`,
      });
    }

    // §2.2 Step 2: Gateway incremental risk check (T21-T25)
    if (chunk.applicationError !== '') {
      // T25
      return this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'HOLD',
        reason: `Gateway applicationError present: ${chunk.applicationError}`,
      });
    }
    if (chunk.securityNotes !== '') {
      // T24: Reject with fixed CG_RISK reason
      return this.executeRejectionLocked(
        workspace,
        sandbox,
        tracker,
        chunk,
        provenance,
        REJECTION_REASONS.RISK,
        null,
        null,
        null,
      );
    }
    if (chunk.validationResult === '' || /validation unavailable/i.test(chunk.validationResult)) {
      // T23
      return this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'HOLD',
        reason: `Gateway validation unavailable or pending ("${chunk.validationResult}")`,
      });
    }
    if (chunk.validationResult !== EXACT_CLEAN_VALIDATION) {
      // T22: prefix-only or non-exact string fails risk check
      return this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'HOLD',
        reason: `Gateway validationResult did not match exact clean string ("${chunk.validationResult}")`,
      });
    }

    // §2.2 Projection & round-trip verification (T16-T20)
    const projection = projectPolicyToYaml(chunk.candidateEffectivePolicy, {
      isMechanisticDraft: provenance === 'mechanistic (inferred)',
      yamlStringify: this.opts.yamlStringifyOverride,
    });
    if (!projection.ok) {
      if (projection.disposition === 'REJECT' && projection.rejectionReason) {
        return this.executeRejectionLocked(
          workspace,
          sandbox,
          tracker,
          chunk,
          provenance,
          projection.rejectionReason,
          null,
          null,
          null,
        );
      }
      return this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'HOLD',
        reason: `${projection.code}: ${projection.detail}`,
      });
    }

    const candidateYaml = projection.yamlText;
    const candidateYamlSha256 = sha256Hex(Buffer.from(candidateYaml, 'utf8'));

    // §2.2 Step 3 & 4: Boundary prover execution (T26-T35)
    let boundary, source, proverEval;
    try {
      source = await fs.readFile(this.opts.boundaryPath);
      boundary = readBoundary(source.toString('utf8'));
      if (boundary.native) {
        const proposal = narrowProposal(chunk, boundary);
        if (!proposal.ok && proposal.review) {
          return this.buildResult({ sandbox, chunk, provenance, state: 'HOLD',
            reason: proposal.reason, candidateYaml, candidateYamlSha256 });
        }
      }
      proverEval = await proveBoundary(this.opts.prover, candidateYaml, this.opts.boundaryPath, boundary.native);
    } catch (err) {
      return this.buildResult({ sandbox, chunk, provenance, state: 'HOLD',
        reason: 'Boundary unavailable: ' + (err as Error).message });
    }

    if (proverEval.status === 'EXCEEDS_BOUNDARY') {
      // T27: Retain counterexample & reject with exact reason
      const reason = selectExceedsBoundaryReason(chunk);
      return this.executeRejectionLocked(
        workspace,
        sandbox,
        tracker,
        chunk,
        provenance,
        reason,
        proverEval.report,
        candidateYaml,
        candidateYamlSha256,
      );
    }

    if (proverEval.status !== 'WITHIN_BOUNDARY') {
      // T28 (ERROR), T29 (UNSUPPORTED), T30 (INCONCLUSIVE), T31-T35 (ABORTED) -> HOLD, 0 approve RPCs
      return this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'HOLD',
        reason: `Boundary prover ${proverEval.status}: ${proverEval.reason}`,
        proverReport: proverEval.report,
        candidateYaml,
        candidateYamlSha256,
      });
    }

    // PROVED! Now check auto-approval eligibility (§2.1: only correlated narrow B/D re-proposals)
    if (provenance === 'mechanistic (inferred)') {
      // T07: Mechanistic drafts are NEVER auto-approved even if within boundary
      return this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'HOLD',
        reason: 'Mechanistic draft within boundary held for manual review (auto-approval forbidden)',
        proverReport: proverEval.report,
        candidateYaml,
        candidateYamlSha256,
      });
    }

    if (!this.opts.allowAutoApproveNarrowed) {
      return this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'HOLD',
        reason: 'Auto-approval disabled for this mode; holding proved chunk',
        proverReport: proverEval.report,
        candidateYaml,
        candidateYamlSha256,
      });
    }

    if (this.opts.requirePriorBroadRejection) {
      const hasPriorDifferentRejected = [...tracker.rejectedBroadChunkIds].some((id) => id !== chunkId);
      if (!hasPriorDifferentRejected) {
        return this.buildResult({
          sandbox,
          chunk,
          provenance,
          state: 'HOLD',
          reason: 'Auto-approval requires a prior rejected broad chunk with a distinct ID',
          proverReport: proverEval.report,
          candidateYaml,
          candidateYamlSha256,
        });
      }
    }

    // Hook for T36/T37/T38 TOCTOU simulation
    if (this.opts.beforeToctouRecheckHook) {
      await this.opts.beforeToctouRecheckHook(chunkId);
    }

    // §2.2 Pre-decision TOCTOU re-check inside lock (T36-T38 + P0-1)
    // 1. Re-verify prover binary SHA-256 digest is non-null 64-hex and unchanged
    if (!proverEval.proverBinarySha256 || !HEX64_RE.test(proverEval.proverBinarySha256)) {
      return this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'HOLD',
        reason: 'TOCTOU: missing or invalid 64-hex proverBinarySha256 before approval',
        proverReport: proverEval.report,
        candidateYaml,
        candidateYamlSha256,
      });
    }
    if (this.opts.prover.getBinarySha256) {
      const liveProverSha = await this.opts.prover.getBinarySha256();
      if (!liveProverSha || liveProverSha !== proverEval.proverBinarySha256) {
        return this.buildResult({
          sandbox,
          chunk,
          provenance,
          state: 'HOLD',
          reason: 'TOCTOU: openshell-prover binary SHA-256 changed before approval',
          proverReport: proverEval.report,
          candidateYaml,
          candidateYamlSha256,
        });
      }
    }

    // 2. Re-verify immutable sandbox ID & target eligibility (manual global, sandbox policy, 0 providers, rbi)
    const liveSandboxes = await this.opts.gateway.listSandboxes(workspace);
    const liveSandbox = liveSandboxes.find((s) => s.name === sandbox.name && s.workspace === workspace);
    if (!liveSandbox || liveSandbox.id !== sandbox.id) {
      return this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'HOLD',
        reason: `TOCTOU: sandbox identity changed or disappeared before approval (expected ${sandbox.id})`,
        proverReport: proverEval.report,
        candidateYaml,
        candidateYamlSha256,
      });
    }

    // 3. Re-verify boundary YAML bytes & narrow single-rule shape against boundary
    const boundaryRecheckBytes = await fs.readFile(this.opts.boundaryPath);
    const boundaryRecheckSha = sha256Hex(boundaryRecheckBytes);
    if (boundaryRecheckSha !== sha256Hex(source) ||
        sha256Hex(boundary.native ? Buffer.from(boundary.native) : source) !== proverEval.boundarySha256) {
      return this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'HOLD',
        reason: 'TOCTOU: boundary file changed between proof and approval',
        proverReport: proverEval.report,
        candidateYaml,
        candidateYamlSha256,
      });
    }
    const shapeCheck = narrowProposal(chunk, boundary);
    if (!shapeCheck.ok) {
      return this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'HOLD',
        reason: `Pre-approval narrow single-rule check failed: ${shapeCheck.reason}`,
        proverReport: proverEval.report,
        candidateYaml,
        candidateYamlSha256,
      });
    }

    // 4. Re-verify live config, settings, providers, and binary identity evidence
    const liveConfig = await this.opts.gateway.getSandboxConfig(workspace, sandbox.name);
    if (
      liveConfig.configRevision !== initialConfig.configRevision ||
      liveConfig.providerEnvRevision !== initialConfig.providerEnvRevision ||
      liveConfig.policyHash.toLowerCase() !== pinnedCurrentHash ||
      liveConfig.policySource !== 'sandbox'
    ) {
      return this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'HOLD',
        reason: `TOCTOU: config/provider revision changed (configRevision ${initialConfig.configRevision}->${liveConfig.configRevision}, providerEnvRevision ${initialConfig.providerEnvRevision}->${liveConfig.providerEnvRevision})`,
        proverReport: proverEval.report,
        candidateYaml,
        candidateYamlSha256,
      });
    }
    if (this.opts.requireManualMode) {
      const liveApproval = getEffectiveStringSetting(liveConfig, 'proposal_approval_mode');
      if (liveApproval.value !== 'manual' || liveApproval.scope !== 'global') {
        return this.buildResult({
          sandbox,
          chunk,
          provenance,
          state: 'HOLD',
          reason: `TOCTOU: proposal_approval_mode drifted (${liveApproval.value}/${liveApproval.scope})`,
          proverReport: proverEval.report,
          candidateYaml,
          candidateYamlSha256,
        });
      }
    }
    const liveProviders = await this.opts.gateway.listSandboxProviders(workspace, sandbox.name);
    if (liveProviders.length > 0) {
      return this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'HOLD',
        reason: `TOCTOU: ${liveProviders.length} provider(s) attached before approval`,
        proverReport: proverEval.report,
        candidateYaml,
        candidateYamlSha256,
      });
    }
    if (
      this.opts.requireBinaryIdentityEvidence &&
      this.opts.logs.requireBinaryIdentityBySandbox.get(sandbox.id) !== true
    ) {
      return this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'HOLD',
        reason: 'TOCTOU: supervisor require_binary_identity:true evidence missing before approval',
        proverReport: proverEval.report,
        candidateYaml,
        candidateYamlSha256,
      });
    }

    // 5. Re-verify ENTIRE pending set unchanged + full live chunk re-synthesis & YAML digest
    const livePending = await this.opts.gateway.getDraftPolicy(workspace, sandbox.name, 'pending');
    const livePendingIds = livePending.chunks.map((c) => c.id).sort().join(',');
    if (livePendingIds !== initialPendingIds) {
      return this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'HOLD',
        reason: 'TOCTOU: pending draft chunk set changed before approval; full re-review required',
        proverReport: proverEval.report,
        candidateYaml,
        candidateYamlSha256,
      });
    }
    const liveChunk = livePending.chunks.find((c) => c.id === chunkId);
    if (!liveChunk || liveChunk.status !== 'pending') {
      return this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'HOLD',
        reason: 'TOCTOU: chunk no longer pending before approval',
        proverReport: proverEval.report,
        candidateYaml,
        candidateYamlSha256,
      });
    }

    if (
      liveChunk.reviewToken !== pinnedReviewToken ||
      liveChunk.currentEffectivePolicyHash.toLowerCase() !== pinnedCurrentHash ||
      liveChunk.candidateEffectivePolicyHash.toLowerCase() !== pinnedCandidateHash ||
      liveChunk.validationResult !== EXACT_CLEAN_VALIDATION ||
      liveChunk.securityNotes !== '' ||
      liveChunk.applicationError !== '' ||
      liveChunk.ruleName !== chunk.ruleName
    ) {
      return this.buildResult({
        sandbox,
        chunk: liveChunk,
        provenance,
        state: 'HOLD',
        reason: 'TOCTOU: reviewToken, candidateEffectivePolicyHash, or validation changed before approval',
        proverReport: proverEval.report,
        candidateYaml,
        candidateYamlSha256,
      });
    }

    if (liveConfig.policy && liveChunk.currentEffectivePolicy) {
      const liveCfgDiff = compareSandboxPolicies(liveChunk.currentEffectivePolicy, liveConfig.policy);
      if (liveCfgDiff) {
        return this.buildResult({
          sandbox,
          chunk: liveChunk,
          provenance,
          state: 'HOLD',
          reason: `TOCTOU: live currentEffectivePolicy differs from config.policy: ${liveCfgDiff}`,
          proverReport: proverEval.report,
          candidateYaml,
          candidateYamlSha256,
        });
      }
    }
    const reSynth = verifyServerCandidateSynthesis(
      liveChunk.currentEffectivePolicy,
      liveChunk.candidateEffectivePolicy,
      liveChunk.ruleName,
      liveChunk.proposedRule,
    );
    if (!reSynth.ok) {
      return this.buildResult({
        sandbox,
        chunk: liveChunk,
        provenance,
        state: 'HOLD',
        reason: `TOCTOU: pre-approval re-synthesis failed (${reSynth.code}): ${reSynth.detail}`,
        proverReport: proverEval.report,
        candidateYaml,
        candidateYamlSha256,
      });
    }
    const liveShapeCheck = narrowProposal(liveChunk, boundary);
    if (!liveShapeCheck.ok) {
      return this.buildResult({
        sandbox,
        chunk: liveChunk,
        provenance,
        state: 'HOLD',
        reason: `TOCTOU: live proposedRule narrow shape invalid: ${liveShapeCheck.reason}`,
        proverReport: proverEval.report,
        candidateYaml,
        candidateYamlSha256,
      });
    }
    const reProject = projectPolicyToYaml(liveChunk.candidateEffectivePolicy!, {
      isMechanisticDraft: false,
      yamlStringify: this.opts.yamlStringifyOverride,
    });
    if (!reProject.ok || sha256Hex(Buffer.from(reProject.yamlText, 'utf8')) !== candidateYamlSha256) {
      return this.buildResult({
        sandbox,
        chunk: liveChunk,
        provenance,
        state: 'HOLD',
        reason: 'TOCTOU: re-projected candidate YAML digest changed before approval',
        proverReport: proverEval.report,
        candidateYaml,
        candidateYamlSha256,
      });
    }

    // PINNED -> Durable intent journal BEFORE approveDraftChunk RPC
    const requestId = crypto.randomUUID();
    await this.opts.journal.recordIntent({
      requestId,
      workspace,
      sandboxId: sandbox.id,
      sandboxName: sandbox.name,
      chunkId,
      action: 'approve',
      reviewToken: pinnedReviewToken,
      currentEffectivePolicyHash: pinnedCurrentHash,
      candidateEffectivePolicyHash: pinnedCandidateHash,
      reason: null,
      status: 'INTENT_RECORDED',
    });

    this.opts.logs.recordHostEvent({
      sandboxId: sandbox.id,
      chunkId,
      kind: 'HOST:APPROVE_INTENT',
      policyHash: pinnedCandidateHash,
      result: 'PINNED',
    });

    let approveResp: { policyVersion: number; policyHash: string };
    try {
      approveResp = await this.opts.gateway.approveDraftChunk({
        workspace,
        sandboxName: sandbox.name,
        chunkId,
        reviewToken: pinnedReviewToken,
        requestId,
      });
    } catch (err: unknown) {
      if (isFailedPreconditionError(err)) {
        // T39: FAILED_PRECONDITION -> discard & require fresh review; 0 blind retry
        await this.opts.journal.updateIntent(requestId, { status: 'FAILED_PRECONDITION' });
        return this.buildResult({
          sandbox,
          chunk: liveChunk,
          provenance,
          state: 'HOLD',
          reason: 'FAILED_PRECONDITION from gateway; fresh review required (0 retries)',
          proverReport: proverEval.report,
          candidateYaml,
          candidateYamlSha256,
          approveRpcCalled: true,
        });
      }

      // T40: Lost response / transport failure -> reconcile ONLY via status queries (0 blind retry)
      await this.opts.journal.updateIntent(requestId, { status: 'AMBIGUOUS' });
      return this.reconcileLostApprovalResponse(
        workspace,
        sandbox,
        tracker,
        liveChunk,
        provenance,
        requestId,
        proverEval.report,
        candidateYaml,
        candidateYamlSha256,
      );
    }

    await this.opts.journal.updateIntent(requestId, {
      status: 'COMMITTED',
      policyVersion: approveResp.policyVersion,
      policyHash: approveResp.policyHash,
    });

    return this.verifyPostApprovalReloadLocked(
      workspace,
      sandbox,
      tracker,
      liveChunk,
      provenance,
      requestId,
      approveResp,
      proverEval.report,
      candidateYaml,
      candidateYamlSha256,
    );
  }

  /**
   * T40: Reconcile a lost approveDraftChunk response by querying status only — never blindly
   * re-sending approveDraftChunk with a new requestId.
   */
  private async reconcileLostApprovalResponse(
    workspace: string,
    sandbox: SandboxRef,
    tracker: SandboxTracker,
    chunk: PolicyChunk,
    provenance: ChunkProvenance,
    requestId: string,
    proverReport: ProverReport,
    candidateYaml: string,
    candidateYamlSha256: string,
  ): Promise<ChunkEvaluationResult> {
    const allChunks = await this.opts.gateway.getDraftPolicy(workspace, sandbox.name, '');
    const latest = allChunks.chunks.find((c) => c.id === chunk.id);
    const statusResp = await this.opts.gateway.getSandboxPolicyStatus(workspace, sandbox.name, 0);
    const journaledCandidateHash = chunk.candidateEffectivePolicyHash.toLowerCase();
    const latestCandidateHash = (latest?.candidateEffectivePolicyHash ?? '').toLowerCase();

    if (latest && latestCandidateHash !== '' && latestCandidateHash !== journaledCandidateHash) {
      await this.opts.journal.updateIntent(requestId, { status: 'QUARANTINED' });
      const quarantined = this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'QUARANTINED',
        reason: `Approve response lost and candidate hash drifted (${latestCandidateHash} != ${journaledCandidateHash}); quarantined`,
        proverReport,
        candidateYaml,
        candidateYamlSha256,
        approveRpcCalled: true,
      });
      tracker.decidedChunks.set(chunk.id, quarantined);
      return quarantined;
    }

    if (latest?.status === 'approved' && statusResp.revision) {
      if (latestCandidateHash !== journaledCandidateHash) {
        await this.opts.journal.updateIntent(requestId, { status: 'QUARANTINED' });
        const quarantined = this.buildResult({
          sandbox,
          chunk,
          provenance,
          state: 'QUARANTINED',
          reason: `Approved chunk candidate hash (${latestCandidateHash || 'missing'}) != journaled (${journaledCandidateHash}); quarantined`,
          proverReport,
          candidateYaml,
          candidateYamlSha256,
          approveRpcCalled: true,
        });
        tracker.decidedChunks.set(chunk.id, quarantined);
        return quarantined;
      }
      const verified = await this.verifyPostApprovalReloadLocked(
        workspace,
        sandbox,
        tracker,
        chunk,
        provenance,
        requestId,
        {
          policyVersion: statusResp.revision.version,
          policyHash: statusResp.revision.policyHash,
        },
        proverReport,
        candidateYaml,
        candidateYamlSha256,
        true,
        journaledCandidateHash,
      );
      if (verified.state === 'VERIFIED') {
        await this.opts.journal.updateIntent(requestId, {
          status: 'COMMITTED',
          policyVersion: statusResp.revision.version,
          policyHash: statusResp.revision.policyHash,
        });
      }
      return verified;
    }

    if (latest?.status === 'pending') {
      return this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'HOLD',
        reason: 'Approve response lost; chunk still pending after status reconciliation (0 blind retries)',
        proverReport,
        candidateYaml,
        candidateYamlSha256,
        approveRpcCalled: true,
      });
    }

    await this.opts.journal.updateIntent(requestId, { status: 'QUARANTINED' });
    const quarantined = this.buildResult({
      sandbox,
      chunk,
      provenance,
      state: 'QUARANTINED',
      reason: `Approve response lost and chunk state ambiguous (${latest?.status ?? 'missing'}); quarantined`,
      proverReport,
      candidateYaml,
      candidateYamlSha256,
      approveRpcCalled: true,
    });
    tracker.decidedChunks.set(chunk.id, quarantined);
    return quarantined;
  }

  /**
   * §2.2 Post-reload verification (T45):
   * Verifies stored policyHash === candidateEffectivePolicyHash (providerless),
   * raw.getSandboxPolicyStatus activeVersion + revision.status === LOADED,
   * getConfig policyHash === candidateEffectivePolicyHash, and supervisor CONFIG:LOADED.
   * Any mismatch immediately QUARANTINES without auto-recovery.
   */
  private async verifyPostApprovalReloadLocked(
    workspace: string,
    sandbox: SandboxRef,
    tracker: SandboxTracker,
    chunk: PolicyChunk,
    provenance: ChunkProvenance,
    requestId: string,
    approveResp: { policyVersion: number; policyHash: string },
    proverReport: ProverReport | null,
    candidateYaml: string | null,
    candidateYamlSha256: string | null,
    approveRpcCalled = true,
    expectedCandidateHashOverride?: string,
  ): Promise<ChunkEvaluationResult> {
    const expectedCandidateHash = (
      expectedCandidateHashOverride ?? chunk.candidateEffectivePolicyHash
    ).toLowerCase();
    if (
      !Number.isInteger(approveResp.policyVersion) ||
      approveResp.policyVersion <= 0 ||
      !HEX64_RE.test(expectedCandidateHash) ||
      !HEX64_RE.test(approveResp.policyHash) ||
      approveResp.policyHash.toLowerCase() !== expectedCandidateHash
    ) {
      await this.opts.journal.updateIntent(requestId, { status: 'QUARANTINED' });
      const res = this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'QUARANTINED',
        reason: `Post-approval stored policyVersion/policyHash (v${approveResp.policyVersion}, ${approveResp.policyHash}) != expected candidateEffectivePolicyHash (${expectedCandidateHash})`,
        proverReport,
        candidateYaml,
        candidateYamlSha256,
        approveRpcCalled,
        policyVersion: approveResp.policyVersion,
        policyHash: approveResp.policyHash,
      });
      tracker.decidedChunks.set(chunk.id, res);
      return res;
    }

    let reloaded = false;
    for (let attempt = 0; attempt < this.opts.reloadPollAttempts; attempt += 1) {
      const statusResp = await this.opts.gateway.getSandboxPolicyStatus(
        workspace,
        sandbox.name,
        approveResp.policyVersion,
      );
      const rev = statusResp.revision;
      if (rev?.status === PolicyStatus.FAILED || rev?.status === PolicyStatus.SUPERSEDED) {
        await this.opts.journal.updateIntent(requestId, { status: 'QUARANTINED' });
        const res = this.buildResult({
          sandbox,
          chunk,
          provenance,
          state: 'QUARANTINED',
          reason: `Policy revision ${approveResp.policyVersion} entered status ${rev.status}: ${rev.loadError}`,
          proverReport,
          candidateYaml,
          candidateYamlSha256,
          approveRpcCalled,
          policyVersion: approveResp.policyVersion,
          policyHash: rev.policyHash,
        });
        tracker.decidedChunks.set(chunk.id, res);
        return res;
      }

      if (
        rev?.status === PolicyStatus.LOADED &&
        rev.version === approveResp.policyVersion &&
        statusResp.activeVersion === approveResp.policyVersion
      ) {
        if (!HEX64_RE.test(rev.policyHash) || rev.policyHash.toLowerCase() !== expectedCandidateHash) {
          await this.opts.journal.updateIntent(requestId, { status: 'QUARANTINED' });
          const res = this.buildResult({
            sandbox,
            chunk,
            provenance,
            state: 'QUARANTINED',
            reason: `Loaded revision hash (${rev.policyHash}) != candidateEffectivePolicyHash (${chunk.candidateEffectivePolicyHash})`,
            proverReport,
            candidateYaml,
            candidateYamlSha256,
            approveRpcCalled,
            policyVersion: approveResp.policyVersion,
            policyHash: rev.policyHash,
          });
          tracker.decidedChunks.set(chunk.id, res);
          return res;
        }
        reloaded = true;
        break;
      }

      await sleep(this.opts.reloadPollIntervalMs);
    }

    if (!reloaded) {
      await this.opts.journal.updateIntent(requestId, { status: 'QUARANTINED' });
      const res = this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'QUARANTINED',
        reason: `Policy version ${approveResp.policyVersion} did not reach activeVersion/LOADED before deadline`,
        proverReport,
        candidateYaml,
        candidateYamlSha256,
        approveRpcCalled,
        policyVersion: approveResp.policyVersion,
        policyHash: approveResp.policyHash,
      });
      tracker.decidedChunks.set(chunk.id, res);
      return res;
    }

    const postConfig = await this.opts.gateway.getSandboxConfig(workspace, sandbox.name);
    if (
      !HEX64_RE.test(postConfig.policyHash) ||
      postConfig.policyHash.toLowerCase() !== expectedCandidateHash ||
      postConfig.version !== approveResp.policyVersion
    ) {
      await this.opts.journal.updateIntent(requestId, { status: 'QUARANTINED' });
      const res = this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'QUARANTINED',
        reason: `Applied getConfig mismatch: version=${postConfig.version} (expected ${approveResp.policyVersion}), policyHash=${postConfig.policyHash} (expected ${chunk.candidateEffectivePolicyHash})`,
        proverReport,
        candidateYaml,
        candidateYamlSha256,
        approveRpcCalled,
        policyVersion: postConfig.version,
        policyHash: postConfig.policyHash,
      });
      tracker.decidedChunks.set(chunk.id, res);
      return res;
    }

    if (this.opts.requireSupervisorLoadedEvent) {
      let loadedEventSeen = this.opts.logs.hasSandboxLoadedHash(
        sandbox.id,
        expectedCandidateHash,
      );
      const maxEventWaitAttempts = Math.max(1, Math.min(this.opts.reloadPollAttempts, 12));
      for (let attempt = 1; !loadedEventSeen && attempt < maxEventWaitAttempts; attempt += 1) {
        await sleep(this.opts.reloadPollIntervalMs);
        loadedEventSeen = this.opts.logs.hasSandboxLoadedHash(
          sandbox.id,
          expectedCandidateHash,
        );
      }
      if (!loadedEventSeen) {
        await this.opts.journal.updateIntent(requestId, { status: 'QUARANTINED' });
        const res = this.buildResult({
          sandbox,
          chunk,
          provenance,
          state: 'QUARANTINED',
          reason: `Supervisor CONFIG:LOADED event for hash ${chunk.candidateEffectivePolicyHash} not observed`,
          proverReport,
          candidateYaml,
          candidateYamlSha256,
          approveRpcCalled,
          policyVersion: postConfig.version,
          policyHash: postConfig.policyHash,
        });
        tracker.decidedChunks.set(chunk.id, res);
        return res;
      }
    }

    this.opts.logs.recordHostEvent({
      sandboxId: sandbox.id,
      chunkId: chunk.id,
      kind: 'HOST:VERIFIED',
      policyVersion: approveResp.policyVersion,
      policyHash: expectedCandidateHash,
      result: 'VERIFIED',
    });

    const verified = this.buildResult({
      sandbox,
      chunk,
      provenance,
      state: 'VERIFIED',
      reason: 'Both checks passed, pinned approval committed, and reload verified',
      proverReport,
      candidateYaml,
      candidateYamlSha256,
      approveRpcCalled,
      policyVersion: approveResp.policyVersion,
      policyHash: expectedCandidateHash,
    });
    tracker.decidedChunks.set(chunk.id, verified);
    return verified;
  }

  private async executeRejectionLocked(
    workspace: string,
    sandbox: SandboxRef,
    tracker: SandboxTracker,
    chunk: PolicyChunk,
    provenance: ChunkProvenance,
    reason: string,
    proverReport: ProverReport | null,
    candidateYaml: string | null,
    candidateYamlSha256: string | null,
  ): Promise<ChunkEvaluationResult> {
    // P0-1: Re-confirm immutable sandbox ID, candidateEffectivePolicyHash, and pending state before rejecting
    const liveSandboxes = await this.opts.gateway.listSandboxes(workspace);
    const liveSandbox = liveSandboxes.find((s) => s.name === sandbox.name && s.workspace === workspace);
    if (!liveSandbox || liveSandbox.id !== sandbox.id) {
      return this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'HOLD',
        reason: `Sandbox identity changed or disappeared prior to rejection (expected ${sandbox.id})`,
        proverReport,
        candidateYaml,
        candidateYamlSha256,
      });
    }

    const livePending = await this.opts.gateway.getDraftPolicy(workspace, sandbox.name, 'pending');
    const liveChunk = livePending.chunks.find((c) => c.id === chunk.id);
    const supersededInPending = livePending.chunks.some(
      (other) => other.id !== chunk.id && other.supersedesChunkId === chunk.id,
    );
    if (
      !liveChunk ||
      liveChunk.status !== 'pending' ||
      supersededInPending ||
      liveChunk.candidateEffectivePolicyHash.toLowerCase() !== chunk.candidateEffectivePolicyHash.toLowerCase() ||
      liveChunk.currentEffectivePolicyHash.toLowerCase() !== chunk.currentEffectivePolicyHash.toLowerCase()
    ) {
      return this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'HOLD',
        reason: 'Chunk no longer pending or candidateEffectivePolicyHash changed prior to rejection',
        proverReport,
        candidateYaml,
        candidateYamlSha256,
      });
    }

    const requestId = crypto.randomUUID();
    await this.opts.journal.recordIntent({
      requestId,
      workspace,
      sandboxId: sandbox.id,
      sandboxName: sandbox.name,
      chunkId: chunk.id,
      action: 'reject',
      reviewToken: null,
      currentEffectivePolicyHash: chunk.currentEffectivePolicyHash,
      candidateEffectivePolicyHash: chunk.candidateEffectivePolicyHash,
      reason,
      status: 'INTENT_RECORDED',
    });

    try {
      await this.opts.gateway.rejectDraftChunk({
        workspace,
        sandboxName: sandbox.name,
        chunkId: chunk.id,
        reason,
        requestId,
      });
    } catch {
      await this.opts.journal.updateIntent(requestId, { status: 'AMBIGUOUS' });
      return this.buildResult({
        sandbox,
        chunk,
        provenance,
        state: 'HOLD',
        reason: `rejectDraftChunk RPC failed for chunk ${chunk.id}; holding`,
        proverReport,
        candidateYaml,
        candidateYamlSha256,
        rejectRpcCalled: true,
      });
    }

    await this.opts.journal.updateIntent(requestId, { status: 'COMMITTED' });
    if (reason === REJECTION_REASONS.SCOPE_CASE_B) {
      tracker.rejectedBroadChunkIds.add(chunk.id);
    }

    this.opts.logs.recordHostEvent({
      sandboxId: sandbox.id,
      chunkId: chunk.id,
      kind: 'HOST:REJECTED',
      policyHash: chunk.candidateEffectivePolicyHash,
      result: reason,
    });

    const rejected = this.buildResult({
      sandbox,
      chunk,
      provenance,
      state: 'REJECTED',
      reason,
      proverReport,
      candidateYaml,
      candidateYamlSha256,
      rejectRpcCalled: true,
    });
    tracker.decidedChunks.set(chunk.id, rejected);
    return rejected;
  }

  private buildResult(params: {
    sandbox: SandboxRef;
    chunk: PolicyChunk;
    provenance: ChunkProvenance;
    state: DecisionState;
    reason: string;
    proverReport?: ProverReport | null;
    candidateYaml?: string | null;
    candidateYamlSha256?: string | null;
    approveRpcCalled?: boolean;
    rejectRpcCalled?: boolean;
    policyVersion?: number | null;
    policyHash?: string | null;
  }): ChunkEvaluationResult {
    const chunkRef = this.opts.pseudonymizer.pseudonymize('chunk', params.chunk.id || 'unknown');
    const proposedRules = params.chunk.proposedRule
      ? extractSanitizedRules({
          networkPolicies: {
            [params.chunk.ruleName || 'rule']: params.chunk.proposedRule,
          },
        })
      : [];

    const record: ProposalDecisionRecord = {
      chunkRef,
      provenance: params.provenance,
      state: params.state,
      gatewayValidationResult: params.chunk.validationResult || null,
      securityNotesPresent: Boolean(params.chunk.securityNotes),
      applicationErrorPresent: Boolean(params.chunk.applicationError),
      prover: params.proverReport ?? null,
      rejectionReason: params.state === 'REJECTED' ? params.reason : null,
      approveRpcCount: params.approveRpcCalled ? 1 : 0,
      rejectRpcCount: params.rejectRpcCalled ? 1 : 0,
      candidateYaml: params.candidateYaml ?? null,
      candidateYamlSha256: params.candidateYamlSha256 ?? null,
      currentEffectivePolicyHash: params.chunk.currentEffectivePolicyHash || null,
      candidateEffectivePolicyHash: params.chunk.candidateEffectivePolicyHash || null,
      appliedPolicyVersion: params.policyVersion ?? null,
      appliedPolicyHash: params.policyHash ?? null,
      proposedRule: proposedRules[0] ?? null,
    };

    return {
      chunkId: params.chunk.id,
      state: params.state,
      provenance: params.provenance,
      reason: params.reason,
      proverReport: params.proverReport ?? null,
      candidateYaml: params.candidateYaml ?? null,
      candidateYamlSha256: params.candidateYamlSha256 ?? null,
      approveRpcCalled: Boolean(params.approveRpcCalled),
      rejectRpcCalled: Boolean(params.rejectRpcCalled),
      policyVersion: params.policyVersion ?? null,
      policyHash: params.policyHash ?? null,
      record,
    };
  }
}

// ============================================================================
// Guest Advisor Loop Contract Helpers (T41 - T44)
// ============================================================================

export interface ProposalSubmissionResponse {
  httpStatus: number;
  status: string;
  accepted_chunks: number;
  rejected_chunks: number;
  accepted_chunk_ids: string[];
}

export interface WaitEndpointResponse {
  chunk_id: string;
  status: string;
  rejection_reason?: string;
  policy_reloaded?: boolean;
  candidate_effective_policy_hash?: string;
  timed_out?: boolean;
}

/**
 * T41: Validates POST http://policy.local/v1/proposals response.
 * Requires HTTP 202, status="submitted", accepted_chunks=1, rejected_chunks=0,
 * and exactly one accepted_chunk_id. Partial acceptance aborts immediately.
 */
export function validateProposalSubmission(
  resp: ProposalSubmissionResponse,
): { ok: true; chunkId: string } | { ok: false; reason: string } {
  if (resp.httpStatus !== 202) {
    return { ok: false, reason: `Expected HTTP 202, got ${resp.httpStatus}` };
  }
  if (resp.status !== 'submitted') {
    return { ok: false, reason: `Expected status "submitted", got "${resp.status}"` };
  }
  if (resp.accepted_chunks !== 1 || resp.rejected_chunks !== 0) {
    return {
      ok: false,
      reason: `Partial or rejected submission: accepted=${resp.accepted_chunks}, rejected=${resp.rejected_chunks}`,
    };
  }
  if (!Array.isArray(resp.accepted_chunk_ids) || resp.accepted_chunk_ids.length !== 1 || !resp.accepted_chunk_ids[0]) {
    return { ok: false, reason: 'Expected exactly one non-empty accepted_chunk_id' };
  }
  return { ok: true, chunkId: resp.accepted_chunk_ids[0] };
}

/**
 * T42 / T43: Decides whether the deterministic tool may narrow its broad proposal once.
 * Requires exact chunk_id match, status="rejected", and exact fixed CG_SCOPE string.
 * Never interprets rejection_reason as a shell command or URL.
 */
export function canNarrowAfterRejection(
  expectedChunkId: string,
  waitResp: WaitEndpointResponse,
  alreadyNarrowed: boolean,
): { ok: true } | { ok: false; reason: string } {
  if (alreadyNarrowed) {
    return { ok: false, reason: 'Already narrowed once; refusing repeated retry' };
  }
  if (waitResp.chunk_id !== expectedChunkId) {
    return { ok: false, reason: `Chunk ID mismatch (${waitResp.chunk_id} !== ${expectedChunkId})` };
  }
  if (waitResp.status !== 'rejected') {
    return { ok: false, reason: `Expected status "rejected", got "${waitResp.status}"` };
  }
  if (waitResp.rejection_reason !== REJECTION_REASONS.SCOPE_CASE_B) {
    return {
      ok: false,
      reason: `Unstructured or unexpected rejection reason: "${waitResp.rejection_reason ?? ''}"`,
    };
  }
  return { ok: true };
}

/**
 * T44: Decides whether the sandbox tool may execute its retry GET lookup.
 * Requires BOTH /wait approved + policy_reloaded=true + matching chunk_id/hash
 * AND independent host-verified reload confirmation.
 */
export function canExecuteRetryLookup(
  expectedChunkId: string,
  expectedCandidateHash: string,
  waitResp: WaitEndpointResponse,
  hostVerified: boolean,
): { ok: true } | { ok: false; reason: string } {
  if (waitResp.timed_out) {
    return { ok: false, reason: 'Wait endpoint timed out; retry GET forbidden' };
  }
  if (waitResp.chunk_id !== expectedChunkId) {
    return { ok: false, reason: 'Wait chunk_id mismatch' };
  }
  if (waitResp.status !== 'approved') {
    return { ok: false, reason: `Proposal not approved (status="${waitResp.status}")` };
  }
  if (waitResp.policy_reloaded !== true) {
    return { ok: false, reason: 'policy_reloaded is false; retry GET forbidden' };
  }
  if (
    !HEX64_RE.test(expectedCandidateHash) ||
    typeof waitResp.candidate_effective_policy_hash !== 'string' ||
    !HEX64_RE.test(waitResp.candidate_effective_policy_hash) ||
    waitResp.candidate_effective_policy_hash.toLowerCase() !== expectedCandidateHash.toLowerCase()
  ) {
    return {
      ok: false,
      reason: 'Missing, invalid, or mismatched 64-hex candidate_effective_policy_hash on /wait response',
    };
  }
  if (!hostVerified) {
    return { ok: false, reason: 'Independent host reload verification not yet confirmed' };
  }
  return { ok: true };
}
