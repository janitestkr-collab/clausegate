import fs from 'node:fs/promises';
import path from 'node:path';
import { execFile } from 'node:child_process';
import {
  OpenShellClient,
  type ExecResult,
  type Health,
  type ProviderRef,
  type SandboxConfig,
  type SandboxRef,
  type WatchEvent,
  type WatchOptions,
} from '@ai-openshell/sdk';
import type {
  ApproveDraftChunkResponse,
  GetDraftPolicyResponse,
  GetSandboxPolicyStatusResponse,
  PolicyChunk,
  RejectDraftChunkResponse,
} from '@ai-openshell/sdk/raw';

export const RPC_TIMEOUT_MS = 5_000;

export interface SandboxMetadataSnapshot {
  id: string;
  name: string;
  workspace: string;
  annotations: Record<string, string>;
  labels: Record<string, string>;
  createdAtUtc: string | null;
  image: string | null;
}

export interface GatewayAdapter {
  health(): Promise<Health>;
  listSandboxes(workspace: string): Promise<SandboxRef[]>;
  getSandboxMetadata?(workspace: string, sandboxName: string): Promise<SandboxMetadataSnapshot | null>;
  getSandboxConfig(workspace: string, sandboxName: string): Promise<SandboxConfig>;
  listSandboxProviders(workspace: string, sandboxName: string): Promise<ProviderRef[]>;
  getDraftPolicy(
    workspace: string,
    sandboxName: string,
    statusFilter: 'pending' | 'approved' | 'rejected' | '',
  ): Promise<Pick<GetDraftPolicyResponse, 'chunks' | 'draftVersion'>>;
  approveDraftChunk(input: {
    workspace: string;
    sandboxName: string;
    chunkId: string;
    reviewToken: string;
    requestId: string;
  }): Promise<Pick<ApproveDraftChunkResponse, 'policyVersion' | 'policyHash'>>;
  rejectDraftChunk(input: {
    workspace: string;
    sandboxName: string;
    chunkId: string;
    reason: string;
    requestId: string;
  }): Promise<RejectDraftChunkResponse | Record<string, never>>;
  getSandboxPolicyStatus(
    workspace: string,
    sandboxName: string,
    version: number,
  ): Promise<Pick<GetSandboxPolicyStatusResponse, 'revision' | 'activeVersion'>>;
  watchLogs(
    workspace: string,
    sandboxName: string,
    options?: Omit<WatchOptions, 'workspace'>,
  ): AsyncIterable<WatchEvent>;
  execInSandbox(
    workspace: string,
    sandboxName: string,
    command: string[],
    timeoutSecs?: number,
  ): Promise<ExecResult>;
}

export interface ConnectMtlsOptions {
  gateway: string;
  mtlsDir: string;
}

function makeWorkspaceScope(workspace: string) {
  return {
    selection: {
      case: 'workspace' as const,
      value: workspace,
    },
  };
}

function timeoutSignal(ms = RPC_TIMEOUT_MS): AbortSignal {
  return AbortSignal.timeout(ms);
}

/**
 * Live adapter backed strictly by pinned @ai-openshell/sdk@0.1.13 public & raw RPCs.
 * Never invokes CLI approve, private client.grpc, or private waitForPolicyHash.
 */
export class LiveOpenShellAdapter implements GatewayAdapter {
  private readonly client: OpenShellClient;

  private constructor(client: OpenShellClient) {
    this.client = client;
  }

  static async connectMtls(opts: ConnectMtlsOptions): Promise<LiveOpenShellAdapter> {
    const [caCert, clientCert, clientKey] = await Promise.all([
      fs.readFile(path.join(opts.mtlsDir, 'ca.crt')),
      fs.readFile(path.join(opts.mtlsDir, 'tls.crt')),
      fs.readFile(path.join(opts.mtlsDir, 'tls.key')),
    ]);
    const client = await OpenShellClient.connect({
      gateway: opts.gateway,
      caCert,
      clientCert,
      clientKey,
    });
    const health = await client.health();
    if (health.status !== 'healthy' && health.status !== 'degraded') {
      throw new Error(`OpenShell gateway unhealthy: status=${health.status}`);
    }
    return new LiveOpenShellAdapter(client);
  }

  async health(): Promise<Health> {
    return this.client.health();
  }

  async listSandboxes(workspace: string): Promise<SandboxRef[]> {
    return this.client.sandbox.listAll({ workspace });
  }

  async getSandboxMetadata(workspace: string, sandboxName: string): Promise<SandboxMetadataSnapshot | null> {
    const resp = await this.client.raw.getSandbox(
      {
        workspaceScope: makeWorkspaceScope(workspace),
        name: sandboxName,
      },
      { signal: timeoutSignal() },
    );
    const sb = resp.sandbox;
    if (!sb?.metadata) return null;
    const ct = sb.metadata.createdTime;
    let createdAtUtc: string | null = null;
    if (ct && (ct.seconds !== 0n || ct.nanos !== 0)) {
      const ms = Number(ct.seconds) * 1000 + Math.floor(ct.nanos / 1_000_000);
      if (Number.isFinite(ms) && ms > 0) {
        createdAtUtc = new Date(ms).toISOString();
      }
    }
    const annotations: Record<string, string> = {
      ...(sb.spec?.template?.annotations ?? {}),
      ...(sb.metadata.annotations ?? {}),
    };
    const labels: Record<string, string> = {
      ...(sb.spec?.template?.labels ?? {}),
      ...(sb.metadata.labels ?? {}),
    };
    return {
      id: sb.metadata.id || '',
      name: sb.metadata.name || sandboxName,
      workspace: sb.metadata.workspace || workspace,
      annotations,
      labels,
      createdAtUtc,
      image: sb.spec?.template?.image || null,
    };
  }

  async getSandboxConfig(workspace: string, sandboxName: string): Promise<SandboxConfig> {
    return this.client.sandbox.getConfig(sandboxName, {
      workspace,
      signal: timeoutSignal(),
    });
  }

  async listSandboxProviders(workspace: string, sandboxName: string): Promise<ProviderRef[]> {
    return this.client.sandbox.listAllProviders(sandboxName, { workspace });
  }

  async getDraftPolicy(
    workspace: string,
    sandboxName: string,
    statusFilter: 'pending' | 'approved' | 'rejected' | '',
  ): Promise<Pick<GetDraftPolicyResponse, 'chunks' | 'draftVersion'>> {
    const resp = await this.client.raw.getDraftPolicy(
      {
        workspaceScope: makeWorkspaceScope(workspace),
        sandbox: sandboxName,
        statusFilter,
      },
      { signal: timeoutSignal() },
    );
    return {
      chunks: resp.chunks,
      draftVersion: resp.draftVersion,
    };
  }

  async approveDraftChunk(input: {
    workspace: string;
    sandboxName: string;
    chunkId: string;
    reviewToken: string;
    requestId: string;
  }): Promise<Pick<ApproveDraftChunkResponse, 'policyVersion' | 'policyHash'>> {
    const resp = await this.client.raw.approveDraftChunk(
      {
        workspaceScope: makeWorkspaceScope(input.workspace),
        sandbox: input.sandboxName,
        chunkId: input.chunkId,
        reviewToken: input.reviewToken,
        requestId: input.requestId,
      },
      { signal: timeoutSignal() },
    );
    return {
      policyVersion: resp.policyVersion,
      policyHash: resp.policyHash,
    };
  }

  async rejectDraftChunk(input: {
    workspace: string;
    sandboxName: string;
    chunkId: string;
    reason: string;
    requestId: string;
  }): Promise<RejectDraftChunkResponse> {
    return this.client.raw.rejectDraftChunk(
      {
        workspaceScope: makeWorkspaceScope(input.workspace),
        sandbox: input.sandboxName,
        chunkId: input.chunkId,
        reason: input.reason,
        requestId: input.requestId,
      },
      { signal: timeoutSignal() },
    );
  }

  async getSandboxPolicyStatus(
    workspace: string,
    sandboxName: string,
    version: number,
  ): Promise<Pick<GetSandboxPolicyStatusResponse, 'revision' | 'activeVersion'>> {
    const resp = await this.client.raw.getSandboxPolicyStatus(
      {
        workspaceScope: makeWorkspaceScope(workspace),
        sandbox: sandboxName,
        version,
        global: false,
      },
      { signal: timeoutSignal() },
    );
    return {
      revision: resp.revision,
      activeVersion: resp.activeVersion,
    };
  }

  watchLogs(
    workspace: string,
    sandboxName: string,
    options: Omit<WatchOptions, 'workspace'> = {},
  ): AsyncIterable<WatchEvent> {
    return this.client.sandbox.watchLogs(sandboxName, {
      workspace,
      followLogs: options.followLogs ?? true,
      followEvents: options.followEvents ?? true,
      logSources: options.logSources ?? ['gateway', 'sandbox'],
      logTailLines: options.logTailLines ?? 200,
      resumeAfterCursor: options.resumeAfterCursor,
      signal: options.signal,
    });
  }

  async execInSandbox(
    workspace: string,
    sandboxName: string,
    command: string[],
    timeoutSecs = 10,
  ): Promise<ExecResult> {
    return this.client.sandbox.exec(sandboxName, command, {
      workspace,
      noLoginShell: true,
      timeoutSecs,
    });
  }
}

export interface DiagnosticCliSnapshot {
  pendingText: string;
  historyText: string;
}

/**
 * Diagnostic-only CLI reader (`openshell rule get <name> --status pending` and
 * `openshell rule history <name>`). Never used for approvals, rejections, or
 * policy mutations.
 */
export async function runDiagnosticRuleCli(
  sandboxName: string,
  openshellBin = 'openshell',
): Promise<DiagnosticCliSnapshot> {
  const runOne = (args: string[]): Promise<string> =>
    new Promise((resolve) => {
      execFile(
        openshellBin,
        args,
        { shell: false, timeout: 5_000, maxBuffer: 128 * 1024, encoding: 'utf8' },
        (err, stdout, stderr) => {
          if (err) {
            resolve(`diagnostic_error: ${stderr || err.message}`);
            return;
          }
          resolve(stdout);
        },
      );
    });

  const [pendingText, historyText] = await Promise.all([
    runOne(['rule', 'get', sandboxName, '--status', 'pending']),
    runOne(['rule', 'history', sandboxName]),
  ]);

  return { pendingText, historyText };
}

export type PolicyChunkLike = Partial<PolicyChunk>;
