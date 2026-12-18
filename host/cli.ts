import fs from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type { CaseId, CaseRecord, ClauseGatePayload } from '../contracts/types.js';
import { sealBundle, verifyBundleJson } from './bundle.js';
import { ClauseGateEngine } from './engine.js';
import { FileIntentJournal } from './journal.js';
import { sha256Hex } from './jcs.js';
import { LogStreamCollector } from './logs.js';
import { extractSanitizedRules, parseYamlPolicyToPolicyLike } from './policy.js';
import { OpenShellProverRunner } from './prover.js';
import { Pseudonymizer } from './sanitizer.js';
import { LiveOpenShellAdapter, runDiagnosticRuleCli } from './sdk-adapter.js';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX64_RE = /^[0-9a-f]{64}$/i;
const GHSA_RE = /^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/;
const CVE_RE = /^CVE-\d{4}-\d{4,}$/;

function parseArgs(argv: string[]): { command: string; positional: string[]; flags: Record<string, string> } {
  const [command = '', ...rest] = argv;
  const positional: string[] = [];
  const flags: Record<string, string> = {};
  for (let i = 0; i < rest.length; i += 1) {
    const arg = rest[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const next = rest[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        flags[key] = next;
        i += 1;
      } else {
        flags[key] = 'true';
      }
    } else {
      positional.push(arg);
    }
  }
  return { command, positional, flags };
}

async function cmdVerifyBundle(filePath: string): Promise<number> {
  const raw = await fs.readFile(filePath, 'utf8');
  const res = verifyBundleJson(raw);
  if (!res.ok) {
    console.error(`BUNDLE VERIFICATION FAILED (${filePath}):`);
    for (const err of res.errors) {
      console.error(`  - ${err}`);
    }
    return 1;
  }
  console.log(`BUNDLE OK: ${filePath} sha256=${res.sha256}`);
  return 0;
}

async function cmdProverCheck(flags: Record<string, string>): Promise<number> {
  const candidatePath = flags.candidate;
  const boundaryPath = flags.boundary;
  const proverBin = flags.prover ?? '/usr/bin/openshell-prover';
  if (!candidatePath || !boundaryPath) {
    console.error('Usage: prover-check --candidate <path> --boundary <path> [--prover <bin>]');
    return 2;
  }
  const candidateYaml = await fs.readFile(candidatePath, 'utf8');
  const runner = new OpenShellProverRunner(proverBin);
  const evaluation = await runner.checkBoundary(candidateYaml, boundaryPath);
  console.log(JSON.stringify(evaluation, null, 2));
  return evaluation.status === 'WITHIN_BOUNDARY' ? 0 : 1;
}

async function cmdSealBundle(flags: Record<string, string>): Promise<number> {
  const inPath = flags.in;
  const outPath = flags.out;
  if (!inPath || !outPath) {
    console.error('Usage: seal-bundle --in <payload.json> --out <bundle.json>');
    return 2;
  }
  const raw = await fs.readFile(inPath, 'utf8');
  const payload = JSON.parse(raw) as ClauseGatePayload;
  const sealed = sealBundle(payload);
  const serialized = `${JSON.stringify(sealed, null, 2)}\n`;
  const check = verifyBundleJson(serialized);
  if (!check.ok) {
    console.error(`Sealed bundle failed self-verification: ${check.errors.join('; ')}`);
    return 1;
  }
  await fs.mkdir(path.dirname(outPath), { recursive: true });
  await fs.writeFile(outPath, serialized, 'utf8');
  console.log(`SEALED OK: ${outPath} sha256=${sealed.sha256}`);
  return 0;
}

async function readGuestCorrelationChunkId(
  adapter: LiveOpenShellAdapter,
  workspace: string,
  sandboxName: string,
  guestPath: string,
): Promise<string | null> {
  try {
    const res = await adapter.execInSandbox(
      workspace,
      sandboxName,
      ['sh', '-c', `test -f "${guestPath}" && head -c 256 "${guestPath}"`],
      5,
    );
    if (res.exitCode !== 0) return null;
    const text = res.stdout.toString('utf8').trim();
    if (!text || text.length > 256) return null;
    const parsed = JSON.parse(text) as { chunk_id?: unknown };
    if (typeof parsed.chunk_id === 'string' && UUID_RE.test(parsed.chunk_id)) {
      return parsed.chunk_id;
    }
    return null;
  } catch {
    return null;
  }
}

async function writeGuestSyncMarker(
  adapter: LiveOpenShellAdapter,
  workspace: string,
  sandboxName: string,
  markerPath: string,
  content: string,
): Promise<void> {
  const dir = path.posix.dirname(markerPath);
  await adapter.execInSandbox(
    workspace,
    sandboxName,
    ['sh', '-c', `mkdir -p "${dir}" && printf '%s\n' "${content}" > "${markerPath}.tmp" && mv "${markerPath}.tmp" "${markerPath}"`],
    5,
  );
}

async function readGuestLookupResult(
  adapter: LiveOpenShellAdapter,
  workspace: string,
  sandboxName: string,
  guestPath: string,
): Promise<{
  advisoryId: string;
  cveAlias: string;
  httpStatus: number;
  initialDeniedEpochMs: number | null;
  retry200EpochMs: number | null;
} | null> {
  try {
    const res = await adapter.execInSandbox(
      workspace,
      sandboxName,
      ['sh', '-c', `test -f "${guestPath}" && head -c 512 "${guestPath}"`],
      5,
    );
    if (res.exitCode !== 0) return null;
    const text = res.stdout.toString('utf8').trim();
    if (!text || text.length > 512) return null;
    const parsed = JSON.parse(text) as Record<string, unknown>;
    if (
      typeof parsed.advisoryId !== 'string' ||
      !GHSA_RE.test(parsed.advisoryId) ||
      typeof parsed.cveAlias !== 'string' ||
      !CVE_RE.test(parsed.cveAlias) ||
      typeof parsed.httpStatus !== 'number' ||
      !Number.isInteger(parsed.httpStatus)
    ) {
      return null;
    }
    const initialDeniedEpochMs =
      typeof parsed.initialDeniedEpochMs === 'number' && Number.isFinite(parsed.initialDeniedEpochMs)
        ? Math.trunc(parsed.initialDeniedEpochMs)
        : null;
    const retry200EpochMs =
      typeof parsed.retry200EpochMs === 'number' && Number.isFinite(parsed.retry200EpochMs)
        ? Math.trunc(parsed.retry200EpochMs)
        : null;
    return {
      advisoryId: parsed.advisoryId,
      cveAlias: parsed.cveAlias,
      httpStatus: parsed.httpStatus,
      initialDeniedEpochMs,
      retry200EpochMs,
    };
  } catch {
    return null;
  }
}

async function guestMarkerExists(
  adapter: LiveOpenShellAdapter,
  workspace: string,
  sandboxName: string,
  guestPath: string,
): Promise<boolean> {
  try {
    const res = await adapter.execInSandbox(
      workspace,
      sandboxName,
      ['test', '-f', guestPath],
      5,
    );
    return res.exitCode === 0;
  } catch {
    return false;
  }
}

async function verifySandboxCurlBinary(
  adapter: LiveOpenShellAdapter,
  workspace: string,
  sandboxName: string,
  expectedSha256: string,
): Promise<{ ok: boolean; reason: string }> {
  try {
    const res = await adapter.execInSandbox(
      workspace,
      sandboxName,
      ['sh', '-c', 'readlink -f /usr/bin/curl && /usr/bin/sha256sum /usr/bin/curl'],
      5,
    );
    if (res.exitCode !== 0) {
      return { ok: false, reason: `sha256sum /usr/bin/curl failed (exit ${res.exitCode})` };
    }
    const lines = res.stdout.toString('utf8').trim().split(/\r?\n/);
    const realPath = (lines[0] ?? '').trim();
    const shaToken = ((lines[1] ?? '').trim().split(/\s+/)[0] ?? '').toLowerCase();
    if (realPath !== '/usr/bin/curl') {
      return { ok: false, reason: `Unexpected /usr/bin/curl realpath: ${realPath}` };
    }
    if (!HEX64_RE.test(shaToken) || shaToken !== expectedSha256.toLowerCase()) {
      return { ok: false, reason: `Live /usr/bin/curl SHA-256 mismatch` };
    }
    return { ok: true, reason: 'ok' };
  } catch (err: unknown) {
    return { ok: false, reason: `Failed verifying /usr/bin/curl: ${(err as Error).message}` };
  }
}

function extractCreationSourceFromMetadata(
  annotations: Record<string, string>,
  labels: Record<string, string>,
): string | null {
  for (const source of [annotations, labels]) {
    for (const [k, v] of Object.entries(source)) {
      if (!v) continue;
      const kl = k.toLowerCase();
      if (kl.includes('creation-source') || kl.includes('creation_source') || kl.includes('created-by')) {
        return v;
      }
    }
  }
  return null;
}

export function requireExpectedCurlSha256(
  raw: string | undefined,
): { ok: true; sha256: string } | { ok: false; reason: string } {
  const trimmed = (raw ?? '').trim().toLowerCase();
  if (!trimmed || !HEX64_RE.test(trimmed)) {
    return {
      ok: false,
      reason: `Missing or invalid --expected-curl-sha256 (exact 64-char lowercase hex SHA-256 required before any decision)`,
    };
  }
  return { ok: true, sha256: trimmed };
}

/**
 * Runs the host ClauseGate daemon against a live mTLS OpenShell gateway for a single
 * sandbox case (A-auto, A-gated, B, C, or D) until the expected decision(s) settle or
 * timeout expires, then writes a sanitized case result JSON.
 */
export async function cmdWatchDaemon(flags: Record<string, string>): Promise<number> {
  const gateway = flags.gateway ?? 'https://127.0.0.1:17670';
  const mtlsDir = flags['mtls-dir'];
  const boundaryPath = flags.boundary;
  const basePath = flags.base;
  const sandboxName = flags.sandbox;
  const workspace = flags.workspace ?? 'default';
  const mode = (flags.mode ?? 'B') as CaseId;
  const outPath = flags.out;
  const journalPath = flags.journal ?? `/tmp/clausegate-journal-${mode}.json`;
  const runId = flags['run-id'] ?? 'run1';
  const proverBin = flags.prover ?? '/usr/bin/openshell-prover';
  const durationSec = Number(flags['timeout-secs'] ?? '95');
  const curlShaCheck = requireExpectedCurlSha256(flags['expected-curl-sha256']);
  const waitForMarkerPath = flags['wait-for-marker'] ?? '';

  if (!mtlsDir || !boundaryPath || !basePath || !sandboxName || !outPath) {
    console.error(
      'Usage: watch-daemon --mtls-dir <dir> --base <yaml> --boundary <yaml> --sandbox <name> --mode <A-auto|A-gated|B|C|D> --expected-curl-sha256 <64-hex> --out <json>',
    );
    return 2;
  }
  if (!curlShaCheck.ok) {
    console.error(`FATAL (P0-1): ${curlShaCheck.reason}`);
    return 2;
  }
  const expectedCurlSha256 = curlShaCheck.sha256;

  const daemonStartedAtUtc = new Date().toISOString();
  const [baseYaml, boundaryYaml] = await Promise.all([
    fs.readFile(basePath, 'utf8'),
    fs.readFile(boundaryPath, 'utf8'),
  ]);
  const expectedBasePolicy = parseYamlPolicyToPolicyLike(baseYaml);
  const adapter = await LiveOpenShellAdapter.connectMtls({ gateway, mtlsDir });
  const pseudonymizer = new Pseudonymizer();
  const logs = new LogStreamCollector(pseudonymizer);
  const journal = new FileIntentJournal(journalPath);
  const prover = new OpenShellProverRunner(proverBin);

  const isAutoMode = mode === 'A-auto';
  const isObserverMode = mode === 'C';
  const allowAutoApproveNarrowed = mode === 'B' || mode === 'D';

  const engine = new ClauseGateEngine({
    gateway: adapter,
    prover,
    journal,
    logs,
    pseudonymizer,
    boundaryPath,
    allowedWorkspaces: [workspace],
    requireManualMode: !isAutoMode && !isObserverMode,
    allowAutoApproveNarrowed,
    requirePriorBroadRejection: mode === 'B' || mode === 'D',
    requireSupervisorLoadedEvent: true,
    requireBinaryIdentityEvidence: true,
    expectedBasePolicy: isObserverMode ? undefined : expectedBasePolicy,
    reloadPollAttempts: 50,
    reloadPollIntervalMs: 500,
  });

  // P0-1: Discover sandbox identity first, then attach watchLogs BEFORE approval-eligibility checks
  const discovered = await engine.discoverTarget(workspace, sandboxName);
  if (!discovered.ok || !discovered.sandbox || !discovered.config) {
    console.error(`Target discovery failed (${discovered.disposition}): ${discovered.reason}`);
    return 1;
  }

  const sandbox = discovered.sandbox;
  const rulesBefore = extractSanitizedRules(discovered.config.policy);
  const sandboxMeta = await adapter.getSandboxMetadata(workspace, sandboxName).catch(() => null);
  const sandboxCreatedAtUtc =
    sandboxMeta?.createdAtUtc ??
    (sandbox.createdAtMs && sandbox.createdAtMs > 0
      ? new Date(sandbox.createdAtMs).toISOString()
      : daemonStartedAtUtc);
  const creationSource = sandboxMeta
    ? extractCreationSourceFromMetadata(sandboxMeta.annotations, sandboxMeta.labels)
    : null;

  const watchAbort = new AbortController();

  // Start OCSF watchLogs BEFORE approval-eligibility checks and BEFORE signaling sandbox readiness (P0-1, §4)
  const logPump = (async () => {
    try {
      for await (const ev of adapter.watchLogs(workspace, sandboxName, {
        followLogs: true,
        followEvents: true,
        logSources: ['gateway', 'sandbox'],
        logTailLines: 200,
        signal: watchAbort.signal,
      })) {
        logs.ingest(ev, sandbox.id);
      }
    } catch (err: unknown) {
      if (!watchAbort.signal.aborted) {
        logs.markIncomplete(`watchLogs stream terminated early: ${(err as Error).message}`);
      }
    }
  })();

  const syncDir = `/tmp/cg-run-${runId}`;
  const decisions: CaseRecord['decisions'] = [];
  const deadline = Date.now() + durationSec * 1_000;
  let broadAllowedSignaled = false;
  let hostVerifiedSignaled = false;
  let quarantined = false;
  let mechanisticWaitStart = 0;
  let curlSha256Verified: boolean | null = null;
  let lookupResult: {
    advisoryId: string;
    cveAlias: string;
    httpStatus: number;
    sameSandboxVerified: boolean;
    outsidePathDenied: boolean | null;
    outsidePathStatus: string | null;
  } | null = null;
  let denialToResponseMs: number | null = null;

  try {
    // P0-1: Bounded wait for initial supervisor CONFIG:CONFIGURED require_binary_identity=true
    const rbiDeadline = Math.min(deadline, Date.now() + 15_000);
    while (Date.now() < rbiDeadline) {
      if (logs.requireBinaryIdentityBySandbox.get(sandbox.id) === true) {
        break;
      }
      await new Promise((r) => setTimeout(r, 250));
    }

    // Now run full approval-eligibility target check (with requireBinaryIdentityEvidence: true)
    const target = await engine.verifyTarget(workspace, sandboxName);
    if (!target.ok || !target.sandbox || !target.config) {
      console.error(`Target verification failed (${target.disposition}): ${target.reason}`);
      return 1;
    }

    // P0-1: Always verify live in-sandbox /usr/bin/curl SHA-256 against required 64-hex digest BEFORE any decision
    const curlCheck = await verifySandboxCurlBinary(
      adapter,
      workspace,
      sandboxName,
      expectedCurlSha256,
    );
    if (!curlCheck.ok) {
      console.error(`Live curl binary verification failed: ${curlCheck.reason}`);
      return 1;
    }
    curlSha256Verified = true;

    if (isObserverMode) {
      // Case C read-only observer: signal readiness, wait for guest done marker, collect real watchLogs
      await writeGuestSyncMarker(adapter, workspace, sandboxName, `${syncDir}/gate-ready`, 'ready');
      const markerToWait = waitForMarkerPath || `${syncDir}/case-c-done`;
      while (Date.now() < deadline) {
        if (await guestMarkerExists(adapter, workspace, sandboxName, markerToWait)) {
          await new Promise((r) => setTimeout(r, 1_500));
          break;
        }
        await new Promise((r) => setTimeout(r, 500));
      }
    } else {
      if (mode === 'B' || mode === 'D') {
        engine.setMechanisticNoProposalWindow(workspace, sandboxName, sandbox.id, true);
        await writeGuestSyncMarker(adapter, workspace, sandboxName, `${syncDir}/gate-ready`, 'ready');
      }
      while (Date.now() < deadline) {
        if (isAutoMode) {
          // A-auto: read-only observation only, never mutate or approve/reject
          const allDrafts = await adapter.getDraftPolicy(workspace, sandboxName, '');
          if (allDrafts.chunks.length > 0 && logs.autoApprovedChunks.size > 0) {
            for (const ch of allDrafts.chunks) {
              const autoEv = logs.autoApprovedChunks.get(ch.id);
              decisions.push({
                chunkRef: pseudonymizer.pseudonymize('chunk', ch.id),
                provenance: autoEv?.sourceTag === 'agent_authored' ? 'agent_authored' : 'unknown',
                state: ch.status === 'approved' ? 'AUTO_APPROVED' : 'PENDING',
                gatewayValidationResult: ch.validationResult || null,
                securityNotesPresent: Boolean(ch.securityNotes),
                applicationErrorPresent: Boolean(ch.applicationError),
                prover: null,
                rejectionReason: null,
                approveRpcCount: 0,
                rejectRpcCount: 0,
                candidateYaml: null,
                candidateYamlSha256: null,
                currentEffectivePolicyHash: ch.currentEffectivePolicyHash || null,
                candidateEffectivePolicyHash: ch.candidateEffectivePolicyHash || null,
                appliedPolicyVersion: autoEv?.policyVersion ?? null,
                appliedPolicyHash: autoEv?.policyHash ?? null,
                proposedRule:
                  extractSanitizedRules({
                    networkPolicies: ch.proposedRule ? { [ch.ruleName]: ch.proposedRule } : {},
                  })[0] ?? null,
              });
            }
            break;
          }
          await new Promise((r) => setTimeout(r, 1_000));
          continue;
        }

        // Check guest correlation files for agent_authored chunk IDs
        for (const stageFile of ['proposal-case-a.json', 'proposal-broad.json', 'proposal-narrow.json']) {
          const correlatedId = await readGuestCorrelationChunkId(
            adapter,
            workspace,
            sandboxName,
            `${syncDir}/${stageFile}`,
          );
          if (correlatedId) {
            engine.registerAcceptedChunkId(workspace, sandboxName, sandbox.id, correlatedId);
            engine.setMechanisticNoProposalWindow(workspace, sandboxName, sandbox.id, false);
          }
        }

        // In Case B/D, wait up to 30s after initial denial for mechanistic draft before allowing broad proposal
        if ((mode === 'B' || mode === 'D') && !broadAllowedSignaled) {
          if (logs.denialObservedBySandbox.get(sandbox.id) && mechanisticWaitStart === 0) {
            mechanisticWaitStart = Date.now();
          }
          const results = await engine.reviewPendingChunks(workspace, sandboxName);
          for (const r of results) {
            if (r.rejectRpcCalled || r.approveRpcCalled || r.state === 'QUARANTINED') {
              console.log(`WATCH_DECISION mode=${mode} chunk=${r.record.chunkRef} state=${r.state} reason=${r.reason}`);
              decisions.push(r.record);
            }
            if (r.state === 'QUARANTINED') {
              quarantined = true;
              break;
            }
          }
          if (quarantined) {
            break;
          }
          const mechanisticHandled = decisions.some((d) => d.provenance === 'mechanistic (inferred)');
          const waitedLongEnough =
            mechanisticWaitStart > 0 && Date.now() - mechanisticWaitStart >= 22_000;
          if (mechanisticHandled || waitedLongEnough) {
            engine.setMechanisticNoProposalWindow(workspace, sandboxName, sandbox.id, false);
            await writeGuestSyncMarker(adapter, workspace, sandboxName, `${syncDir}/allow-broad`, 'go');
            broadAllowedSignaled = true;
          }
        } else {
          const results = await engine.reviewPendingChunks(workspace, sandboxName);
          for (const r of results) {
            if (r.rejectRpcCalled || r.approveRpcCalled || r.state === 'QUARANTINED') {
              console.log(`WATCH_DECISION mode=${mode} chunk=${r.record.chunkRef} state=${r.state} reason=${r.reason}`);
              decisions.push(r.record);
            }
            if (r.state === 'QUARANTINED') {
              quarantined = true;
              break;
            }
            if (r.state === 'VERIFIED' && !hostVerifiedSignaled) {
              // P0-3: Require valid 64-hex policyHash; never write fallback string 'verified'
              if (!r.policyHash || !HEX64_RE.test(r.policyHash)) {
                console.error(`FATAL: VERIFIED result missing valid 64-hex policyHash`);
                quarantined = true;
                break;
              }
              await writeGuestSyncMarker(
                adapter,
                workspace,
                sandboxName,
                `${syncDir}/host-verified`,
                r.policyHash.toLowerCase(),
              );
              hostVerifiedSignaled = true;
            }
          }
          if (quarantined) {
            break;
          }
        }

        if (mode === 'A-gated' && decisions.some((d) => d.state === 'REJECTED')) {
          break;
        }
        if ((mode === 'B' || mode === 'D') && hostVerifiedSignaled) {
          // Wait for guest lookup-result.json and optional external done marker (e.g. after CG-OUTSIDE in Case B)
          const postDeadline = Math.min(deadline, Date.now() + 25_000);
          let rawLookup: Awaited<ReturnType<typeof readGuestLookupResult>> = null;
          while (Date.now() < postDeadline) {
            if (!rawLookup) {
              rawLookup = await readGuestLookupResult(
                adapter,
                workspace,
                sandboxName,
                `${syncDir}/lookup-result.json`,
              );
            }
            const markerDone = waitForMarkerPath
              ? await guestMarkerExists(adapter, workspace, sandboxName, waitForMarkerPath)
              : Boolean(rawLookup);
            if (rawLookup && markerDone) {
              await new Promise((r) => setTimeout(r, 1_500));
              break;
            }
            await new Promise((r) => setTimeout(r, 500));
          }
          if (rawLookup) {
            // Confirm same sandbox immutable ID after lookup
            const postSandboxes = await adapter.listSandboxes(workspace);
            const stillSame = postSandboxes.some(
              (s) => s.name === sandboxName && s.id === sandbox.id,
            );
            lookupResult = {
              advisoryId: rawLookup.advisoryId,
              cveAlias: rawLookup.cveAlias,
              httpStatus: rawLookup.httpStatus,
              sameSandboxVerified: stillSame,
              outsidePathDenied: null,
              outsidePathStatus: null,
            };
            const firstLogDenialMs = logs.firstDenialTimestampMsBySandbox.get(sandbox.id) ?? null;
            const startMs =
              firstLogDenialMs !== null &&
              rawLookup.retry200EpochMs !== null &&
              firstLogDenialMs <= rawLookup.retry200EpochMs
                ? firstLogDenialMs
                : rawLookup.initialDeniedEpochMs;
            if (startMs !== null && rawLookup.retry200EpochMs !== null && rawLookup.retry200EpochMs >= startMs) {
              denialToResponseMs = rawLookup.retry200EpochMs - startMs;
            }
          }
          break;
        }

        await new Promise((r) => setTimeout(r, 1_000));
      }
    }
  } catch (err: unknown) {
    const diag = await runDiagnosticRuleCli(sandboxName);
    console.error(`Watch daemon error: ${(err as Error).message}`);
    console.error(`Diagnostic pending:\n${diag.pendingText}`);
    return 1;
  } finally {
    watchAbort.abort();
    await logPump.catch(() => undefined);
  }

  const finalConfig = await adapter.getSandboxConfig(workspace, sandboxName);
  const rulesAfter = extractSanitizedRules(finalConfig.policy);
  const logState = logs.getState();
  const firstDenialMs = logs.firstDenialTimestampMsBySandbox.get(sandbox.id) ?? null;
  const daemonEndedAtUtc = new Date().toISOString();

  const caseOutput = {
    mode,
    sandboxRef: pseudonymizer.pseudonymize('sandbox', sandbox.id),
    createdAtUtc: sandboxCreatedAtUtc,
    daemonStartedAtUtc,
    daemonEndedAtUtc,
    creationSource,
    curlSha256Verified,
    baseYamlSha256: sha256Hex(Buffer.from(baseYaml, 'utf8')),
    boundaryYamlSha256: sha256Hex(Buffer.from(boundaryYaml, 'utf8')),
    rulesBefore,
    rulesAfter,
    decisions,
    events: logState.events,
    completeness: logState.completeness,
    warnings: logState.warnings,
    requireBinaryIdentity: logState.requireBinaryIdentityBySandbox.get(sandbox.id) === true,
    denialObserved: logState.denialObservedBySandbox.get(sandbox.id) === true,
    denialCount: logs.denialCountBySandbox.get(sandbox.id) ?? 0,
    firstDenialAtUtc: firstDenialMs !== null ? new Date(firstDenialMs).toISOString() : null,
    lookupResult,
    denialToResponseMs,
    quarantined,
    finalPolicyVersion: finalConfig.version,
    finalPolicyHash: finalConfig.policyHash,
  };

  await fs.mkdir(path.dirname(outPath), { recursive: true });
  await fs.writeFile(outPath, `${JSON.stringify(caseOutput, null, 2)}\n`, 'utf8');
  console.log(`WATCH_DAEMON_DONE mode=${mode} decisions=${decisions.length} completeness=${logState.completeness} quarantined=${String(quarantined)}`);
  return quarantined ? 1 : 0;
}

async function main(): Promise<void> {
  const { command, positional, flags } = parseArgs(process.argv.slice(2));
  let exitCode = 0;

  switch (command) {
    case 'verify-bundle':
      if (!positional[0]) {
        console.error('Usage: verify-bundle <bundle.json>');
        exitCode = 2;
      } else {
        exitCode = await cmdVerifyBundle(positional[0]);
      }
      break;
    case 'prover-check':
      exitCode = await cmdProverCheck(flags);
      break;
    case 'seal-bundle':
      exitCode = await cmdSealBundle(flags);
      break;
    case 'watch-daemon':
      exitCode = await cmdWatchDaemon(flags);
      break;
    default:
      console.error('Commands: verify-bundle | prover-check | seal-bundle | watch-daemon');
      exitCode = 2;
  }

  process.exitCode = exitCode;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main().catch((err: unknown) => {
    console.error((err as Error).message);
    process.exitCode = 1;
  });
}
