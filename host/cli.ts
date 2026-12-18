import fs from 'node:fs/promises';
import path from 'node:path';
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

/**
 * Runs the host ClauseGate daemon against a live mTLS OpenShell gateway for a single
 * sandbox case (A-auto, A-gated, B, or D) until the expected decision(s) settle or
 * timeout expires, then writes a sanitized case result JSON.
 */
async function cmdWatchDaemon(flags: Record<string, string>): Promise<number> {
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

  if (!mtlsDir || !boundaryPath || !basePath || !sandboxName || !outPath) {
    console.error(
      'Usage: watch-daemon --mtls-dir <dir> --base <yaml> --boundary <yaml> --sandbox <name> --mode <A-auto|A-gated|B|D> --out <json>',
    );
    return 2;
  }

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
  const allowAutoApproveNarrowed = mode === 'B' || mode === 'D';

  const engine = new ClauseGateEngine({
    gateway: adapter,
    prover,
    journal,
    logs,
    pseudonymizer,
    boundaryPath,
    allowedWorkspaces: [workspace],
    requireManualMode: !isAutoMode,
    allowAutoApproveNarrowed,
    requirePriorBroadRejection: mode === 'B' || mode === 'D',
    requireSupervisorLoadedEvent: true,
    expectedBasePolicy,
    reloadPollAttempts: 50,
    reloadPollIntervalMs: 500,
  });

  const target = await engine.verifyTarget(workspace, sandboxName);
  if (!target.ok || !target.sandbox || !target.config) {
    console.error(`Target verification failed (${target.disposition}): ${target.reason}`);
    return 1;
  }

  const sandbox = target.sandbox;
  const rulesBefore = extractSanitizedRules(target.config.policy);
  const watchAbort = new AbortController();

  // Start OCSF watchLogs BEFORE signaling sandbox readiness (§4)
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
  let mechanisticWaitStart = 0;

  try {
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
              appliedPolicyVersion: null,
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
          if (r.state === 'VERIFIED' && !hostVerifiedSignaled) {
            await writeGuestSyncMarker(
              adapter,
              workspace,
              sandboxName,
              `${syncDir}/host-verified`,
              r.policyHash ?? 'verified',
            );
            hostVerifiedSignaled = true;
          }
        }
      }

      if (mode === 'A-gated' && decisions.some((d) => d.state === 'REJECTED')) {
        break;
      }
      if ((mode === 'B' || mode === 'D') && hostVerifiedSignaled) {
        // Give the guest tool a short window to finish its OSV GET and emit final logs
        await new Promise((r) => setTimeout(r, 4_000));
        break;
      }

      await new Promise((r) => setTimeout(r, 1_000));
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

  const caseOutput = {
    mode,
    sandboxRef: pseudonymizer.pseudonymize('sandbox', sandbox.id),
    baseYamlSha256: sha256Hex(Buffer.from(baseYaml, 'utf8')),
    boundaryYamlSha256: sha256Hex(Buffer.from(boundaryYaml, 'utf8')),
    rulesBefore,
    rulesAfter,
    decisions,
    events: logState.events,
    completeness: logState.completeness,
    warnings: logState.warnings,
    requireBinaryIdentity: logState.requireBinaryIdentityBySandbox.get(sandbox.id) === true,
    finalPolicyVersion: finalConfig.version,
    finalPolicyHash: finalConfig.policyHash,
  };

  await fs.mkdir(path.dirname(outPath), { recursive: true });
  await fs.writeFile(outPath, `${JSON.stringify(caseOutput, null, 2)}\n`, 'utf8');
  console.log(`WATCH_DAEMON_DONE mode=${mode} decisions=${decisions.length} completeness=${logState.completeness}`);
  return 0;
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

main().catch((err: unknown) => {
  console.error((err as Error).message);
  process.exitCode = 1;
});
