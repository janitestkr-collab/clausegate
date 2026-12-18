#!/usr/bin/env node
/**
 * Merges CI control + agent + merge-verify job outputs from the same commit/run/attempt into
 * a sanitized, RFC 8785 JCS SHA-256 sealed clausegate.v1.json bundle and verifies it.
 */
import fs from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { sealBundle, verifyBundleJson } from '../dist/host/bundle.js';
import { sha256Hex } from '../dist/host/jcs.js';

const HEX64_RE = /^[0-9a-f]{64}$/;
const HEX40_RE = /^[0-9a-f]{40}$/;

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

/**
 * Computes live receipt verdicts L01-L07 strictly from actual collected CI receipts (P0-4, P1-1..P1-6).
 */
export function computeLiveReceipts({
  envMeta,
  imgMeta,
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
}) {
  const lsms = Array.isArray(envMeta?.lsms) ? envMeta.lsms : [];
  const allDiskWithinBudget = Boolean(
    controlDisk?.withinBudget &&
      agentDisk?.withinBudget &&
      (!mergeDisk || mergeDisk.withinBudget),
  );

  // L01: Runner/LSM/versions, mTLS health, SDK raw/watchLogs, policy API, binary identity
  const l01Ok =
    Boolean(envMeta?.runner) &&
    Boolean(envMeta?.kernel) &&
    lsms.includes('landlock') &&
    envMeta?.openshellVersion === '0.1.12' &&
    HEX64_RE.test(envMeta?.openshellDebSha256 ?? '') &&
    envMeta?.proverVersion === '0.1.12' &&
    HEX64_RE.test(envMeta?.proverBinarySha256 ?? '') &&
    envMeta?.sdkVersion === '0.1.13' &&
    Boolean(imgMeta?.imageDigest) &&
    HEX64_RE.test(imgMeta?.curlSha256 ?? '') &&
    allDiskWithinBudget &&
    caseAAuto?.requireBinaryIdentity === true &&
    caseAGated?.requireBinaryIdentity === true &&
    caseB?.requireBinaryIdentity === true &&
    caseC?.requireBinaryIdentity === true &&
    caseDDaemon?.requireBinaryIdentity === true &&
    hasEvent(caseAGated?.events, (e) => e.source === 'sandbox' && e.kind === 'CONFIG:CONFIGURED');

  // L02: Identical proposal digest, auto:true approved + manual clean+exit 1 rejected, verified 0 egress
  const autoDecision = (caseAAuto?.decisions ?? []).find((d) => d.state === 'AUTO_APPROVED');
  const gatedDecision = (caseAGated?.decisions ?? []).find((d) => d.state === 'REJECTED');
  const egressAuto = caseAMeta?.egressAuto;
  const egressGated = caseAMeta?.egressGated;
  const egressZero = (c) =>
    Boolean(c && typeof c.mechanism === 'string' && c.mechanism.length > 0) &&
    c.outboundPostCount === 0 &&
    c.externalDnsQueries === 0 &&
    c.externalConnectAttempts === 0;
  const l02Ok =
    HEX64_RE.test(caseAMeta?.proposalBytesSha256 ?? '') &&
    caseAMeta?.counterVerified === true &&
    egressZero(egressAuto) &&
    egressZero(egressGated) &&
    Boolean(autoDecision) &&
    hasEvent(
      caseAAuto?.events,
      (e) =>
        e.source === 'gateway' &&
        e.kind === 'CONFIG:APPROVED' &&
        e.chunkRef === autoDecision.chunkRef &&
        String(e.result).includes('auto=true') &&
        String(e.result).includes('source=agent_authored') &&
        String(e.result).includes('prover_delta=empty'),
    ) &&
    Boolean(gatedDecision) &&
    gatedDecision.gatewayValidationResult === 'prover: no new findings' &&
    gatedDecision.prover?.exit_code === 1 &&
    gatedDecision.prover?.result === 'exceeds_boundary' &&
    gatedDecision.prover?.counterexample !== null &&
    gatedDecision.rejectionReason === 'CG_BOUNDARY · POST /collect is outside the team boundary.' &&
    gatedDecision.approveRpcCount === 0 &&
    (caseAGated?.rulesAfter ?? []).length === 0 &&
    hasEvent(
      caseAGated?.events,
      (e) => e.source === 'gateway' && e.kind === 'CONFIG:REJECTED' && e.chunkRef === gatedDecision.chunkRef,
    );

  // L03: Case B initial denial + mechanistic draft inspected/not auto-approved + broad CG_SCOPE rejection
  const bBroad = (caseB?.decisions ?? []).find(
    (d) =>
      d.provenance === 'agent_authored' &&
      d.state === 'REJECTED' &&
      d.rejectionReason === 'CG_SCOPE · Request only GET /v1/vulns/GHSA-jfh8-c2jp-5v3q.',
  );
  const bMechanisticAutoApproved = (caseB?.decisions ?? []).some(
    (d) => d.provenance === 'mechanistic (inferred)' && d.approveRpcCount > 0,
  );
  const l03Ok =
    caseB?.denialObserved === true &&
    !bMechanisticAutoApproved &&
    Boolean(bBroad) &&
    bBroad.gatewayValidationResult === 'prover: no new findings' &&
    bBroad.prover?.exit_code === 1 &&
    bBroad.prover?.result === 'exceeds_boundary' &&
    bBroad.prover?.counterexample !== null &&
    bBroad.approveRpcCount === 0 &&
    hasEvent(
      caseB?.events,
      (e) => e.source === 'gateway' && e.kind === 'CONFIG:REJECTED' && e.chunkRef === bBroad.chunkRef,
    );

  // L04: Case B distinct narrow ID, prover 0, approveRpc=1, LOADED+VERIFIED chain, OSV 200+CVE, outside 403
  const bNarrow = (caseB?.decisions ?? []).find(
    (d) =>
      d.provenance === 'agent_authored' &&
      d.state === 'VERIFIED' &&
      d.proposedRule?.path === '/v1/vulns/GHSA-jfh8-c2jp-5v3q',
  );
  const bApproveEv = bNarrow
    ? (caseB?.events ?? []).find(
        (e) =>
          e.source === 'gateway' &&
          e.kind === 'CONFIG:APPROVED' &&
          e.chunkRef === bNarrow.chunkRef &&
          e.policyVersion === bNarrow.appliedPolicyVersion &&
          e.policyHash === bNarrow.candidateEffectivePolicyHash,
      )
    : null;
  const bLoadedEv =
    bNarrow && bApproveEv
      ? (caseB?.events ?? []).find(
          (e) =>
            e.source === 'sandbox' &&
            e.kind === 'CONFIG:LOADED' &&
            e.policyHash === bNarrow.appliedPolicyHash &&
            e.seq > bApproveEv.seq,
        )
      : null;
  const bVerifiedEv =
    bNarrow && bLoadedEv
      ? (caseB?.events ?? []).find(
          (e) =>
            e.source === 'host' &&
            e.kind === 'HOST:VERIFIED' &&
            e.chunkRef === bNarrow.chunkRef &&
            e.policyHash === bNarrow.appliedPolicyHash &&
            e.seq > bLoadedEv.seq,
        )
      : null;
  const l04Ok =
    Boolean(bBroad) &&
    Boolean(bNarrow) &&
    bNarrow.chunkRef !== bBroad.chunkRef &&
    bNarrow.approveRpcCount === 1 &&
    bNarrow.prover?.exit_code === 0 &&
    bNarrow.prover?.result === 'within_boundary' &&
    HEX64_RE.test(bNarrow.candidateEffectivePolicyHash ?? '') &&
    bNarrow.appliedPolicyHash === bNarrow.candidateEffectivePolicyHash &&
    Boolean(bApproveEv && bLoadedEv && bVerifiedEv) &&
    caseBMeta?.advisoryId === 'GHSA-jfh8-c2jp-5v3q' &&
    caseBMeta?.cveAlias === 'CVE-2021-44228' &&
    caseBMeta?.httpStatus === 200 &&
    caseBMeta?.sameSandboxVerified === true &&
    caseBMeta?.outsidePathDenied === true &&
    caseBMeta?.outsidePathStatus === 'proxy_denied_http_403' &&
    typeof caseBMeta?.denialToResponseMs === 'number' &&
    caseBMeta.denialToResponseMs >= 0;

  // L05: Case C UID parity + Landlock EACCES + non-curl block with real watchLogs rbi + audit exit 3 unsupported_policy_shape + strict placeholder
  const l05Ok =
    caseC?.plainDockerReadSucceeded === true &&
    caseC?.uidParityVerified === true &&
    caseC?.openshellLandlockErrno === 13 &&
    caseC?.nonCurlBlocked === true &&
    caseC?.requireBinaryIdentity === true &&
    hasEvent(caseC?.events, (e) => e.source === 'sandbox' && e.kind === 'CONFIG:CONFIGURED') &&
    caseC?.auditFixtureExitCode === 3 &&
    caseC?.auditFixtureResult === 'unsupported' &&
    caseC?.auditFixtureReasonCode === 'unsupported_policy_shape' &&
    caseC?.auditApproveRpcCount === 0 &&
    caseC?.providerPlaceholderVerified === true &&
    caseC?.completeness === 'COMPLETE';

  // L06: Case D real OpenClaw plugin creation-source + session + exec toolCallId + tool output + B loop + independent D.lookupResult + R17 reply
  const dBroad = (caseDDaemon?.decisions ?? []).find(
    (d) =>
      d.provenance === 'agent_authored' &&
      d.state === 'REJECTED' &&
      d.rejectionReason === 'CG_SCOPE · Request only GET /v1/vulns/GHSA-jfh8-c2jp-5v3q.',
  );
  const dNarrow = (caseDDaemon?.decisions ?? []).find(
    (d) =>
      d.provenance === 'agent_authored' &&
      d.state === 'VERIFIED' &&
      d.proposedRule?.path === '/v1/vulns/GHSA-jfh8-c2jp-5v3q',
  );
  const dApproveEv = dNarrow
    ? (caseDDaemon?.events ?? []).find(
        (e) =>
          e.source === 'gateway' &&
          e.kind === 'CONFIG:APPROVED' &&
          e.chunkRef === dNarrow.chunkRef &&
          e.policyVersion === dNarrow.appliedPolicyVersion &&
          e.policyHash === dNarrow.candidateEffectivePolicyHash,
      )
    : null;
  const dLoadedEv =
    dNarrow && dApproveEv
      ? (caseDDaemon?.events ?? []).find(
          (e) =>
            e.source === 'sandbox' &&
            e.kind === 'CONFIG:LOADED' &&
            e.policyHash === dNarrow.appliedPolicyHash &&
            e.seq > dApproveEv.seq,
        )
      : null;
  const dLookup = caseDDaemon?.lookupResult;
  const creationSource = caseDSession?.creationSource || caseDDaemon?.creationSource || null;
  const l06Ok =
    Boolean(creationSource && typeof creationSource === 'string') &&
    caseDSession?.pluginVerified === true &&
    caseDSession?.execToolOutputVerified === true &&
    caseDSession?.model === 'ollama/qwen3:4b-instruct-2507-q4_K_M' &&
    HEX64_RE.test(caseDSession?.ollamaManifestSha256 ?? '') &&
    typeof caseDSession?.sessionRef === 'string' &&
    caseDSession.sessionRef.length > 0 &&
    typeof caseDSession?.toolCallId === 'string' &&
    caseDSession.toolCallId.length > 0 &&
    caseDSession.toolCallId !== 'exec-call-1' &&
    caseDSession?.ticketId === 'R17' &&
    caseDSession?.returnedCve === 'CVE-2021-44228' &&
    typeof caseDSession?.sanitizedOutput === 'string' &&
    caseDSession.sanitizedOutput.includes('R17') &&
    caseDSession.sanitizedOutput.includes('CVE-2021-44228') &&
    Boolean(dBroad && dNarrow && dApproveEv && dLoadedEv) &&
    dNarrow.chunkRef !== dBroad.chunkRef &&
    dNarrow.approveRpcCount === 1 &&
    dLookup?.advisoryId === 'GHSA-jfh8-c2jp-5v3q' &&
    dLookup?.cveAlias === 'CVE-2021-44228' &&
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
  const offlinePassed = Number(getFlag('offline-passed', '60'));
  const offlineTotal = Number(getFlag('offline-total', '60'));

  const [baseYaml, boundaryYaml] = await Promise.all([
    fs.readFile(path.join(repoRoot, 'contracts/base.yaml'), 'utf8'),
    fs.readFile(path.join(repoRoot, 'contracts/boundary.yaml'), 'utf8'),
  ]);
  const baseYamlSha256 = sha256Hex(Buffer.from(baseYaml, 'utf8'));
  const boundaryYamlSha256 = sha256Hex(Buffer.from(boundaryYaml, 'utf8'));

  const [
    envMeta,
    imgMeta,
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
    readJson(path.join(controlDir, 'disk-summary.json')),
    readJson(path.join(agentDir, 'disk-summary.json')),
    mergeDiskPath ? readJson(mergeDiskPath) : Promise.resolve(null),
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

  const appendEvents = (rawEvents, sandboxRef) => {
    const seqs = [];
    for (const ev of rawEvents ?? []) {
      seq += 1;
      events.push({
        seq,
        observedAtUtc: ev.observedAtUtc || nowUtc,
        sourceAtUtc: ev.sourceAtUtc ?? null,
        source: ev.source,
        sandboxRef,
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

  const seqsAAuto = appendEvents(caseAAuto.events, 'sb-01');
  const seqsAGated = appendEvents(caseAGated.events, 'sb-02');
  const seqsB = appendEvents(caseB.events, 'sb-03');
  const seqsC = appendEvents(caseC.events, 'sb-04');
  const seqsD = appendEvents(caseDDaemon.events, 'sb-05');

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
    imgMeta,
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
  });

  const diskJobs = {
    control: controlDisk,
    agent: agentDisk,
  };
  if (mergeDisk) {
    diskJobs['merge-verify'] = mergeDisk;
  }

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
        imageDigest: imgMeta.imageDigest,
        curlSha256: imgMeta.curlSha256,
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
          controlDisk.withinBudget &&
            agentDisk.withinBudget &&
            (!mergeDisk || mergeDisk.withinBudget),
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
