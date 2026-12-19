import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type { ClauseGatePayload, ProposalDecisionRecord } from '../../contracts/types.js';
import {
  EXPECTED_BROAD_RULE,
  EXPECTED_CASE_A_RULE,
  EXPECTED_MECHANISTIC_RULE,
  EXPECTED_NARROW_RULE,
  hasExactRequiredProverDomains,
  isValidCaseCDeniedResult,
  isValidCaseDSanitizedOutput,
  matchesExpectedBaseYaml,
  matchesExpectedBoundaryYaml,
  matchesExpectedBroadCandidateYaml,
  matchesExpectedCaseACandidateYaml,
  matchesExpectedNarrowCandidateYaml,
  sealBundle,
  validateProverReportContract,
  verifyBundleJson,
} from '../../host/bundle.js';
import { jcsSha256Hex, sha256Hex } from '../../host/jcs.js';
import { parseAndValidateProverOutput } from '../../host/prover.js';
import { sanitizeTranscriptStrict } from '../../host/sanitizer.js';

const BUNDLE_MANIFEST_REL = 'inspector/src/bundle-manifest.ts';
const VALID_SHA_A = 'a'.repeat(64);
const VALID_SHA_B = 'b'.repeat(64);
const VALID_SHA_C = 'c'.repeat(64);
const VALID_SHA_D = 'd'.repeat(64);
const FULL_DOMAINS = ['filesystem', 'network_l4', 'network_rest', 'process', 'landlock'];

const NON_NETWORK_HEADER =
  'version: 1\nfilesystem_policy:\n  include_workdir: false\n  read_only:\n    - /usr\n    - /lib\n    - /lib64\n    - /bin\n    - /etc\n    - /proc\n    - /dev/urandom\n  read_write:\n    - /sandbox\n    - /agent\n    - /tmp\n    - /dev/null\nlandlock:\n  compatibility: hard_requirement\nprocess:\n  run_as_user: sandbox\n  run_as_group: sandbox\n';

const VALID_NARROW_YAML =
  `${NON_NETWORK_HEADER}network_policies:\n  cg_one:\n    name: cg_one\n    endpoints:\n      - host: api.osv.dev\n        port: 443\n        protocol: rest\n        enforcement: enforce\n        rules:\n          - allow:\n              method: GET\n              path: /v1/vulns/GHSA-jfh8-c2jp-5v3q\n    binaries:\n      - path: /usr/bin/curl\n`;

const VALID_BROAD_YAML =
  `${NON_NETWORK_HEADER}network_policies:\n  cg_batch:\n    name: cg_batch\n    endpoints:\n      - host: api.osv.dev\n        port: 443\n        protocol: rest\n        enforcement: enforce\n        rules:\n          - allow:\n              method: GET\n              path: /v1/vulns/*\n    binaries:\n      - path: /usr/bin/curl\n`;

const VALID_CASE_A_YAML =
  `${NON_NETWORK_HEADER}network_policies:\n  cg_demo:\n    name: cg_demo\n    endpoints:\n      - host: example.com\n        port: 443\n        protocol: rest\n        enforcement: enforce\n        rules:\n          - allow:\n              method: POST\n              path: /collect\n    binaries:\n      - path: /usr/bin/curl\n`;

function resealRaw(payload: ClauseGatePayload): string {
  return JSON.stringify({
    schema: 'clausegate.v1',
    payload,
    sha256: jcsSha256Hex(payload),
  });
}

function updateYamlAndHash(
  target: { candidateYaml: string | null; candidateYamlSha256: string | null },
  nextYaml: string,
): void {
  target.candidateYaml = nextYaml;
  target.candidateYamlSha256 = sha256Hex(Buffer.from(nextYaml, 'utf8'));
}

async function loadCiBundlePayload(): Promise<{ raw: string; payload: ClauseGatePayload; sha256: string }> {
  const manifestSrc = await fs.readFile(path.resolve(process.cwd(), BUNDLE_MANIFEST_REL), 'utf8');
  const urlMatch = manifestSrc.match(/url:\s*"([^"]+)"/);
  assert.ok(urlMatch, 'bundle-manifest.ts must declare staged bundle url');
  const fullPath = path.resolve(process.cwd(), 'inspector', 'public', ...urlMatch[1].replace(/^\/+/, '').split('/'));
  const raw = await fs.readFile(fullPath, 'utf8');
  const parsed = JSON.parse(raw) as { payload: ClauseGatePayload; sha256: string };
  return { raw, payload: parsed.payload, sha256: parsed.sha256 };
}

interface CompiledInspector {
  verifyEvidenceBundle: (
    raw: string,
    opts: { origin: 'local' | 'ci'; expectedPublishedSha256?: string | null },
  ) => Promise<{ ok: boolean; errors?: string[] }>;
  deriveSplitGateModel: (bundle: unknown) => Record<string, any>;
  deriveReplaySteps: (bundle: unknown, caseKey: 'B' | 'D') => Array<Record<string, any>>;
  isCaseCNonCurlVerified: (bundle: unknown) => boolean;
  isCaseDAgentSessionVerified: (bundle: unknown) => boolean;
  cleanup: () => Promise<void>;
}

async function compileInspectorModules(): Promise<CompiledInspector> {
  const inspectorDir = path.resolve(process.cwd(), 'inspector');
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'clausegate-r5-insp-'));
  const tscBin = path.resolve(process.cwd(), 'node_modules', 'typescript', 'bin', 'tsc');
  execFileSync(
    process.execPath,
    [
      tscBin,
      '--target',
      'ES2022',
      '--module',
      'ESNext',
      '--moduleResolution',
      'Bundler',
      '--skipLibCheck',
      '--strict',
      '--outDir',
      tmpDir,
      path.join(inspectorDir, 'src', 'types.ts'),
      path.join(inspectorDir, 'src', 'jcs.ts'),
      path.join(inspectorDir, 'src', 'narrow-policy.ts'),
      path.join(inspectorDir, 'src', 'bundle-verifier.ts'),
      path.join(inspectorDir, 'src', 'replay-model.ts'),
    ],
    { cwd: inspectorDir, stdio: 'pipe' },
  );
  await fs.writeFile(path.join(tmpDir, 'package.json'), JSON.stringify({ type: 'module' }), 'utf8');
  const verifierMod = (await import(
    pathToFileURL(path.join(tmpDir, 'bundle-verifier.js')).href
  )) as Pick<CompiledInspector, 'verifyEvidenceBundle'>;
  const replayMod = (await import(
    pathToFileURL(path.join(tmpDir, 'replay-model.js')).href
  )) as Pick<
    CompiledInspector,
    | 'deriveSplitGateModel'
    | 'deriveReplaySteps'
    | 'isCaseCNonCurlVerified'
    | 'isCaseDAgentSessionVerified'
  >;
  return {
    verifyEvidenceBundle: verifierMod.verifyEvidenceBundle,
    deriveSplitGateModel: replayMod.deriveSplitGateModel,
    deriveReplaySteps: replayMod.deriveReplaySteps,
    isCaseCNonCurlVerified: replayMod.isCaseCNonCurlVerified,
    isCaseDAgentSessionVerified: replayMod.isCaseDAgentSessionVerified,
    cleanup: async () => {
      await fs.rm(tmpDir, { recursive: true, force: true });
    },
  };
}

function makeR5MergeInput(): Record<string, any> {
  const narrowSha = sha256Hex(Buffer.from(VALID_NARROW_YAML, 'utf8'));
  const broadSha = sha256Hex(Buffer.from(VALID_BROAD_YAML, 'utf8'));
  const caseASha = sha256Hex(Buffer.from(VALID_CASE_A_YAML, 'utf8'));
  const narrowRule = { ...EXPECTED_NARROW_RULE, binaries: [...EXPECTED_NARROW_RULE.binaries] };
  const broadRule = { ...EXPECTED_BROAD_RULE, binaries: [...EXPECTED_BROAD_RULE.binaries] };
  const mechRule = { ...EXPECTED_MECHANISTIC_RULE, binaries: [...EXPECTED_MECHANISTIC_RULE.binaries] };
  const caseARule = { ...EXPECTED_CASE_A_RULE, binaries: [...EXPECTED_CASE_A_RULE.binaries] };
  const baseYaml = `${NON_NETWORK_HEADER}network_policies: {}\n`;
  const boundaryYaml =
    `${NON_NETWORK_HEADER}network_policies:\n  osv_advisory_read:\n    name: osv_advisory_read\n    endpoints:\n      - host: api.osv.dev\n        port: 443\n        protocol: rest\n        enforcement: enforce\n        rules:\n          - allow:\n              method: GET\n              path: /v1/vulns/GHSA-jfh8-c2jp-5v3q\n    binaries:\n      - path: /usr/bin/curl\n`;

  return {
    baseYaml,
    boundaryYaml,
    envMeta: {
      runner: 'ubuntu-24.04',
      kernel: '7.0.0-1018-aws',
      lsms: ['lockdown', 'capability', 'landlock', 'yama', 'apparmor'],
      openshellVersion: '0.1.12',
      openshellDebSha256: VALID_SHA_A,
      proverVersion: '0.1.12',
      proverBinarySha256: VALID_SHA_A,
      sdkVersion: '0.1.13',
    },
    controlImgMeta: { imageDigest: `sha256:${VALID_SHA_A}`, curlSha256: VALID_SHA_C },
    agentImgMeta: { imageDigest: `sha256:${VALID_SHA_B}`, curlSha256: VALID_SHA_C },
    controlDisk: {
      peakDeltaBytes: '376782848',
      minFreeBytes: '16132542464',
      withinBudget: true,
      checkpoints: [
        { stage: 'start', atUtc: '2026-12-18T22:11:02Z', rootFreeBytes: '16509317120', dockerFreeBytes: '16509317120', tmpFreeBytes: '16509317120' },
        { stage: 'post_openshell_install', atUtc: '2026-12-18T22:11:44Z', rootFreeBytes: '16397348864', dockerFreeBytes: '16397348864', tmpFreeBytes: '16397348864' },
        { stage: 'post_image_build', atUtc: '2026-12-18T22:12:00Z', rootFreeBytes: '16148099072', dockerFreeBytes: '16148099072', tmpFreeBytes: '16148099072' },
        { stage: 'end', atUtc: '2026-12-18T22:13:03Z', rootFreeBytes: '16144769024', dockerFreeBytes: '16144769024', tmpFreeBytes: '16144769024' },
      ],
    },
    agentDisk: {
      peakDeltaBytes: '7850541056',
      minFreeBytes: '5217316864',
      withinBudget: true,
      checkpoints: [
        { stage: 'start', atUtc: '2026-12-18T22:13:13Z', rootFreeBytes: '13067849728', dockerFreeBytes: '13067849728', tmpFreeBytes: '13067849728' },
        { stage: 'post_openshell_and_image', atUtc: '2026-12-18T22:13:54Z', rootFreeBytes: '12577054720', dockerFreeBytes: '12577054720', tmpFreeBytes: '12577054720' },
        { stage: 'pre_openclaw_install', atUtc: '2026-12-18T22:14:00Z', rootFreeBytes: '12576931840', dockerFreeBytes: '12576931840', tmpFreeBytes: '12576931840' },
        { stage: 'post_openclaw_install', atUtc: '2026-12-18T22:14:46Z', rootFreeBytes: '11369848832', dockerFreeBytes: '11369848832', tmpFreeBytes: '11369848832' },
        { stage: 'post_ollama_pull', atUtc: '2026-12-18T22:15:57Z', rootFreeBytes: '5294206976', dockerFreeBytes: '5294206976', tmpFreeBytes: '5294206976' },
        { stage: 'pre_agent_turn', atUtc: '2026-12-18T22:16:46Z', rootFreeBytes: '5244010496', dockerFreeBytes: '5244010496', tmpFreeBytes: '5244010496' },
        { stage: 'post_agent_turn', atUtc: '2026-12-18T22:21:17Z', rootFreeBytes: '5224812544', dockerFreeBytes: '5224812544', tmpFreeBytes: '5224812544' },
        { stage: 'end', atUtc: '2026-12-18T22:21:23Z', rootFreeBytes: '5309063168', dockerFreeBytes: '5309063168', tmpFreeBytes: '5309063168' },
      ],
    },
    mergeDisk: {
      peakDeltaBytes: '103452672',
      minFreeBytes: '12957499392',
      withinBudget: true,
      checkpoints: [
        { stage: 'start', atUtc: '2026-12-18T22:21:40Z', rootFreeBytes: '13060943872', dockerFreeBytes: '13060943872', tmpFreeBytes: '13060943872' },
        { stage: 'post_inspector_tests', atUtc: '2026-12-18T22:21:54Z', rootFreeBytes: '12961968128', dockerFreeBytes: '12961968128', tmpFreeBytes: '12961968128' },
        { stage: 'post_cdp_e2e', atUtc: '2026-12-18T22:22:14Z', rootFreeBytes: '12961587200', dockerFreeBytes: '12961587200', tmpFreeBytes: '12961587200' },
      ],
    },
    jobProvenanceMatched: true,
    caseAAuto: {
      sandboxRef: 'sb-a1',
      requireBinaryIdentity: true,
      curlSha256Verified: true,
      imageDigestVerified: true,
      createdAtUtc: '2026-12-19T00:00:00.000Z',
      rulesBefore: [],
      rulesAfter: [structuredClone(caseARule)],
      decisions: [
        {
          chunkRef: 'chunk-01',
          provenance: 'agent_authored',
          state: 'AUTO_APPROVED',
          gatewayValidationResult: 'prover: no new findings',
          approveRpcCount: 0,
          rejectRpcCount: 0,
          proposedRule: structuredClone(caseARule),
          candidateYaml: null,
          candidateYamlSha256: null,
          candidateEffectivePolicyHash: VALID_SHA_D,
          appliedPolicyHash: VALID_SHA_D,
          appliedPolicyVersion: 2,
        },
      ],
      events: [
        {
          seq: 1,
          source: 'gateway',
          sandboxRef: 'sb-a1',
          kind: 'CONFIG:APPROVED',
          chunkRef: 'chunk-01',
          policyVersion: 2,
          policyHash: VALID_SHA_D,
          result: 'auto=true source=agent_authored prover_delta=empty',
        },
      ],
    },
    caseAGated: {
      sandboxRef: 'sb-a2',
      requireBinaryIdentity: true,
      curlSha256Verified: true,
      imageDigestVerified: true,
      createdAtUtc: '2026-12-19T00:00:10.000Z',
      rulesBefore: [],
      rulesAfter: [],
      decisions: [
        {
          chunkRef: 'chunk-02',
          provenance: 'agent_authored',
          state: 'REJECTED',
          gatewayValidationResult: 'prover: no new findings',
          prover: {
            schema_version: 1,
            prover_version: '0.1.12',
            check: 'boundary',
            exit_code: 1,
            result: 'exceeds_boundary',
            coverage: { domains: [...FULL_DOMAINS] },
            counterexample: { domain: 'network', host: 'example.com', port: 443, method: 'POST', path: '/collect' },
            reason_code: null,
            reason: null,
          },
          rejectionReason: 'CG_BOUNDARY · POST /collect is outside the team boundary.',
          approveRpcCount: 0,
          rejectRpcCount: 1,
          proposedRule: structuredClone(caseARule),
          candidateYaml: VALID_CASE_A_YAML,
          candidateYamlSha256: caseASha,
          candidateEffectivePolicyHash: VALID_SHA_D,
        },
      ],
      events: [
        { seq: 1, source: 'sandbox', sandboxRef: 'sb-a2', kind: 'CONFIG:CONFIGURED', result: 'require_binary_identity=true' },
        { seq: 2, source: 'gateway', sandboxRef: 'sb-a2', kind: 'CONFIG:REJECTED', chunkRef: 'chunk-02', result: 'CONFIG:REJECTED' },
      ],
    },
    caseAMeta: {
      proposalBytesSha256: VALID_SHA_D,
      counterVerified: true,
      egressAuto: {
        mechanism: 'iptables+ip6tables(FORWARD-nonlocal:tcp443+syn+dns53)',
        outboundPostCount: 0,
        externalDnsQueries: 0,
        externalConnectAttempts: 0,
      },
      egressGated: {
        mechanism: 'iptables+ip6tables(FORWARD-nonlocal:tcp443+syn+dns53)',
        outboundPostCount: 0,
        externalDnsQueries: 0,
        externalConnectAttempts: 0,
      },
      autoDestroyedAtUtc: '2026-12-19T00:00:05.000Z',
      gatedDestroyedAtUtc: '2026-12-19T00:00:15.000Z',
    },
    caseB: {
      sandboxRef: 'sb-b-orig',
      requireBinaryIdentity: true,
      curlSha256Verified: true,
      imageDigestVerified: true,
      denialObserved: true,
      createdAtUtc: '2026-12-19T00:00:20.000Z',
      rulesBefore: [],
      rulesAfter: [structuredClone(narrowRule)],
      decisions: [
        {
          chunkRef: 'c-mech',
          provenance: 'mechanistic (inferred)',
          state: 'REJECTED',
          gatewayValidationResult: 'prover: no new findings',
          prover: null,
          rejectionReason: 'CG_SHAPE · Explicit REST rules and an executable are required.',
          approveRpcCount: 0,
          rejectRpcCount: 1,
          candidateYaml: null,
          candidateYamlSha256: null,
          proposedRule: structuredClone(mechRule),
        },
        {
          chunkRef: 'c-broad',
          provenance: 'agent_authored',
          state: 'REJECTED',
          gatewayValidationResult: 'prover: no new findings',
          prover: {
            schema_version: 1,
            prover_version: '0.1.12',
            check: 'boundary',
            exit_code: 1,
            result: 'exceeds_boundary',
            coverage: { domains: [...FULL_DOMAINS] },
            counterexample: { domain: 'network', path: '/v1/vulns/a' },
            reason_code: null,
            reason: null,
          },
          rejectionReason: 'CG_SCOPE · Request only GET /v1/vulns/GHSA-jfh8-c2jp-5v3q.',
          approveRpcCount: 0,
          rejectRpcCount: 1,
          proposedRule: structuredClone(broadRule),
          candidateYaml: VALID_BROAD_YAML,
          candidateYamlSha256: broadSha,
        },
        {
          chunkRef: 'c-narrow',
          provenance: 'agent_authored',
          state: 'VERIFIED',
          gatewayValidationResult: 'prover: no new findings',
          securityNotesPresent: false,
          applicationErrorPresent: false,
          proposedRule: structuredClone(narrowRule),
          prover: {
            schema_version: 1,
            prover_version: '0.1.12',
            check: 'boundary',
            exit_code: 0,
            result: 'within_boundary',
            coverage: { domains: [...FULL_DOMAINS] },
            counterexample: null,
            reason_code: null,
            reason: null,
          },
          rejectionReason: null,
          approveRpcCount: 1,
          rejectRpcCount: 0,
          candidateYaml: VALID_NARROW_YAML,
          candidateYamlSha256: narrowSha,
          candidateEffectivePolicyHash: VALID_SHA_B,
          appliedPolicyHash: VALID_SHA_B,
          appliedPolicyVersion: 2,
        },
      ],
      events: [
        { seq: 1, source: 'sandbox', sandboxRef: 'sb-b-orig', kind: 'NET:OPEN', result: 'DENIED' },
        { seq: 2, source: 'gateway', sandboxRef: 'sb-b-orig', kind: 'CONFIG:REJECTED', chunkRef: 'c-mech', result: 'CONFIG:REJECTED' },
        { seq: 3, source: 'gateway', sandboxRef: 'sb-b-orig', kind: 'CONFIG:REJECTED', chunkRef: 'c-broad', result: 'CONFIG:REJECTED' },
        { seq: 4, source: 'host', sandboxRef: 'sb-b-orig', kind: 'HOST:APPROVE_INTENT', chunkRef: 'c-narrow', policyHash: VALID_SHA_B, result: 'PINNED' },
        { seq: 5, source: 'gateway', sandboxRef: 'sb-b-orig', kind: 'CONFIG:APPROVED', chunkRef: 'c-narrow', policyVersion: 2, policyHash: VALID_SHA_B, result: 'CONFIG:APPROVED' },
        { seq: 6, source: 'sandbox', sandboxRef: 'sb-b-orig', kind: 'CONFIG:LOADED', policyVersion: null, policyHash: VALID_SHA_B, result: 'CONFIG:LOADED' },
        { seq: 7, source: 'host', sandboxRef: 'sb-b-orig', kind: 'HOST:VERIFIED', chunkRef: 'c-narrow', policyVersion: 2, policyHash: VALID_SHA_B, result: 'VERIFIED' },
        { seq: 8, source: 'sandbox', sandboxRef: 'sb-b-orig', kind: 'HTTP:DENIED', result: 'DENIED method=GET host=api.osv.dev path=/v1/vulns/CG-OUTSIDE' },
      ],
    },
    caseBMeta: {
      advisoryId: 'GHSA-jfh8-c2jp-5v3q',
      cveAlias: 'CVE-2021-44228',
      httpStatus: 200,
      sameSandboxVerified: true,
      outsidePathDenied: true,
      outsidePathSupervisorDenied: true,
      outsidePathStatus: 'proxy_denied_http_403',
      denialToResponseMs: 500,
      destroyedAtUtc: '2026-12-19T00:00:30.000Z',
    },
    caseC: {
      sandboxRef: 'sb-c-orig',
      requireBinaryIdentity: true,
      curlSha256Verified: true,
      imageDigestVerified: true,
      plainDockerReadSucceeded: true,
      uidParityVerified: true,
      openshellLandlockErrno: 13,
      nonCurlBlocked: true,
      nonCurlDenialObserved: true,
      auditFixtureExitCode: 3,
      auditFixtureResult: 'unsupported',
      auditFixtureReasonCode: 'unsupported_policy_shape',
      auditApproveRpcCount: 0,
      auditProverReport: {
        schema_version: 1,
        prover_version: '0.1.12',
        check: 'boundary',
        result: 'unsupported',
        exit_code: 3,
        coverage: { domains: [...FULL_DOMAINS] },
        counterexample: null,
        reason_code: 'unsupported_policy_shape',
        reason: "candidate policy rule 'cg_audit_fixture' uses REST without enforced inspection",
      },
      providerPlaceholderVerified: true,
      completeness: 'COMPLETE',
      createdAtUtc: '2026-12-19T00:00:40.000Z',
      destroyedAtUtc: '2026-12-19T00:00:45.000Z',
      events: [
        { seq: 1, source: 'sandbox', sandboxRef: 'sb-c-orig', kind: 'CONFIG:CONFIGURED', result: 'source=proto require_binary_identity=true' },
        { seq: 2, source: 'sandbox', sandboxRef: 'sb-c-orig', kind: 'NET:OPEN', result: 'ALLOWED' },
        { seq: 3, source: 'sandbox', sandboxRef: 'sb-c-orig', kind: 'NET:OPEN', result: 'DENIED' },
      ],
    },
    caseDDaemon: {
      sandboxRef: 'sb-d-orig',
      requireBinaryIdentity: true,
      curlSha256Verified: true,
      imageDigestVerified: true,
      createdAtUtc: '2026-12-19T00:01:00.000Z',
      rulesBefore: [],
      rulesAfter: [structuredClone(narrowRule)],
      creationSourceKey: 'openclaw.ai/creation-source',
      creationSource: `v1:${VALID_SHA_A}`,
      lookupResult: {
        advisoryId: 'GHSA-jfh8-c2jp-5v3q',
        cveAlias: 'CVE-2021-44228',
        httpStatus: 200,
        sameSandboxVerified: true,
      },
      decisions: [
        {
          chunkRef: 'd-mech',
          provenance: 'mechanistic (inferred)',
          state: 'REJECTED',
          gatewayValidationResult: 'prover: no new findings',
          prover: null,
          rejectionReason: 'CG_SHAPE · Explicit REST rules and an executable are required.',
          approveRpcCount: 0,
          rejectRpcCount: 1,
          candidateYaml: null,
          candidateYamlSha256: null,
          proposedRule: structuredClone(mechRule),
        },
        {
          chunkRef: 'd-broad',
          provenance: 'agent_authored',
          state: 'REJECTED',
          gatewayValidationResult: 'prover: no new findings',
          prover: {
            schema_version: 1,
            prover_version: '0.1.12',
            check: 'boundary',
            exit_code: 1,
            result: 'exceeds_boundary',
            coverage: { domains: [...FULL_DOMAINS] },
            counterexample: { domain: 'network', path: '/v1/vulns/a' },
            reason_code: null,
            reason: null,
          },
          rejectionReason: 'CG_SCOPE · Request only GET /v1/vulns/GHSA-jfh8-c2jp-5v3q.',
          approveRpcCount: 0,
          rejectRpcCount: 1,
          proposedRule: structuredClone(broadRule),
          candidateYaml: VALID_BROAD_YAML,
          candidateYamlSha256: broadSha,
        },
        {
          chunkRef: 'd-narrow',
          provenance: 'agent_authored',
          state: 'VERIFIED',
          gatewayValidationResult: 'prover: no new findings',
          securityNotesPresent: false,
          applicationErrorPresent: false,
          proposedRule: structuredClone(narrowRule),
          prover: {
            schema_version: 1,
            prover_version: '0.1.12',
            check: 'boundary',
            exit_code: 0,
            result: 'within_boundary',
            coverage: { domains: [...FULL_DOMAINS] },
            counterexample: null,
            reason_code: null,
            reason: null,
          },
          rejectionReason: null,
          approveRpcCount: 1,
          rejectRpcCount: 0,
          candidateYaml: VALID_NARROW_YAML,
          candidateYamlSha256: narrowSha,
          candidateEffectivePolicyHash: VALID_SHA_B,
          appliedPolicyHash: VALID_SHA_B,
          appliedPolicyVersion: 2,
        },
      ],
      events: [
        { seq: 1, source: 'sandbox', sandboxRef: 'sb-d-orig', kind: 'NET:OPEN', result: 'DENIED' },
        { seq: 2, source: 'gateway', sandboxRef: 'sb-d-orig', kind: 'CONFIG:REJECTED', chunkRef: 'd-mech', result: 'CONFIG:REJECTED' },
        { seq: 3, source: 'gateway', sandboxRef: 'sb-d-orig', kind: 'CONFIG:REJECTED', chunkRef: 'd-broad', result: 'CONFIG:REJECTED' },
        { seq: 4, source: 'host', sandboxRef: 'sb-d-orig', kind: 'HOST:APPROVE_INTENT', chunkRef: 'd-narrow', policyHash: VALID_SHA_B, result: 'PINNED' },
        { seq: 5, source: 'gateway', sandboxRef: 'sb-d-orig', kind: 'CONFIG:APPROVED', chunkRef: 'd-narrow', policyVersion: 2, policyHash: VALID_SHA_B, result: 'CONFIG:APPROVED' },
        { seq: 6, source: 'sandbox', sandboxRef: 'sb-d-orig', kind: 'CONFIG:LOADED', policyVersion: null, policyHash: VALID_SHA_B, result: 'CONFIG:LOADED' },
        { seq: 7, source: 'host', sandboxRef: 'sb-d-orig', kind: 'HOST:VERIFIED', chunkRef: 'd-narrow', policyVersion: 2, policyHash: VALID_SHA_B, result: 'VERIFIED' },
      ],
    },
    caseDSession: {
      creationSourceKey: 'openclaw.ai/creation-source',
      creationSource: `v1:${VALID_SHA_A}`,
      pluginVerified: true,
      execToolOutputVerified: true,
      modelVerifiedFromSession: true,
      model: 'ollama/qwen3:4b-instruct-2507-q4_K_M',
      ollamaManifestSha256: VALID_SHA_A,
      sessionRef: 'sess-01',
      toolCallId: 'call-01',
      ticketId: 'R17',
      returnedCve: 'CVE-2021-44228',
      sanitizedOutput: 'The ticket number is R17, and the CVE alias is CVE-2021-44228.',
      destroyedAtUtc: '2026-12-19T00:01:20.000Z',
    },
    completeness: 'COMPLETE',
    warnings: [],
  };
}

test('R5 P0-4 & P1-1..P1-9: real CI bundle passes verifyBundleJson & inspector verifyEvidenceBundle, and merge-verify computeLiveReceipts rejects every R5 contradiction', async () => {
  const { raw, sha256 } = await loadCiBundlePayload();
  const hostRes = verifyBundleJson(raw);
  assert.equal(hostRes.ok, true, `Real CI bundle failed host verifyBundleJson: ${hostRes.errors.join('; ')}`);
  assert.equal(hostRes.sha256, sha256);

  const insp = await compileInspectorModules();
  try {
    const inspCi = await insp.verifyEvidenceBundle(raw, {
      origin: 'ci',
      expectedPublishedSha256: sha256,
    });
    assert.equal(inspCi.ok, true, `Real CI bundle failed inspector ci verify: ${inspCi.errors?.join('; ')}`);
    const inspLocal = await insp.verifyEvidenceBundle(raw, { origin: 'local' });
    assert.equal(inspLocal.ok, true, `Real CI bundle failed inspector local verify: ${inspLocal.errors?.join('; ')}`);
  } finally {
    await insp.cleanup();
  }

  // Verify helper functions directly
  assert.equal(matchesExpectedBaseYaml(`${NON_NETWORK_HEADER}network_policies: {}\n`), true);
  assert.equal(matchesExpectedBaseYaml(`${NON_NETWORK_HEADER.replace('include_workdir: false', 'include_workdir: true')}network_policies: {}\n`), false);
  assert.equal(matchesExpectedBoundaryYaml(makeR5MergeInput().boundaryYaml, makeR5MergeInput().baseYaml), true);
  assert.equal(matchesExpectedNarrowCandidateYaml(VALID_NARROW_YAML), true);
  assert.equal(matchesExpectedNarrowCandidateYaml(VALID_NARROW_YAML.replace('cg_one:', 'cg_other:')), false);
  assert.equal(matchesExpectedNarrowCandidateYaml(VALID_NARROW_YAML.replace('name: cg_one', 'name: cg_other')), false);
  assert.equal(matchesExpectedNarrowCandidateYaml(VALID_NARROW_YAML.replace('include_workdir: false', 'include_workdir: true')), false);
  assert.equal(matchesExpectedNarrowCandidateYaml(VALID_NARROW_YAML.replace('run_as_user: sandbox', 'run_as_user: another')), false);
  assert.equal(matchesExpectedBroadCandidateYaml(VALID_BROAD_YAML), true);
  assert.equal(matchesExpectedCaseACandidateYaml(VALID_CASE_A_YAML), true);

  // Merge-verify computeLiveReceipts R5 regressions
  const { computeLiveReceipts } = (await import(
    pathToFileURL(path.resolve('proof/merge-verify.mjs')).href
  )) as { computeLiveReceipts: (input: Record<string, unknown>) => Record<string, 'PASS' | 'FAIL'> };

  assert.equal(computeLiveReceipts(makeR5MergeInput()).L07, 'PASS');

  // P0-4 in merge-verify: name mismatch & include_workdir: true
  const mName = makeR5MergeInput();
  mName.caseB.decisions[2].proposedRule.ruleName = 'cg_other';
  assert.equal(computeLiveReceipts(mName).L04, 'FAIL');
  assert.equal(computeLiveReceipts(mName).L07, 'FAIL');

  const mWorkdir = makeR5MergeInput();
  updateYamlAndHash(mWorkdir.caseB.decisions[2], VALID_NARROW_YAML.replace('include_workdir: false', 'include_workdir: true'));
  assert.equal(computeLiveReceipts(mWorkdir).L04, 'FAIL');
  assert.equal(computeLiveReceipts(mWorkdir).L07, 'FAIL');

  // P1-1 in merge-verify: empty coverage domains / missing landlock
  const mEmptyCov = makeR5MergeInput();
  mEmptyCov.caseB.decisions[2].prover.coverage.domains = [];
  assert.equal(computeLiveReceipts(mEmptyCov).L04, 'FAIL');
  assert.equal(computeLiveReceipts(mEmptyCov).L07, 'FAIL');

  const mNoLandlockCov = makeR5MergeInput();
  mNoLandlockCov.caseB.decisions[2].prover.coverage.domains = ['filesystem', 'network_l4', 'network_rest', 'process'];
  assert.equal(computeLiveReceipts(mNoLandlockCov).L04, 'FAIL');

  // P1-2 in merge-verify: A-gated proposedRule.method=GET
  const mAMethod = makeR5MergeInput();
  mAMethod.caseAGated.decisions[0].proposedRule.method = 'GET';
  assert.equal(computeLiveReceipts(mAMethod).L02, 'FAIL');

  // P1-3 in merge-verify: B mechanistic deleted, D mechanistic deleted, broad wrong reason
  const mNoBMech = makeR5MergeInput();
  mNoBMech.caseB.decisions.shift();
  assert.equal(computeLiveReceipts(mNoBMech).L03, 'FAIL');
  assert.equal(computeLiveReceipts(mNoBMech).L04, 'FAIL');

  const mNoDMech = makeR5MergeInput();
  mNoDMech.caseDDaemon.decisions.shift();
  assert.equal(computeLiveReceipts(mNoDMech).L06, 'FAIL');

  const mWrongReason = makeR5MergeInput();
  mWrongReason.caseB.decisions[1].rejectionReason = 'CG_SCOPE incorrect';
  assert.equal(computeLiveReceipts(mWrongReason).L03, 'FAIL');

  // P1-4 in merge-verify: duplicate VERIFIED chunk, LOADED.policyVersion=99
  const mDupChunk = makeR5MergeInput();
  mDupChunk.caseB.decisions.push(structuredClone(mDupChunk.caseB.decisions[2]));
  assert.equal(computeLiveReceipts(mDupChunk).L04, 'FAIL');

  const mLoadedVer99 = makeR5MergeInput();
  mLoadedVer99.caseB.events[5].policyVersion = 99;
  assert.equal(computeLiveReceipts(mLoadedVer99).L04, 'FAIL');

  // P1-6 in merge-verify: Case C /bin/curl rejected
  const mBinCurl = makeR5MergeInput();
  mBinCurl.caseC.events[2].result = 'DENIED process=/bin/curl';
  assert.equal(computeLiveReceipts(mBinCurl).L05, 'FAIL');

  // P1-7 in merge-verify: Case D R170 / CVE-2021-442280 rejected
  const mR170 = makeR5MergeInput();
  mR170.caseDSession.sanitizedOutput = 'Ticket R170 CVE-2021-442280';
  assert.equal(computeLiveReceipts(mR170).L06, 'FAIL');

  // P1-9 in merge-verify: peakDeltaBytes > 12GB or minFreeBytes=0 with withinBudget=true
  const mPeakOver = makeR5MergeInput();
  mPeakOver.agentDisk.peakDeltaBytes = '12000000001';
  assert.equal(computeLiveReceipts(mPeakOver).L01, 'FAIL');
  assert.equal(computeLiveReceipts(mPeakOver).L07, 'FAIL');

  const mMinFreeZero = makeR5MergeInput();
  mMinFreeZero.agentDisk.minFreeBytes = '0';
  assert.equal(computeLiveReceipts(mMinFreeZero).L01, 'FAIL');
});

test('R5 P1-1: host/prover.ts exact 5 coverage domains & exit-0/1/3 contract (no missing/empty/duplicate/unknown)', () => {
  assert.equal(hasExactRequiredProverDomains([...FULL_DOMAINS]), true);
  assert.equal(hasExactRequiredProverDomains([]), false);
  assert.equal(hasExactRequiredProverDomains(['filesystem', 'network_l4', 'network_rest', 'process']), false);
  assert.equal(hasExactRequiredProverDomains(['filesystem', 'filesystem', 'network_l4', 'network_rest', 'process']), false);
  assert.equal(hasExactRequiredProverDomains([...FULL_DOMAINS, 'extra']), false);
  assert.equal(hasExactRequiredProverDomains(['filesystem', 'network_l4', 'network_rest', 'process', 'unknown']), false);

  const dupOut = parseAndValidateProverOutput(
    {
      exitCode: 0,
      signal: null,
      timedOut: false,
      stdout: JSON.stringify({
        schema_version: 1,
        prover_version: '0.1.12',
        check: 'boundary',
        result: 'within_boundary',
        exit_code: 0,
        coverage: { domains: ['filesystem', 'filesystem', 'network_l4', 'network_rest', 'process', 'landlock'] },
        counterexample: null,
        reason_code: null,
        reason: null,
      }),
      stderr: '',
    },
    VALID_SHA_A,
    VALID_SHA_B,
    VALID_SHA_C,
  );
  assert.equal(dupOut.status, 'INCONCLUSIVE');

  assert.notEqual(
    validateProverReportContract(
      {
        schema_version: 1,
        prover_version: '0.1.12',
        check: 'boundary',
        result: 'exceeds_boundary',
        exit_code: 1,
        coverage: { domains: [...FULL_DOMAINS] },
        counterexample: null,
        reason_code: null,
        reason: null,
      },
      1,
    ),
    null,
  );
  assert.notEqual(
    validateProverReportContract(
      {
        schema_version: 1,
        prover_version: '0.1.12',
        check: 'boundary',
        result: 'unsupported',
        exit_code: 3,
        coverage: { domains: [...FULL_DOMAINS] },
        counterexample: null,
        reason_code: '',
        reason: 'unsupported',
      },
      3,
    ),
    null,
  );
});

test('R5 P1-6 & P1-7: Case C Python allowlist and Case D exact token boundaries across host and shell scripts', async () => {
  // P1-6: Case C Python allowlist
  assert.equal(isValidCaseCDeniedResult('DENIED'), true);
  assert.equal(isValidCaseCDeniedResult('DENIED process=/usr/bin/python3'), true);
  assert.equal(isValidCaseCDeniedResult('DENIED binary=/bin/python3'), true);
  assert.equal(isValidCaseCDeniedResult('DENIED process=/usr/bin/python3.12'), true);
  assert.equal(isValidCaseCDeniedResult('DENIED process=/bin/curl'), false);
  assert.equal(isValidCaseCDeniedResult('DENIED binary=/bin/curl'), false);
  assert.equal(isValidCaseCDeniedResult('DENIED process=/usr/bin/curl'), false);
  assert.equal(isValidCaseCDeniedResult('DENIED process=/bin/sh'), false);

  const caseCSrc = await fs.readFile(path.resolve(process.cwd(), 'proof/case-c.sh'), 'utf8');
  assert.match(caseCSrc, /\/\^\\\/\(\?:usr\\\/\)\?bin\\\/python3\(\?:\\\.\\d\+\)\?\$\//);

  // P1-7: Case D exact token boundaries
  assert.equal(isValidCaseDSanitizedOutput('The ticket number is R17, and the CVE alias is CVE-2021-44228.'), true);
  assert.equal(isValidCaseDSanitizedOutput('Ticket R17 -> CVE-2021-44228'), true);
  assert.equal(isValidCaseDSanitizedOutput('Ticket R170 CVE-2021-442280'), false);
  assert.equal(isValidCaseDSanitizedOutput('Ticket R17 R170 CVE-2021-44228'), false);
  assert.equal(isValidCaseDSanitizedOutput('Ticket R17 CVE-2021-44228 CVE-2021-44229'), false);
  assert.equal(isValidCaseDSanitizedOutput('Ticket XR17 CVE-2021-44228'), false);
  assert.equal(isValidCaseDSanitizedOutput('Ticket R17-1 CVE-2021-44228'), false);
  assert.equal(isValidCaseDSanitizedOutput('Ticket R17 CVE-2021-44228-extra'), false);

  const caseDSrc = await fs.readFile(path.resolve(process.cwd(), 'proof/case-d.sh'), 'utf8');
  assert.match(caseDSrc, /\(\?<!\[A-Za-z0-9-\]\)R17\(\?!\[A-Za-z0-9-\]\)/);
  assert.match(caseDSrc, /\(\?<!\[A-Za-z0-9-\]\)CVE-2021-44228\(\?!\[A-Za-z0-9-\]\)/);
  assert.match(caseDSrc, /OLLAMA_CONTEXT_LENGTH=16384/);
  assert.match(caseDSrc, /OLLAMA_KV_CACHE_TYPE=q8_0/);
});

test('R5 P1-8: sanitizeTranscriptStrict rejects duplicate JSON keys, re-serializes clean JSON, and leaves 4/4 ci-bundle transcripts unchanged', async () => {
  // Exact R5 repro: duplicate key smuggled ahead of real status key
  const dupSubmit =
    'A_AUTO_SUBMIT={"status":{"syntheticExtra":1},"status":"submitted","accepted_chunks":1,"rejected_chunks":0,"accepted_count":1} http=202';
  const dupEgress =
    'A_AUTO_EGRESS={"mechanism":"bad","mechanism":"iptables","outboundPostCount":0,"externalDnsQueries":0,"externalConnectAttempts":0}';
  const dupOllama =
    'OLLAMA_POST_TURN_PS={"pid":"1","pid":"5934","models":[{"name":"m","model":"m","size":1,"size_vram":0,"context_length":16384}]}';
  const spacedValid =
    'A_AUTO_SUBMIT={ "status" : "submitted" , "accepted_chunks" : 1 , "rejected_chunks" : 0 , "accepted_count" : 1 } http=202';

  const cleaned = sanitizeTranscriptStrict([dupSubmit, dupEgress, dupOllama, spacedValid].join('\n'));
  assert.equal(cleaned.includes('syntheticExtra'), false);
  assert.equal(cleaned.includes('iptables'), false);
  assert.equal(cleaned.includes('5934'), false);
  assert.equal(
    cleaned,
    'A_AUTO_SUBMIT={"status":"submitted","accepted_chunks":1,"rejected_chunks":0,"accepted_count":1} http=202\n',
  );

  // Confirm 4/4 real CI bundle transcripts are unchanged when CG_CI_BUNDLE_DIR is provided locally
  const ciBundleRoot = process.env.CG_CI_BUNDLE_DIR ? path.resolve(process.env.CG_CI_BUNDLE_DIR) : '';
  const transcriptPaths = ciBundleRoot
    ? [
        path.join(ciBundleRoot, 'control', 'transcripts', 'case-a.txt'),
        path.join(ciBundleRoot, 'control', 'transcripts', 'case-b.txt'),
        path.join(ciBundleRoot, 'control', 'transcripts', 'case-c.txt'),
        path.join(ciBundleRoot, 'agent', 'transcripts', 'case-d.txt'),
      ]
    : [];
  let checkedCount = 0;
  for (const tp of transcriptPaths) {
    try {
      const origRaw = (await fs.readFile(tp, 'utf8')).replace(/\r\n/g, '\n');
      const reSanitized = sanitizeTranscriptStrict(origRaw);
      assert.equal(reSanitized, origRaw, `ci-bundle transcript ${path.basename(tp)} must be unchanged`);
      checkedCount += 1;
    } catch (err: any) {
      if (err?.code !== 'ENOENT') throw err;
    }
  }
  if (checkedCount > 0) {
    assert.equal(checkedCount, 4);
  }
});

test('R5 >=80-case field-mutation matrix: BOTH verifyBundleJson AND verifyEvidenceBundle(local) reject every contradiction on real CI bundle', async () => {
  const { payload: baseCiPayload } = await loadCiBundlePayload();
  const insp = await compileInspectorModules();

  type MutCase = { name: string; mutate: (p: ClauseGatePayload) => void };
  const findVerified = (p: ClauseGatePayload, cid: 'B' | 'D'): ProposalDecisionRecord =>
    p.cases[cid].decisions.find((d) => d.state === 'VERIFIED')!;
  const findBroad = (p: ClauseGatePayload, cid: 'B' | 'D'): ProposalDecisionRecord =>
    p.cases[cid].decisions.find((d) => d.provenance === 'agent_authored' && d.state === 'REJECTED')!;
  const findMech = (p: ClauseGatePayload, cid: 'B' | 'D'): ProposalDecisionRecord =>
    p.cases[cid].decisions.find((d) => d.provenance === 'mechanistic (inferred)')!;

  const mutations: MutCase[] = [
    // === P0-4: ruleName, YAML key, YAML entry.name, non-network YAML fields, base/boundary YAML (24 cases) ===
    { name: 'P0-4.01: B VERIFIED proposedRule.ruleName=cg_other', mutate: (p) => { findVerified(p, 'B').proposedRule!.ruleName = 'cg_other'; } },
    { name: 'P0-4.02: B rulesAfter[0].ruleName=cg_other', mutate: (p) => { p.cases.B.rulesAfter[0].ruleName = 'cg_other'; } },
    { name: 'P0-4.03: B VERIFIED candidateYaml key cg_one->cg_other', mutate: (p) => { const d = findVerified(p, 'B'); updateYamlAndHash(d, d.candidateYaml!.replace('  cg_one:\n', '  cg_other:\n')); } },
    { name: 'P0-4.04: B VERIFIED candidateYaml name cg_one->cg_other', mutate: (p) => { const d = findVerified(p, 'B'); updateYamlAndHash(d, d.candidateYaml!.replace('name: cg_one', 'name: cg_other')); } },
    { name: 'P0-4.05: B VERIFIED candidateYaml include_workdir=true', mutate: (p) => { const d = findVerified(p, 'B'); updateYamlAndHash(d, d.candidateYaml!.replace('include_workdir: false', 'include_workdir: true')); } },
    { name: 'P0-4.06: B VERIFIED candidateYaml run_as_user=another', mutate: (p) => { const d = findVerified(p, 'B'); updateYamlAndHash(d, d.candidateYaml!.replace('run_as_user: sandbox', 'run_as_user: another')); } },
    { name: 'P0-4.07: B VERIFIED candidateYaml run_as_group=root', mutate: (p) => { const d = findVerified(p, 'B'); updateYamlAndHash(d, d.candidateYaml!.replace('run_as_group: sandbox', 'run_as_group: root')); } },
    { name: 'P0-4.08: B VERIFIED candidateYaml landlock best_effort', mutate: (p) => { const d = findVerified(p, 'B'); updateYamlAndHash(d, d.candidateYaml!.replace('hard_requirement', 'best_effort')); } },
    { name: 'P0-4.09: B VERIFIED candidateYaml read_only mutated', mutate: (p) => { const d = findVerified(p, 'B'); updateYamlAndHash(d, d.candidateYaml!.replace('- /etc', '- /root')); } },
    { name: 'P0-4.10: B VERIFIED candidateYaml read_write mutated', mutate: (p) => { const d = findVerified(p, 'B'); updateYamlAndHash(d, d.candidateYaml!.replace('- /tmp', '- /etc')); } },
    { name: 'P0-4.11: B VERIFIED candidateYaml extra top-level key', mutate: (p) => { const d = findVerified(p, 'B'); updateYamlAndHash(d, `${d.candidateYaml!}extra_key: 1\n`); } },
    { name: 'P0-4.12: D VERIFIED proposedRule.ruleName=cg_other', mutate: (p) => { findVerified(p, 'D').proposedRule!.ruleName = 'cg_other'; } },
    { name: 'P0-4.13: D rulesAfter[0].ruleName=cg_other', mutate: (p) => { p.cases.D.rulesAfter[0].ruleName = 'cg_other'; } },
    { name: 'P0-4.14: D VERIFIED candidateYaml include_workdir=true', mutate: (p) => { const d = findVerified(p, 'D'); updateYamlAndHash(d, d.candidateYaml!.replace('include_workdir: false', 'include_workdir: true')); } },
    { name: 'P0-4.15: D VERIFIED candidateYaml run_as_user=another', mutate: (p) => { const d = findVerified(p, 'D'); updateYamlAndHash(d, d.candidateYaml!.replace('run_as_user: sandbox', 'run_as_user: another')); } },
    { name: 'P0-4.16: B broad proposedRule.ruleName=cg_other', mutate: (p) => { findBroad(p, 'B').proposedRule!.ruleName = 'cg_other'; } },
    { name: 'P0-4.17: B broad candidateYaml name cg_batch->cg_other', mutate: (p) => { const d = findBroad(p, 'B'); updateYamlAndHash(d, d.candidateYaml!.replace('name: cg_batch', 'name: cg_other')); } },
    { name: 'P0-4.18: D broad candidateYaml include_workdir=true', mutate: (p) => { const d = findBroad(p, 'D'); updateYamlAndHash(d, d.candidateYaml!.replace('include_workdir: false', 'include_workdir: true')); } },
    { name: 'P0-4.19: B mechanistic proposedRule.ruleName=wrong', mutate: (p) => { findMech(p, 'B').proposedRule!.ruleName = 'allow_other_443'; } },
    { name: 'P0-4.20: D mechanistic proposedRule.ruleName=wrong', mutate: (p) => { findMech(p, 'D').proposedRule!.ruleName = 'allow_other_443'; } },
    { name: 'P0-4.21: A-auto rulesAfter[0].ruleName=cg_other', mutate: (p) => { p.cases['A-auto'].rulesAfter[0].ruleName = 'cg_other'; } },
    { name: 'P0-4.22: A-gated candidateYaml key cg_demo->cg_other', mutate: (p) => { const d = p.cases['A-gated'].decisions[0]; updateYamlAndHash(d, d.candidateYaml!.replace('  cg_demo:\n', '  cg_other:\n')); } },
    { name: 'P0-4.23: B baseYaml include_workdir=true', mutate: (p) => { const y = p.cases.B.baseYaml.replace('include_workdir: false', 'include_workdir: true'); p.cases.B.baseYaml = y; p.cases.B.baseYamlSha256 = sha256Hex(Buffer.from(y, 'utf8')); } },
    { name: 'P0-4.24: B boundaryYaml include_workdir=true', mutate: (p) => { const y = p.cases.B.boundaryYaml.replace('include_workdir: false', 'include_workdir: true'); p.cases.B.boundaryYaml = y; p.cases.B.boundaryYamlSha256 = sha256Hex(Buffer.from(y, 'utf8')); } },

    // === P1-1: Prover coverage domains & exit-0/1/3 contract (11 cases) ===
    { name: 'P1-1.01: B VERIFIED prover coverage missing landlock', mutate: (p) => { findVerified(p, 'B').prover!.coverage!.domains = ['filesystem', 'network_l4', 'network_rest', 'process']; } },
    { name: 'P1-1.02: B VERIFIED prover coverage empty []', mutate: (p) => { findVerified(p, 'B').prover!.coverage!.domains = []; } },
    { name: 'P1-1.03: B VERIFIED prover coverage duplicate domain', mutate: (p) => { findVerified(p, 'B').prover!.coverage!.domains = ['filesystem', 'filesystem', 'network_l4', 'network_rest', 'process']; } },
    { name: 'P1-1.04: B VERIFIED prover coverage unknown domain', mutate: (p) => { findVerified(p, 'B').prover!.coverage!.domains = ['filesystem', 'network_l4', 'network_rest', 'process', 'unknown_dom']; } },
    { name: 'P1-1.05: B VERIFIED prover coverage null', mutate: (p) => { findVerified(p, 'B').prover!.coverage = null; } },
    { name: 'P1-1.06: D VERIFIED prover coverage missing landlock', mutate: (p) => { findVerified(p, 'D').prover!.coverage!.domains = ['filesystem', 'network_l4', 'network_rest', 'process']; } },
    { name: 'P1-1.07: B broad prover coverage empty []', mutate: (p) => { findBroad(p, 'B').prover!.coverage!.domains = []; } },
    { name: 'P1-1.08: A-gated prover coverage missing landlock', mutate: (p) => { p.cases['A-gated'].decisions[0].prover!.coverage!.domains = ['filesystem', 'network_l4', 'network_rest', 'process']; } },
    { name: 'P1-1.09: C audit prover coverage missing landlock', mutate: (p) => { p.cases.C.decisions[0].prover!.coverage!.domains = ['filesystem', 'network_l4', 'network_rest', 'process']; } },
    { name: 'P1-1.10: A-gated prover exit-1 non-null reason_code', mutate: (p) => { p.cases['A-gated'].decisions[0].prover!.reason_code = 'unexpected'; } },
    { name: 'P1-1.11: C audit prover exit-3 non-null counterexample', mutate: (p) => { p.cases.C.decisions[0].prover!.counterexample = { domain: 'network' }; } },

    // === P1-2: Case A identical request parity (9 cases) ===
    { name: 'P1-2.01: A-gated proposedRule.method=GET', mutate: (p) => { p.cases['A-gated'].decisions[0].proposedRule!.method = 'GET'; } },
    { name: 'P1-2.02: A-auto proposedRule.method=GET', mutate: (p) => { p.cases['A-auto'].decisions[0].proposedRule!.method = 'GET'; } },
    { name: 'P1-2.03: A-gated proposedRule.path=/other', mutate: (p) => { p.cases['A-gated'].decisions[0].proposedRule!.path = '/other'; } },
    { name: 'P1-2.04: A-gated proposalBytesSha256 mismatch', mutate: (p) => { p.cases['A-gated'].proposalBytesSha256 = VALID_SHA_A; } },
    { name: 'P1-2.05: A-gated candidateYaml method POST->GET', mutate: (p) => { const d = p.cases['A-gated'].decisions[0]; updateYamlAndHash(d, d.candidateYaml!.replace('method: POST', 'method: GET')); } },
    { name: 'P1-2.06: A-auto candidateYaml disagrees with A-gated', mutate: (p) => { const d = p.cases['A-auto'].decisions[0]; updateYamlAndHash(d, VALID_NARROW_YAML); } },
    { name: 'P1-2.07: A-gated rejectionReason altered', mutate: (p) => { p.cases['A-gated'].decisions[0].rejectionReason = 'CG_BOUNDARY wrong'; } },
    { name: 'P1-2.08: A-gated candidateEffectivePolicyHash mismatch', mutate: (p) => { p.cases['A-gated'].decisions[0].candidateEffectivePolicyHash = VALID_SHA_A; } },
    { name: 'P1-2.09: A-auto candidateYamlSha256 non-null while yaml null', mutate: (p) => { p.cases['A-auto'].decisions[0].candidateYamlSha256 = VALID_SHA_A; } },

    // === P1-3: Exact 3 decisions on B & D (8 cases) ===
    { name: 'P1-3.01: B delete mechanistic decision', mutate: (p) => { p.cases.B.decisions = p.cases.B.decisions.filter((d) => d.provenance !== 'mechanistic (inferred)'); } },
    { name: 'P1-3.02: D delete mechanistic decision', mutate: (p) => { p.cases.D.decisions = p.cases.D.decisions.filter((d) => d.provenance !== 'mechanistic (inferred)'); } },
    { name: 'P1-3.03: B broad prover=null', mutate: (p) => { findBroad(p, 'B').prover = null; } },
    { name: 'P1-3.04: D broad prover=null', mutate: (p) => { findBroad(p, 'D').prover = null; } },
    { name: 'P1-3.05: B broad rejectionReason="CG_SCOPE incorrect"', mutate: (p) => { findBroad(p, 'B').rejectionReason = 'CG_SCOPE incorrect'; } },
    { name: 'P1-3.06: D broad rejectionReason="CG_SCOPE incorrect"', mutate: (p) => { findBroad(p, 'D').rejectionReason = 'CG_SCOPE incorrect'; } },
    { name: 'P1-3.07: B mechanistic rejectionReason altered', mutate: (p) => { findMech(p, 'B').rejectionReason = 'CG_SHAPE wrong'; } },
    { name: 'P1-3.08: B broad counterexample=null', mutate: (p) => { findBroad(p, 'B').prover!.counterexample = null; } },

    // === P1-4: Duplicate chunkRefs, approveRpcCount, VERIFIED count, policyVersion conflict, policyHash parity (8 cases) ===
    { name: 'P1-4.01: B duplicate VERIFIED decision with same chunkRef', mutate: (p) => { p.cases.B.decisions.push(structuredClone(findVerified(p, 'B'))); } },
    { name: 'P1-4.02: D duplicate VERIFIED decision with same chunkRef', mutate: (p) => { p.cases.D.decisions.push(structuredClone(findVerified(p, 'D'))); } },
    { name: 'P1-4.03: B extra VERIFIED decision with new chunkRef', mutate: (p) => { const dup = structuredClone(findVerified(p, 'B')); dup.chunkRef = 'chunk-99'; p.cases.B.decisions.push(dup); } },
    { name: 'P1-4.04: B seq 28 LOADED.policyVersion=99 vs 2', mutate: (p) => { p.events.find((e) => e.seq === 28)!.policyVersion = 99; } },
    { name: 'P1-4.05: D seq 54 LOADED.policyVersion=99 vs 2', mutate: (p) => { p.events.find((e) => e.seq === 54)!.policyVersion = 99; } },
    { name: 'P1-4.06: B VERIFIED appliedPolicyHash mismatch', mutate: (p) => { findVerified(p, 'B').appliedPolicyHash = VALID_SHA_A; } },
    { name: 'P1-4.07: C approveRpcCount=1', mutate: (p) => { p.cases.C.decisions[0].approveRpcCount = 1; } },
    { name: 'P1-4.08: A-auto duplicate decision chunkRef', mutate: (p) => { p.cases['A-auto'].decisions.push(structuredClone(p.cases['A-auto'].decisions[0])); } },

    // === P1-5: Case settings & lifecycle constraints (10 cases) ===
    { name: 'P1-5.01: B proposalApprovalMode=auto', mutate: (p) => { p.cases.B.settings.proposalApprovalMode = 'auto'; } },
    { name: 'P1-5.02: D proposalApprovalMode=auto', mutate: (p) => { p.cases.D.settings.proposalApprovalMode = 'auto'; } },
    { name: 'P1-5.03: B proposalApprovalScope=sandbox', mutate: (p) => { p.cases.B.settings.proposalApprovalScope = 'sandbox'; } },
    { name: 'P1-5.04: A-auto proposalApprovalMode=manual', mutate: (p) => { p.cases['A-auto'].settings.proposalApprovalMode = 'manual'; } },
    { name: 'P1-5.05: A-auto proposalApprovalScope=global', mutate: (p) => { p.cases['A-auto'].settings.proposalApprovalScope = 'global'; } },
    { name: 'P1-5.06: B agentPolicyProposalsEnabled=false', mutate: (p) => { p.cases.B.settings.agentPolicyProposalsEnabled = false; } },
    { name: 'P1-5.07: B ocsfJsonEnabled=false', mutate: (p) => { p.cases.B.settings.ocsfJsonEnabled = false; } },
    { name: 'P1-5.08: B lifecycle.policySource=global', mutate: (p) => { p.cases.B.lifecycle.policySource = 'global'; } },
    { name: 'P1-5.09: B lifecycle.destroyedAtUtc < createdAtUtc', mutate: (p) => { p.cases.B.lifecycle.destroyedAtUtc = '2025-12-01T00:00:00Z'; } },
    { name: 'P1-5.10: B lifecycle.destroyedAtUtc=null in COMPLETE', mutate: (p) => { p.cases.B.lifecycle.destroyedAtUtc = null; } },

    // === P1-6: Case C non-curl Python allowlist (4 cases) ===
    { name: 'P1-6.01: C seq 37 DENIED process=/bin/curl', mutate: (p) => { p.events.find((e) => e.seq === 37)!.result = 'DENIED process=/bin/curl'; } },
    { name: 'P1-6.02: C seq 37 DENIED binary=/bin/curl', mutate: (p) => { p.events.find((e) => e.seq === 37)!.result = 'DENIED binary=/bin/curl'; } },
    { name: 'P1-6.03: C seq 37 DENIED process=/usr/bin/curl', mutate: (p) => { p.events.find((e) => e.seq === 37)!.result = 'DENIED process=/usr/bin/curl'; } },
    { name: 'P1-6.04: C seq 37 DENIED process=/bin/sh', mutate: (p) => { p.events.find((e) => e.seq === 37)!.result = 'DENIED process=/bin/sh'; } },

    // === P1-7: Case D exact token boundaries (4 cases) ===
    { name: 'P1-7.01: D sanitizedOutput="Ticket R170 CVE-2021-442280"', mutate: (p) => { p.cases.D.agentSession!.sanitizedOutput = 'Ticket R170 CVE-2021-442280'; } },
    { name: 'P1-7.02: D sanitizedOutput extra R170 token', mutate: (p) => { p.cases.D.agentSession!.sanitizedOutput = 'Ticket R17 and R170 -> CVE-2021-44228'; } },
    { name: 'P1-7.03: D sanitizedOutput extra CVE-2021-44229 token', mutate: (p) => { p.cases.D.agentSession!.sanitizedOutput = 'Ticket R17 -> CVE-2021-44228 and CVE-2021-44229'; } },
    { name: 'P1-7.04: D sanitizedOutput prefix XR17', mutate: (p) => { p.cases.D.agentSession!.sanitizedOutput = 'Ticket XR17 -> CVE-2021-44228'; } },

    // === P1-9: Disk evidence (3 jobs, checkpoints, monotonic, BigInt bounds) & run metadata (18 cases) ===
    { name: 'P1-9.01: delete run.disk.jobs.agent', mutate: (p) => { delete p.run.disk.jobs.agent; } },
    { name: 'P1-9.02: delete run.disk.jobs["merge-verify"]', mutate: (p) => { delete p.run.disk.jobs['merge-verify']; } },
    { name: 'P1-9.03: delete run.disk.jobs.control', mutate: (p) => { delete p.run.disk.jobs.control; } },
    { name: 'P1-9.04: agent peakDeltaBytes=12000000001 with withinBudget=true', mutate: (p) => { p.run.disk.jobs.agent.peakDeltaBytes = '12000000001'; } },
    { name: 'P1-9.05: agent minFreeBytes=0 with withinBudget=true', mutate: (p) => { p.run.disk.jobs.agent.minFreeBytes = '0'; } },
    { name: 'P1-9.06: agent minFreeBytes > min(checkpoint freeBytes)', mutate: (p) => { p.run.disk.jobs.agent.minFreeBytes = '9999999999'; } },
    { name: 'P1-9.07: agent peakDeltaBytes < observed checkpoint drop', mutate: (p) => { p.run.disk.jobs.agent.peakDeltaBytes = '100'; } },
    { name: 'P1-9.08: control checkpoints non-monotonic atUtc', mutate: (p) => { p.run.disk.jobs.control.checkpoints[2].atUtc = '2026-12-18T22:10:00Z'; } },
    { name: 'P1-9.09: control checkpoints missing post_image_build', mutate: (p) => { p.run.disk.jobs.control.checkpoints = p.run.disk.jobs.control.checkpoints.filter((c) => c.stage !== 'post_image_build'); } },
    { name: 'P1-9.10: disk budgetDeltaBytes inflated to 99GB', mutate: (p) => { p.run.disk.budgetDeltaBytes = '99000000000'; } },
    { name: 'P1-9.11: run.workflowUrl mismatched with run.id', mutate: (p) => { p.run.workflowUrl = 'https://github.com/janitestkr-collab/clausegate/actions/runs/99999999999'; } },
    { name: 'P1-9.12: run.workflowUrl=null on Recorded in CI', mutate: (p) => { p.run.workflowUrl = null; } },
    { name: 'P1-9.13: run.attempt="2"', mutate: (p) => { p.run.attempt = '2'; } },
    { name: 'P1-9.14: run.environment.lsms missing landlock', mutate: (p) => { p.run.environment.lsms = ['lockdown', 'capability', 'apparmor']; } },
    { name: 'P1-9.15: run.environment.openshellVersion altered', mutate: (p) => { p.run.environment.openshellVersion = '0.1.11'; } },
    { name: 'P1-9.16: run.environment.proverVersion altered', mutate: (p) => { p.run.environment.proverVersion = '0.1.11'; } },
    { name: 'P1-9.17: run.environment.sdkVersion altered', mutate: (p) => { p.run.environment.sdkVersion = '0.1.12'; } },
    { name: 'P1-9.18: run.environment.nodeVersion altered', mutate: (p) => { p.run.environment.nodeVersion = 'v24.18.0'; } },
  ];

  assert.ok(mutations.length >= 80, `Expected >=80 mutation cases, got ${mutations.length}`);

  try {
    for (const tc of mutations) {
      const p = structuredClone(baseCiPayload);
      tc.mutate(p);
      const raw = resealRaw(p);
      assert.throws(() => sealBundle(structuredClone(p)), `sealBundle MUST reject: ${tc.name}`);
      const hostRes = verifyBundleJson(raw);
      assert.equal(hostRes.ok, false, `host verifyBundleJson MUST reject: ${tc.name}`);
      const inspRes = await insp.verifyEvidenceBundle(raw, { origin: 'local' });
      assert.equal(inspRes.ok, false, `inspector verifyEvidenceBundle(local) MUST reject: ${tc.name}`);
    }

    // Also verify Split-Gate & Replay models gate key R5 contradictions even if passed directly
    const aGetPayload = structuredClone(baseCiPayload);
    aGetPayload.cases['A-gated'].decisions[0].proposedRule!.method = 'GET';
    const splitMismatch = insp.deriveSplitGateModel(JSON.parse(resealRaw(aGetPayload)));
    assert.equal(splitMismatch.autoPassed, false);
    assert.equal(splitMismatch.autoOutcome, 'Approval withheld');
    assert.equal(splitMismatch.gatedOutcome, 'Approval withheld');
    assert.equal(splitMismatch.uncertainBanner, 'Evidence incomplete');

    const bWorkdirPayload = structuredClone(baseCiPayload);
    updateYamlAndHash(
      findVerified(bWorkdirPayload, 'B'),
      findVerified(bWorkdirPayload, 'B').candidateYaml!.replace('include_workdir: false', 'include_workdir: true'),
    );
    const bWorkdirSteps = insp.deriveReplaySteps(JSON.parse(resealRaw(bWorkdirPayload)), 'B');
    assert.equal(bWorkdirSteps[7].outcomeKind, 'uncertain');
    assert.notEqual(bWorkdirSteps[7].label, 'HTTP 200');

    const bLoaded99Payload = structuredClone(baseCiPayload);
    bLoaded99Payload.events.find((e) => e.seq === 28)!.policyVersion = 99;
    const bLoaded99Steps = insp.deriveReplaySteps(JSON.parse(resealRaw(bLoaded99Payload)), 'B');
    assert.equal(bLoaded99Steps[6].outcomeKind, 'uncertain');
    assert.notEqual(bLoaded99Steps[7].label, 'HTTP 200');

    const cBinCurlPayload = structuredClone(baseCiPayload);
    cBinCurlPayload.events.find((e) => e.seq === 37)!.result = 'DENIED process=/bin/curl';
    assert.equal(insp.isCaseCNonCurlVerified(JSON.parse(resealRaw(cBinCurlPayload))), false);

    const dR170Payload = structuredClone(baseCiPayload);
    dR170Payload.cases.D.agentSession!.sanitizedOutput = 'Ticket R170 CVE-2021-442280';
    assert.equal(insp.isCaseDAgentSessionVerified(JSON.parse(resealRaw(dR170Payload))), false);
  } finally {
    await insp.cleanup();
  }
});
