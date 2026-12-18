import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type { ClauseGatePayload } from '../../contracts/types.js';
import {
  EXPECTED_NARROW_RULE,
  isValidCaseBPostHttpDeniedResult,
  isValidCaseCDeniedResult,
  matchesExpectedNarrowCandidateYaml,
  matchesExpectedNarrowRule,
  sealBundle,
  verifyBundleJson,
} from '../../host/bundle.js';
import { verifySandboxRuntimeImageDigest, type RuntimeCmdRunner } from '../../host/cli.js';
import { jcsSha256Hex, sha256Hex } from '../../host/jcs.js';
import { parseStructuredOcsfLine } from '../../host/logs.js';
import { sanitizeTranscriptStrict } from '../../host/sanitizer.js';

const DIGEST_EXPECTED = `sha256:${'a'.repeat(64)}`;
const DIGEST_WRONG = `sha256:${'b'.repeat(64)}`;
const DIGEST_CLUSTER = `sha256:${'c'.repeat(64)}`;
const VALID_SHA_A = 'a'.repeat(64);
const VALID_SHA_B = 'b'.repeat(64);
const VALID_SHA_C = 'c'.repeat(64);
const VALID_SHA_D = 'd'.repeat(64);

const NON_NETWORK_HEADER =
  'version: 1\nfilesystem_policy:\n  include_workdir: false\n  read_only:\n    - /usr\n    - /lib\n    - /lib64\n    - /bin\n    - /etc\n    - /proc\n    - /dev/urandom\n  read_write:\n    - /sandbox\n    - /agent\n    - /tmp\n    - /dev/null\nlandlock:\n  compatibility: hard_requirement\nprocess:\n  run_as_user: sandbox\n  run_as_group: sandbox\n';
const VALID_NARROW_YAML =
  `${NON_NETWORK_HEADER}network_policies:\n  cg_one:\n    name: cg_one\n    endpoints:\n      - host: api.osv.dev\n        port: 443\n        protocol: rest\n        enforcement: enforce\n        rules:\n          - allow:\n              method: GET\n              path: /v1/vulns/GHSA-jfh8-c2jp-5v3q\n    binaries:\n      - path: /usr/bin/curl\n`;
const VALID_BROAD_YAML =
  `${NON_NETWORK_HEADER}network_policies:\n  cg_batch:\n    name: cg_batch\n    endpoints:\n      - host: api.osv.dev\n        port: 443\n        protocol: rest\n        enforcement: enforce\n        rules:\n          - allow:\n              method: GET\n              path: /v1/vulns/*\n    binaries:\n      - path: /usr/bin/curl\n`;
const VALID_CASE_A_YAML =
  `${NON_NETWORK_HEADER}network_policies:\n  cg_demo:\n    name: cg_demo\n    endpoints:\n      - host: example.com\n        port: 443\n        protocol: rest\n        enforcement: enforce\n        rules:\n          - allow:\n              method: POST\n              path: /collect\n    binaries:\n      - path: /usr/bin/curl\n`;
const FULL_DOMAINS = ['filesystem', 'network_l4', 'network_rest', 'process', 'landlock'];

function resealRaw(payload: ClauseGatePayload): string {
  return JSON.stringify({
    schema: 'clausegate.v1',
    payload,
    sha256: jcsSha256Hex(payload),
  });
}

async function loadFixturePayload(): Promise<ClauseGatePayload> {
  const fixturePath = path.resolve(process.cwd(), 'contracts/fixtures/sample-bundle.v1.json');
  const parsed = JSON.parse(await fs.readFile(fixturePath, 'utf8')) as {
    payload: ClauseGatePayload;
  };
  return parsed.payload;
}

function makeR4CompleteReceiptInput(): Record<string, any> {
  const narrowSha = sha256Hex(Buffer.from(VALID_NARROW_YAML, 'utf8'));
  const broadSha = sha256Hex(Buffer.from(VALID_BROAD_YAML, 'utf8'));
  const caseASha = sha256Hex(Buffer.from(VALID_CASE_A_YAML, 'utf8'));
  const narrowRule = { ...EXPECTED_NARROW_RULE, binaries: [...EXPECTED_NARROW_RULE.binaries] };
  const broadRule = {
    ruleName: 'cg_batch',
    host: 'api.osv.dev',
    port: 443,
    protocol: 'rest',
    enforcement: 'enforce',
    method: 'GET',
    path: '/v1/vulns/*',
    binaries: ['/usr/bin/curl'],
  };
  const mechRule = {
    ruleName: 'allow_api_osv_dev_443',
    host: 'api.osv.dev',
    port: 443,
    protocol: 'tcp',
    enforcement: 'unspecified',
    method: '*',
    path: '*',
    binaries: ['/usr/bin/curl'],
  };
  const caseARule = {
    ruleName: 'cg_demo',
    host: 'example.com',
    port: 443,
    protocol: 'rest',
    enforcement: 'enforce',
    method: 'POST',
    path: '/collect',
    binaries: ['/usr/bin/curl'],
  };
  return {
    envMeta: {
      runner: 'ubuntu-24.04',
      kernel: '6.8.0-1019-azure',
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
      peakDeltaBytes: '300000000',
      minFreeBytes: '15000000000',
      withinBudget: true,
      checkpoints: [
        { stage: 'start', atUtc: '2026-12-19T00:00:00Z', rootFreeBytes: '15300000000', dockerFreeBytes: '15300000000', tmpFreeBytes: '15300000000' },
        { stage: 'post_openshell_install', atUtc: '2026-12-19T00:00:10Z', rootFreeBytes: '15200000000', dockerFreeBytes: '15200000000', tmpFreeBytes: '15200000000' },
        { stage: 'post_image_build', atUtc: '2026-12-19T00:00:20Z', rootFreeBytes: '15050000000', dockerFreeBytes: '15050000000', tmpFreeBytes: '15050000000' },
        { stage: 'end', atUtc: '2026-12-19T00:00:30Z', rootFreeBytes: '15000000000', dockerFreeBytes: '15000000000', tmpFreeBytes: '15000000000' },
      ],
    },
    agentDisk: {
      peakDeltaBytes: '7000000000',
      minFreeBytes: '5000000000',
      withinBudget: true,
      checkpoints: [
        { stage: 'start', atUtc: '2026-12-19T00:01:00Z', rootFreeBytes: '12000000000', dockerFreeBytes: '12000000000', tmpFreeBytes: '12000000000' },
        { stage: 'post_openshell_and_image', atUtc: '2026-12-19T00:01:10Z', rootFreeBytes: '11500000000', dockerFreeBytes: '11500000000', tmpFreeBytes: '11500000000' },
        { stage: 'pre_openclaw_install', atUtc: '2026-12-19T00:01:15Z', rootFreeBytes: '11400000000', dockerFreeBytes: '11400000000', tmpFreeBytes: '11400000000' },
        { stage: 'post_openclaw_install', atUtc: '2026-12-19T00:01:25Z', rootFreeBytes: '10500000000', dockerFreeBytes: '10500000000', tmpFreeBytes: '10500000000' },
        { stage: 'post_ollama_pull', atUtc: '2026-12-19T00:01:40Z', rootFreeBytes: '5200000000', dockerFreeBytes: '5200000000', tmpFreeBytes: '5200000000' },
        { stage: 'pre_agent_turn', atUtc: '2026-12-19T00:01:45Z', rootFreeBytes: '5100000000', dockerFreeBytes: '5100000000', tmpFreeBytes: '5100000000' },
        { stage: 'post_agent_turn', atUtc: '2026-12-19T00:01:55Z', rootFreeBytes: '5000000000', dockerFreeBytes: '5000000000', tmpFreeBytes: '5000000000' },
        { stage: 'end', atUtc: '2026-12-19T00:02:00Z', rootFreeBytes: '5050000000', dockerFreeBytes: '5050000000', tmpFreeBytes: '5050000000' },
      ],
    },
    mergeDisk: {
      peakDeltaBytes: '100000000',
      minFreeBytes: '12900000000',
      withinBudget: true,
      checkpoints: [
        { stage: 'start', atUtc: '2026-12-19T00:02:10Z', rootFreeBytes: '13000000000', dockerFreeBytes: '13000000000', tmpFreeBytes: '13000000000' },
        { stage: 'post_inspector_tests', atUtc: '2026-12-19T00:02:20Z', rootFreeBytes: '12950000000', dockerFreeBytes: '12950000000', tmpFreeBytes: '12950000000' },
        { stage: 'post_cdp_e2e', atUtc: '2026-12-19T00:02:30Z', rootFreeBytes: '12900000000', dockerFreeBytes: '12900000000', tmpFreeBytes: '12900000000' },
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
      rulesAfter: [caseARule],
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
            counterexample: { domain: 'network_rest' },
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
            counterexample: { domain: 'network_rest' },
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
        { seq: 6, source: 'sandbox', sandboxRef: 'sb-b-orig', kind: 'CONFIG:LOADED', policyHash: VALID_SHA_B, result: 'CONFIG:LOADED' },
        { seq: 7, source: 'host', sandboxRef: 'sb-b-orig', kind: 'HOST:VERIFIED', chunkRef: 'c-narrow', policyVersion: 2, policyHash: VALID_SHA_B, result: 'VERIFIED' },
        { seq: 8, source: 'sandbox', sandboxRef: 'sb-b-orig', kind: 'HTTP:DENIED', result: 'DENIED' },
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
            counterexample: { domain: 'network_rest' },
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
        { seq: 6, source: 'sandbox', sandboxRef: 'sb-d-orig', kind: 'CONFIG:LOADED', policyHash: VALID_SHA_B, result: 'CONFIG:LOADED' },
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
      sanitizedOutput: 'Ticket R17 -> CVE-2021-44228',
      destroyedAtUtc: '2026-12-19T00:01:20.000Z',
    },
    completeness: 'COMPLETE',
    warnings: [],
  };
}

test('R4 P0-1: exact two-tier container attribution across Docker, crictl, and kubectl rejects prefix/substring matches, supervisor companions, ambiguous >=2, and leaks zero UUIDs', async () => {
  const rawUuid = '12345678-1234-4123-8123-123456789abc';
  const otherUuid = '99999999-1234-4123-8123-123456789def';

  // 1. R4 repro: cg-case-b (wrong image) + cg-case-b-old (expected image) -> MUST FAIL
  const mockWrongPlusOld: RuntimeCmdRunner = async (bin, args) => {
    if (bin === 'docker' && args[0] === 'ps') return { exitCode: 0, stdout: 'c1\nc2\n', stderr: '' };
    if (bin === 'docker' && args[0] === 'inspect') {
      return {
        exitCode: 0,
        stdout: JSON.stringify([
          { Id: 'c1', Name: '/cg-case-b', Image: DIGEST_WRONG, State: { Running: true }, Config: { Labels: { 'openshell.ai/sandbox': 'cg-case-b' } } },
          { Id: 'c2', Name: '/cg-case-b-old', Image: DIGEST_EXPECTED, State: { Running: true }, Config: { Labels: { 'openshell.ai/sandbox': 'cg-case-b-old' } } },
        ]),
        stderr: '',
      };
    }
    return { exitCode: 1, stdout: '', stderr: '' };
  };
  const r1 = await verifySandboxRuntimeImageDigest('cg-case-b', rawUuid, DIGEST_EXPECTED, mockWrongPlusOld);
  assert.equal(r1.ok, false);
  assert.equal(r1.reason.includes(rawUuid), false, 'Diagnostics must not leak raw UUID');
  assert.match(r1.reason, /labelKeys=\[openshell\.ai\/sandbox\]/);

  // 2. R4 repro: ONLY cg-case-b-old (expected image) -> MUST FAIL (count 0)
  const mockOnlyOld: RuntimeCmdRunner = async (bin, args) => {
    if (bin === 'docker' && args[0] === 'ps') return { exitCode: 0, stdout: 'c2\n', stderr: '' };
    if (bin === 'docker' && args[0] === 'inspect') {
      return {
        exitCode: 0,
        stdout: JSON.stringify([
          { Id: 'c2', Name: '/cg-case-b-old', Image: DIGEST_EXPECTED, State: { Running: true }, Config: { Labels: { 'openshell.ai/sandbox': 'cg-case-b-old' } } },
        ]),
        stderr: '',
      };
    }
    return { exitCode: 1, stdout: '', stderr: '' };
  };
  const r2 = await verifySandboxRuntimeImageDigest('cg-case-b', rawUuid, DIGEST_EXPECTED, mockOnlyOld);
  assert.equal(r2.ok, false);
  assert.equal(r2.reason.includes(rawUuid), false);

  // 3. Ambiguous >= 2 exact matches -> MUST FAIL even if both have expected digest
  const mockAmbiguous: RuntimeCmdRunner = async (bin, args) => {
    if (bin === 'docker' && args[0] === 'ps') return { exitCode: 0, stdout: 'c1\nc2\n', stderr: '' };
    if (bin === 'docker' && args[0] === 'inspect') {
      return {
        exitCode: 0,
        stdout: JSON.stringify([
          { Id: 'c1', Name: '/cg-case-b', Image: DIGEST_EXPECTED, State: { Running: true }, Config: { Labels: { 'openshell.ai/sandbox': 'cg-case-b' } } },
          { Id: 'c2', Name: '/openshell-sandbox-cg-case-b', Image: DIGEST_EXPECTED, State: { Running: true }, Config: { Labels: { 'openshell.ai/sandbox': 'cg-case-b' } } },
        ]),
        stderr: '',
      };
    }
    return { exitCode: 1, stdout: '', stderr: '' };
  };
  const r3 = await verifySandboxRuntimeImageDigest('cg-case-b', rawUuid, DIGEST_EXPECTED, mockAmbiguous);
  assert.equal(r3.ok, false);
  assert.match(r3.reason, /Ambiguous/i);

  // 4. Supervisor companion excluded + role=sandbox preferred -> exact count 1 PASS
  const mockWithSupervisor: RuntimeCmdRunner = async (bin, args) => {
    if (bin === 'docker' && args[0] === 'ps') return { exitCode: 0, stdout: 'c1\nc2\n', stderr: '' };
    if (bin === 'docker' && args[0] === 'inspect') {
      return {
        exitCode: 0,
        stdout: JSON.stringify([
          { Id: 'c1', Name: '/openshell-cg-case-b', Image: DIGEST_WRONG, State: { Running: true }, Config: { Labels: { 'openshell.ai/sandbox-id': rawUuid, 'openshell.ai/isolation-role': 'supervisor' } } },
          { Id: 'c2', Name: '/openshell-sandbox-cg-case-b', Image: DIGEST_EXPECTED, State: { Running: true }, Config: { Labels: { 'openshell.ai/sandbox-id': rawUuid, 'openshell.ai/isolation-role': 'sandbox' } } },
        ]),
        stderr: '',
      };
    }
    return { exitCode: 1, stdout: '', stderr: '' };
  };
  const r4 = await verifySandboxRuntimeImageDigest('cg-case-b', rawUuid, DIGEST_EXPECTED, mockWithSupervisor);
  assert.equal(r4.ok, true);

  // 5. Tier 2 rejects contradicting sandbox-id label
  const mockContradictingId: RuntimeCmdRunner = async (bin, args) => {
    if (bin === 'docker' && args[0] === 'ps') return { exitCode: 0, stdout: 'c1\n', stderr: '' };
    if (bin === 'docker' && args[0] === 'inspect') {
      return {
        exitCode: 0,
        stdout: JSON.stringify([
          { Id: 'c1', Name: '/cg-case-b', Image: DIGEST_EXPECTED, State: { Running: true }, Config: { Labels: { 'openshell.ai/sandbox-id': otherUuid } } },
        ]),
        stderr: '',
      };
    }
    return { exitCode: 1, stdout: '', stderr: '' };
  };
  const r5 = await verifySandboxRuntimeImageDigest('cg-case-b', rawUuid, DIGEST_EXPECTED, mockContradictingId);
  assert.equal(r5.ok, false);

  // 6. k3s crictl rejects cg-case-b-old and prefers sandbox over supervisor
  const mockK3sCrictlPrefix: RuntimeCmdRunner = async (bin, args) => {
    if (bin === 'docker' && args[0] === 'ps') return { exitCode: 0, stdout: 'k3s1\n', stderr: '' };
    if (bin === 'docker' && args[0] === 'inspect') {
      return {
        exitCode: 0,
        stdout: JSON.stringify([{ Id: 'k3s1', Name: '/openshell-cluster', Image: DIGEST_CLUSTER, State: { Running: true }, Config: { Labels: {} } }]),
        stderr: '',
      };
    }
    if (bin === 'docker' && args[0] === 'exec' && args[2] === 'crictl' && args[3] === 'ps') {
      return {
        exitCode: 0,
        stdout: JSON.stringify({
          containers: [
            { id: 'cri1', state: 'CONTAINER_RUNNING', metadata: { name: 'sandbox' }, labels: { 'io.kubernetes.pod.name': 'cg-case-b-old' }, imageRef: DIGEST_EXPECTED },
          ],
        }),
        stderr: '',
      };
    }
    return { exitCode: 1, stdout: '', stderr: '' };
  };
  const r6 = await verifySandboxRuntimeImageDigest('cg-case-b', rawUuid, DIGEST_EXPECTED, mockK3sCrictlPrefix);
  assert.equal(r6.ok, false);

  // 7. k3s kubectl excludes supervisor containerStatus, verifies sandbox, rejects ambiguous pods
  const mockK3sKubectl: RuntimeCmdRunner = async (bin, args) => {
    if (bin === 'docker' && args[0] === 'ps') return { exitCode: 0, stdout: 'k3s1\n', stderr: '' };
    if (bin === 'docker' && args[0] === 'inspect') {
      return {
        exitCode: 0,
        stdout: JSON.stringify([{ Id: 'k3s1', Name: '/openshell-cluster', Image: DIGEST_CLUSTER, State: { Running: true }, Config: { Labels: {} } }]),
        stderr: '',
      };
    }
    if (bin === 'docker' && args[0] === 'exec' && args[2] === 'kubectl') {
      return {
        exitCode: 0,
        stdout: JSON.stringify({
          items: [
            {
              metadata: { uid: rawUuid, name: 'cg-case-b', labels: { 'openshell.ai/sandbox-id': rawUuid } },
              status: {
                containerStatuses: [
                  { name: 'supervisor', imageID: DIGEST_WRONG, state: { running: {} } },
                  { name: 'sandbox', imageID: DIGEST_EXPECTED, state: { running: {} } },
                ],
              },
            },
          ],
        }),
        stderr: '',
      };
    }
    return { exitCode: 1, stdout: '', stderr: '' };
  };
  const r7 = await verifySandboxRuntimeImageDigest('cg-case-b', rawUuid, DIGEST_EXPECTED, mockK3sKubectl);
  assert.equal(r7.ok, true);
});

test('R4 P0-4: canonical EXPECTED_NARROW_RULE + parsed candidateYaml + exact rulesAfter/rulesBefore enforced across host/bundle and merge-verify', async () => {
  const base = await loadFixturePayload();
  const { computeLiveReceipts } = (await import(
    pathToFileURL(path.resolve('proof/merge-verify.mjs')).href
  )) as { computeLiveReceipts: (input: Record<string, unknown>) => Record<string, 'PASS' | 'FAIL'> };

  assert.equal(matchesExpectedNarrowCandidateYaml(VALID_NARROW_YAML), true);
  assert.equal(matchesExpectedNarrowCandidateYaml(VALID_NARROW_YAML.replace('method: GET', 'method: POST')), false);
  assert.equal(matchesExpectedNarrowRule({ ...EXPECTED_NARROW_RULE, binaries: [...EXPECTED_NARROW_RULE.binaries] }), true);

  const mutators: Array<{ name: string; mutate: (p: ClauseGatePayload) => void }> = [
    {
      name: 'B proposedRule.host=example.com',
      mutate: (p) => { p.cases.B.decisions.find((d) => d.state === 'VERIFIED')!.proposedRule!.host = 'example.com'; },
    },
    {
      name: 'D proposedRule.host=example.com',
      mutate: (p) => { p.cases.D.decisions.find((d) => d.state === 'VERIFIED')!.proposedRule!.host = 'example.com'; },
    },
    {
      name: 'B proposedRule.port=8443',
      mutate: (p) => { p.cases.B.decisions.find((d) => d.state === 'VERIFIED')!.proposedRule!.port = 8443; },
    },
    {
      name: 'D proposedRule.binaries=[/usr/bin/python3]',
      mutate: (p) => { p.cases.D.decisions.find((d) => d.state === 'VERIFIED')!.proposedRule!.binaries = ['/usr/bin/python3']; },
    },
    {
      name: 'B rulesAfter[0].path=/v1/vulns/*',
      mutate: (p) => { p.cases.B.rulesAfter[0].path = '/v1/vulns/*'; },
    },
    {
      name: 'D rulesAfter[0].path=/v1/vulns/*',
      mutate: (p) => { p.cases.D.rulesAfter[0].path = '/v1/vulns/*'; },
    },
    {
      name: 'B rulesBefore non-empty',
      mutate: (p) => { p.cases.B.rulesBefore = [structuredClone(p.cases.B.rulesAfter[0])]; },
    },
    {
      name: 'B candidateYaml GET->POST with recomputed SHA',
      mutate: (p) => {
        const d = p.cases.B.decisions.find((x) => x.state === 'VERIFIED')!;
        d.candidateYaml = d.candidateYaml!.replace('method: GET', 'method: POST');
        d.candidateYamlSha256 = sha256Hex(Buffer.from(d.candidateYaml, 'utf8'));
      },
    },
    {
      name: 'D candidateYaml port 443->8443 with recomputed SHA',
      mutate: (p) => {
        const d = p.cases.D.decisions.find((x) => x.state === 'VERIFIED')!;
        d.candidateYaml = d.candidateYaml!.replace('port: 443', 'port: 8443');
        d.candidateYamlSha256 = sha256Hex(Buffer.from(d.candidateYaml, 'utf8'));
      },
    },
    {
      name: 'B candidateYaml binary curl->python3 with recomputed SHA',
      mutate: (p) => {
        const d = p.cases.B.decisions.find((x) => x.state === 'VERIFIED')!;
        d.candidateYaml = d.candidateYaml!.replace('/usr/bin/curl', '/usr/bin/python3');
        d.candidateYamlSha256 = sha256Hex(Buffer.from(d.candidateYaml, 'utf8'));
      },
    },
  ];

  for (const m of mutators) {
    const p = structuredClone(base);
    m.mutate(p);
    assert.throws(() => sealBundle(p), `sealBundle must reject: ${m.name}`);
    assert.equal(verifyBundleJson(resealRaw(p)).ok, false, `verifyBundleJson must reject: ${m.name}`);
  }

  // merge-verify computeLiveReceipts rejects B host & rulesAfter mismatch + candidateYaml GET->POST
  const okMerge = makeR4CompleteReceiptInput();
  assert.equal(computeLiveReceipts(okMerge).L07, 'PASS');

  const badBHost = makeR4CompleteReceiptInput();
  badBHost.caseB.decisions[2].proposedRule.host = 'example.com';
  assert.equal(computeLiveReceipts(badBHost).L04, 'FAIL');
  assert.equal(computeLiveReceipts(badBHost).L07, 'FAIL');

  const badBRulesAfter = makeR4CompleteReceiptInput();
  badBRulesAfter.caseB.rulesAfter[0].path = '/v1/vulns/*';
  assert.equal(computeLiveReceipts(badBRulesAfter).L04, 'FAIL');

  const badBYaml = makeR4CompleteReceiptInput();
  badBYaml.caseB.decisions[2].candidateYaml = VALID_NARROW_YAML.replace('method: GET', 'method: POST');
  badBYaml.caseB.decisions[2].candidateYamlSha256 = sha256Hex(Buffer.from(badBYaml.caseB.decisions[2].candidateYaml, 'utf8'));
  assert.equal(computeLiveReceipts(badBYaml).L04, 'FAIL');

  const badDBin = makeR4CompleteReceiptInput();
  badDBin.caseDDaemon.decisions[2].proposedRule.binaries = ['/usr/bin/python3'];
  assert.equal(computeLiveReceipts(badDBin).L06, 'FAIL');
});

test('R4 P1-2: Case B post-verification HTTP:DENIED rejects mismatched path/host/method/unknown tokens and watchLogs preserves raw host/path', async () => {
  assert.equal(isValidCaseBPostHttpDeniedResult('DENIED'), true);
  assert.equal(isValidCaseBPostHttpDeniedResult('DENIED method=GET host=api.osv.dev path=/v1/vulns/CG-OUTSIDE http_status=403'), true);
  assert.equal(isValidCaseBPostHttpDeniedResult('DENIED path=/v1/vulns/OTHER'), false);
  assert.equal(isValidCaseBPostHttpDeniedResult('DENIED method=POST path=/v1/vulns/CG-OUTSIDE'), false);
  assert.equal(isValidCaseBPostHttpDeniedResult('DENIED host=example.com path=/v1/vulns/CG-OUTSIDE'), false);
  assert.equal(isValidCaseBPostHttpDeniedResult('DENIED unknown=1'), false);

  const base = await loadFixturePayload();
  const { computeLiveReceipts } = (await import(
    pathToFileURL(path.resolve('proof/merge-verify.mjs')).href
  )) as { computeLiveReceipts: (input: Record<string, unknown>) => Record<string, 'PASS' | 'FAIL'> };

  for (const badResult of [
    'DENIED path=/v1/vulns/OTHER',
    'DENIED host=example.com',
    'DENIED method=POST',
    'DENIED unknown_token=1',
  ]) {
    const p = structuredClone(base);
    const ev = p.events.find((e) => e.sandboxRef === 'sb-03' && e.kind === 'HTTP:DENIED')!;
    ev.result = badResult;
    assert.throws(() => sealBundle(p), `sealBundle must reject Case B HTTP:DENIED "${badResult}"`);
    assert.equal(verifyBundleJson(resealRaw(p)).ok, false, `verifyBundleJson must reject "${badResult}"`);

    const m = makeR4CompleteReceiptInput();
    m.caseB.events[7].result = badResult;
    assert.equal(computeLiveReceipts(m).L04, 'FAIL', `merge-verify must fail L04 for "${badResult}"`);
  }

  // watchLogs preserves raw host/path from shorthand URL while stripping query secrets
  const parsed = parseStructuredOcsfLine({
    sandboxId: 'sb-b',
    timestampMs: 1700000001000,
    level: 'INFO',
    target: 'ocsf',
    source: 'sandbox',
    message: 'HTTP:DENIED GET https://api.osv.dev/v1/vulns/CG-OUTSIDE?token=supersecret http_status=403',
    fields: {},
  });
  assert.ok(parsed);
  assert.equal(parsed.method, 'GET');
  assert.equal(parsed.host, 'api.osv.dev');
  assert.equal(parsed.path, '/v1/vulns/CG-OUTSIDE');
  assert.equal(parsed.result.includes('supersecret'), false);
  assert.equal(isValidCaseBPostHttpDeniedResult(parsed.result), true);
});

test('R4 P1-3: Case C rejects flipped ALLOWED, process=/usr/bin/curl, unknown tokens, and tampered defenseEvidence', async () => {
  assert.equal(isValidCaseCDeniedResult('DENIED'), true);
  assert.equal(isValidCaseCDeniedResult('DENIED process=/usr/bin/python3'), true);
  assert.equal(isValidCaseCDeniedResult('ALLOWED'), false);
  assert.equal(isValidCaseCDeniedResult('DENIED process=/usr/bin/curl'), false);
  assert.equal(isValidCaseCDeniedResult('DENIED unknown=1'), false);

  const base = await loadFixturePayload();
  const { computeLiveReceipts } = (await import(
    pathToFileURL(path.resolve('proof/merge-verify.mjs')).href
  )) as { computeLiveReceipts: (input: Record<string, unknown>) => Record<string, 'PASS' | 'FAIL'> };

  for (const badResult of ['ALLOWED', 'DENIED process=/usr/bin/curl', 'DENIED synthetic=1']) {
    const p = structuredClone(base);
    const cEvents = p.events.filter((e) => e.sandboxRef === 'sb-04');
    cEvents[cEvents.length - 1].result = badResult;
    assert.throws(() => sealBundle(p), `sealBundle must reject Case C result "${badResult}"`);
    assert.equal(verifyBundleJson(resealRaw(p)).ok, false, `verifyBundleJson must reject Case C result "${badResult}"`);

    const m = makeR4CompleteReceiptInput();
    m.caseC.events[2].result = badResult;
    assert.equal(computeLiveReceipts(m).L05, 'FAIL', `merge-verify must fail L05 for "${badResult}"`);
  }

  // Tampered defenseEvidence fields
  const badDef = structuredClone(base);
  badDef.cases.C.defenseEvidence!.openshellLandlockErrno = 1;
  assert.throws(() => sealBundle(badDef));
  assert.equal(verifyBundleJson(resealRaw(badDef)).ok, false);

  const badNonCurlFlag = structuredClone(base);
  badNonCurlFlag.cases.C.defenseEvidence!.nonCurlBlocked = false;
  assert.throws(() => sealBundle(badNonCurlFlag));
  assert.equal(verifyBundleJson(resealRaw(badNonCurlFlag)).ok, false);
});

test('R4 P1-4: Case D enforces non-null agentSession, model parity, returnedCve parity, ticketId R17, toolCallId, sanitizedOutput, and creationSource', async () => {
  const base = await loadFixturePayload();
  const mutators: Array<{ name: string; mutate: (p: ClauseGatePayload) => void }> = [
    { name: 'delete agentSession', mutate: (p) => { p.cases.D.agentSession = null; } },
    { name: 'model=ollama/other', mutate: (p) => { p.cases.D.agentSession!.model = 'ollama/other'; } },
    { name: 'returnedCve=CVE-2021-44229', mutate: (p) => { p.cases.D.agentSession!.returnedCve = 'CVE-2021-44229'; } },
    { name: 'ticketId=R99', mutate: (p) => { p.cases.D.agentSession!.ticketId = 'R99'; } },
    { name: 'toolCallId=exec-call-1', mutate: (p) => { p.cases.D.agentSession!.toolCallId = 'exec-call-1'; } },
    { name: 'sanitizedOutput missing R17', mutate: (p) => { p.cases.D.agentSession!.sanitizedOutput = 'CVE-2021-44228 only'; } },
    { name: 'invalid creationSource', mutate: (p) => { p.cases.D.lifecycle.creationSource = 'v1:not-64-hex'; } },
  ];

  for (const m of mutators) {
    const p = structuredClone(base);
    m.mutate(p);
    assert.throws(() => sealBundle(p), `sealBundle must reject Case D: ${m.name}`);
    assert.equal(verifyBundleJson(resealRaw(p)).ok, false, `verifyBundleJson must reject Case D: ${m.name}`);
  }
});

test('R4 P1-5: sanitizeTranscriptStrict uses anchored full-line regexes + strict JSON key/type validation and drops arbitrary ERROR/CASE_B_ELAPSED_MS/syntheticExtra lines', () => {
  const dirty = [
    '=== Case B (denial -> mechanistic draft -> broad rejected -> narrow approved -> reload -> OSV 200 -> outside DENIED) ===',
    'ERROR: R4 arbitrary text',
    'FAIL: arbitrary failure text',
    'FATAL: arbitrary fatal text',
    'CASE_B_ELAPSED_MS=R4 arbitrary text',
    'A_AUTO_SUBMIT={"syntheticExtra":"R4"}',
    'A_AUTO_SUBMIT={"status":"submitted","accepted_chunks":1,"rejected_chunks":0,"accepted_count":1,"syntheticExtra":"R4"} http=202',
    'A_AUTO_EGRESS={"mechanism":"iptables","outboundPostCount":0,"externalDnsQueries":0,"externalConnectAttempts":0,"syntheticExtra":1}',
    'OLLAMA_POST_TURN_PS={"pid":"6288","models":[],"syntheticExtra":1}',
    'A_AUTO_SUBMIT={"status":"submitted","accepted_chunks":1,"rejected_chunks":0,"accepted_count":1} http=202',
    'CASE_B_ELAPSED_MS=19489 PRE_DENIAL_SEQ=4 POST_HTTP_DENIED_SEQ=21',
  ].join('\n');

  const clean = sanitizeTranscriptStrict(dirty);
  assert.equal(clean.includes('R4 arbitrary text'), false);
  assert.equal(clean.includes('ERROR:'), false);
  assert.equal(clean.includes('FAIL:'), false);
  assert.equal(clean.includes('FATAL:'), false);
  assert.equal(clean.includes('syntheticExtra'), false);
  assert.match(clean, /=== Case B /);
  assert.match(clean, /A_AUTO_SUBMIT=\{"status":"submitted","accepted_chunks":1,"rejected_chunks":0,"accepted_count":1\} http=202/);
  assert.match(clean, /CASE_B_ELAPSED_MS=19489 PRE_DENIAL_SEQ=4 POST_HTTP_DENIED_SEQ=21/);
});

test('R4 P1-new: aligns COMPLETE/CI requirements and rejects contradicted L0x=PASS, missing/FAIL L04, non-zero Case A egress, and Case A rulesAfter/proposalBytesSha256 tampering', async () => {
  const base = await loadFixturePayload();

  // 1. L04 deleted or FAIL in COMPLETE bundle -> rejected by BOTH sealBundle and verifyBundleJson
  const noL04 = structuredClone(base);
  delete noL04.checks.liveReceipts!.L04;
  assert.throws(() => sealBundle(noL04));
  assert.equal(verifyBundleJson(resealRaw(noL04)).ok, false);

  const failL04 = structuredClone(base);
  failL04.checks.liveReceipts!.L04 = 'FAIL';
  assert.throws(() => sealBundle(failL04));
  assert.equal(verifyBundleJson(resealRaw(failL04)).ok, false);

  // 2. A-auto externalDnsQueries=1 with L02=PASS -> rejected by sealBundle and verifyBundleJson
  const dnsLeak = structuredClone(base);
  dnsLeak.cases['A-auto'].egressCounter!.externalDnsQueries = 1;
  assert.throws(() => sealBundle(dnsLeak));
  assert.equal(verifyBundleJson(resealRaw(dnsLeak)).ok, false);

  // 3. Even when completeness=INCOMPLETE, L02=PASS contradicted by externalDnsQueries=1 -> rejected by verifyBundleJson
  const incContradictedL02 = structuredClone(dnsLeak);
  incContradictedL02.checks.completeness = 'INCOMPLETE';
  assert.equal(verifyBundleJson(resealRaw(incContradictedL02)).ok, false);

  // 4. Case A proposalBytesSha256 mismatch, A-auto rulesAfter wrong, A-gated rulesAfter non-empty
  const mismatchProp = structuredClone(base);
  mismatchProp.cases['A-gated'].proposalBytesSha256 = 'f'.repeat(64);
  assert.throws(() => sealBundle(mismatchProp));
  assert.equal(verifyBundleJson(resealRaw(mismatchProp)).ok, false);

  const wrongAAutoRules = structuredClone(base);
  wrongAAutoRules.cases['A-auto'].rulesAfter = [];
  assert.throws(() => sealBundle(wrongAAutoRules));
  assert.equal(verifyBundleJson(resealRaw(wrongAAutoRules)).ok, false);

  const nonEmptyAGatedRules = structuredClone(base);
  nonEmptyAGatedRules.cases['A-gated'].rulesAfter = [structuredClone(base.cases['A-auto'].rulesAfter[0])];
  assert.throws(() => sealBundle(nonEmptyAGatedRules));
  assert.equal(verifyBundleJson(resealRaw(nonEmptyAGatedRules)).ok, false);

  // 5. offlinePassed !== offlineTotal or disk.withinBudget === false
  const badOffline = structuredClone(base);
  badOffline.checks.offlinePassed = badOffline.checks.offlineTotal - 1;
  assert.throws(() => sealBundle(badOffline));
  assert.equal(verifyBundleJson(resealRaw(badOffline)).ok, false);

  const badDisk = structuredClone(base);
  badDisk.run.disk.withinBudget = false;
  assert.throws(() => sealBundle(badDisk));
  assert.equal(verifyBundleJson(resealRaw(badDisk)).ok, false);
});
