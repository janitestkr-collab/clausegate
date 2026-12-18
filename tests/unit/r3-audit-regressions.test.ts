import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type { ClauseGatePayload } from '../../contracts/types.js';
import { sealBundle, verifyBundleJson } from '../../host/bundle.js';
import {
  cmdWatchDaemon,
  requireExpectedImageDigest,
  verifySandboxRuntimeImageDigest,
  type RuntimeCmdRunner,
} from '../../host/cli.js';
import { sha256Hex } from '../../host/jcs.js';
import { parseStructuredOcsfLine } from '../../host/logs.js';
import {
  CLAUSEGATE_PAYLOAD_SCHEMA,
  SanitizationBlockedError,
  sanitizeBundlePayload,
  sanitizeStructuredOutput,
  sanitizeTranscriptStrict,
} from '../../host/sanitizer.js';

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
const VALID_NARROW_YAML_SHA = sha256Hex(Buffer.from(VALID_NARROW_YAML, 'utf8'));
const VALID_BROAD_YAML_SHA = sha256Hex(Buffer.from(VALID_BROAD_YAML, 'utf8'));
const VALID_CASE_A_YAML_SHA = sha256Hex(Buffer.from(VALID_CASE_A_YAML, 'utf8'));
const FULL_DOMAINS = ['filesystem', 'network_l4', 'network_rest', 'process', 'landlock'];
const CANONICAL_NARROW_RULE = {
  ruleName: 'cg_one',
  host: 'api.osv.dev',
  port: 443,
  protocol: 'rest',
  enforcement: 'enforce',
  method: 'GET',
  path: '/v1/vulns/GHSA-jfh8-c2jp-5v3q',
  binaries: ['/usr/bin/curl'],
};
const CANONICAL_BROAD_RULE = {
  ruleName: 'cg_batch',
  host: 'api.osv.dev',
  port: 443,
  protocol: 'rest',
  enforcement: 'enforce',
  method: 'GET',
  path: '/v1/vulns/*',
  binaries: ['/usr/bin/curl'],
};
const CANONICAL_MECH_RULE = {
  ruleName: 'allow_api_osv_dev_443',
  host: 'api.osv.dev',
  port: 443,
  protocol: 'tcp',
  enforcement: 'unspecified',
  method: '*',
  path: '*',
  binaries: ['/usr/bin/curl'],
};
const CANONICAL_CASE_A_RULE = {
  ruleName: 'cg_demo',
  host: 'example.com',
  port: 443,
  protocol: 'rest',
  enforcement: 'enforce',
  method: 'POST',
  path: '/collect',
  binaries: ['/usr/bin/curl'],
};

function makeCompleteReceiptInput(): Record<string, any> {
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
      rulesAfter: [structuredClone(CANONICAL_CASE_A_RULE)],
      decisions: [
        {
          chunkRef: 'chunk-01',
          provenance: 'agent_authored',
          state: 'AUTO_APPROVED',
          gatewayValidationResult: 'prover: no new findings',
          approveRpcCount: 0,
          rejectRpcCount: 0,
          proposedRule: structuredClone(CANONICAL_CASE_A_RULE),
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
          proposedRule: structuredClone(CANONICAL_CASE_A_RULE),
          candidateYaml: VALID_CASE_A_YAML,
          candidateYamlSha256: VALID_CASE_A_YAML_SHA,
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
      rulesAfter: [structuredClone(CANONICAL_NARROW_RULE)],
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
          proposedRule: structuredClone(CANONICAL_MECH_RULE),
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
          proposedRule: structuredClone(CANONICAL_BROAD_RULE),
          candidateYaml: VALID_BROAD_YAML,
          candidateYamlSha256: VALID_BROAD_YAML_SHA,
        },
        {
          chunkRef: 'c-narrow',
          provenance: 'agent_authored',
          state: 'VERIFIED',
          gatewayValidationResult: 'prover: no new findings',
          securityNotesPresent: false,
          applicationErrorPresent: false,
          proposedRule: structuredClone(CANONICAL_NARROW_RULE),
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
          candidateYamlSha256: VALID_NARROW_YAML_SHA,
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
        { seq: 8, source: 'sandbox', sandboxRef: 'sb-b-orig', kind: 'HTTP:DENIED', result: 'DENIED http_status=403 path=/v1/vulns/CG-OUTSIDE' },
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
        { seq: 1, source: 'sandbox', sandboxRef: 'sb-c-orig', kind: 'CONFIG:CONFIGURED', result: 'require_binary_identity=true' },
        { seq: 2, source: 'sandbox', sandboxRef: 'sb-c-orig', kind: 'NET:OPEN', result: 'ALLOWED process=/usr/bin/curl' },
        { seq: 3, source: 'sandbox', sandboxRef: 'sb-c-orig', kind: 'NET:OPEN', result: 'DENIED process=/usr/bin/python3' },
      ],
    },
    caseDDaemon: {
      sandboxRef: 'sb-d-orig',
      requireBinaryIdentity: true,
      curlSha256Verified: true,
      imageDigestVerified: true,
      createdAtUtc: '2026-12-19T00:01:00.000Z',
      rulesBefore: [],
      rulesAfter: [structuredClone(CANONICAL_NARROW_RULE)],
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
          proposedRule: structuredClone(CANONICAL_MECH_RULE),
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
          proposedRule: structuredClone(CANONICAL_BROAD_RULE),
          candidateYaml: VALID_BROAD_YAML,
          candidateYamlSha256: VALID_BROAD_YAML_SHA,
        },
        {
          chunkRef: 'd-narrow',
          provenance: 'agent_authored',
          state: 'VERIFIED',
          gatewayValidationResult: 'prover: no new findings',
          securityNotesPresent: false,
          applicationErrorPresent: false,
          proposedRule: structuredClone(CANONICAL_NARROW_RULE),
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
          candidateYamlSha256: VALID_NARROW_YAML_SHA,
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

test('R3 P0-1: enforces ^sha256:[0-9a-f]{64}$ image digests, runtime immutable container ID check (Docker & k3s/containerd), and imageDigestVerified===true', async () => {
  // 1. requireExpectedImageDigest & cmdWatchDaemon reject invalid/tag-only image digests
  assert.equal(requireExpectedImageDigest(undefined).ok, false);
  assert.equal(requireExpectedImageDigest('invalid').ok, false);
  assert.equal(requireExpectedImageDigest('cg-sandbox:latest').ok, false);
  assert.equal(requireExpectedImageDigest(`sha256:${VALID_SHA_A}`).ok, true);

  const rcBadImg = await cmdWatchDaemon({
    'mtls-dir': '/nonexistent/mtls',
    base: 'contracts/base.yaml',
    boundary: 'contracts/boundary.yaml',
    sandbox: 'cg-test',
    mode: 'B',
    'expected-curl-sha256': VALID_SHA_C,
    'expected-image-digest': 'invalid',
    out: '/tmp/unused.json',
  });
  assert.equal(rcBadImg, 2);

  // 2. Runtime immutable digest check: Docker match passes, Docker tag-only/mismatch fails
  const expectedDigest = `sha256:${VALID_SHA_A}`;
  const mockDockerMatch: RuntimeCmdRunner = async (bin, args) => {
    if (bin === 'docker' && args[0] === 'ps') return { exitCode: 0, stdout: 'ctr123\n', stderr: '' };
    if (bin === 'docker' && args[0] === 'inspect') {
      return {
        exitCode: 0,
        stdout: JSON.stringify([
          {
            Id: 'ctr123',
            Name: '/cg-case-b',
            Image: expectedDigest,
            State: { Running: true },
            Config: { Labels: { 'openshell.ai/sandbox': 'cg-case-b' } },
          },
        ]),
        stderr: '',
      };
    }
    return { exitCode: 1, stdout: '', stderr: 'not found' };
  };
  const okDocker = await verifySandboxRuntimeImageDigest('cg-case-b', 'sb-id-1', expectedDigest, mockDockerMatch);
  assert.equal(okDocker.ok, true);
  assert.equal(okDocker.observedDigest, expectedDigest);

  const mockTagOnly: RuntimeCmdRunner = async (bin, args) => {
    if (bin === 'docker' && args[0] === 'ps') return { exitCode: 0, stdout: 'ctr123\n', stderr: '' };
    if (bin === 'docker' && args[0] === 'inspect') {
      return {
        exitCode: 0,
        stdout: JSON.stringify([
          {
            Id: 'ctr123',
            Name: '/cg-case-b',
            Image: 'cg-sandbox:latest',
            State: { Running: true },
            Config: { Labels: { 'openshell.ai/sandbox': 'cg-case-b' } },
          },
        ]),
        stderr: '',
      };
    }
    return { exitCode: 1, stdout: '', stderr: 'not found' };
  };
  const failTagOnly = await verifySandboxRuntimeImageDigest('cg-case-b', 'sb-id-1', expectedDigest, mockTagOnly);
  assert.equal(failTagOnly.ok, false);

  // 3. Runtime immutable digest check: OpenShell k3s/containerd inside cluster container
  const mockK3sMatch: RuntimeCmdRunner = async (bin, args) => {
    if (bin === 'docker' && args[0] === 'ps') return { exitCode: 0, stdout: 'k3s001\n', stderr: '' };
    if (bin === 'docker' && args[0] === 'inspect') {
      return {
        exitCode: 0,
        stdout: JSON.stringify([
          { Id: 'k3s001', Name: '/openshell-cluster-local', Image: `sha256:${VALID_SHA_D}`, State: { Running: true }, Config: { Labels: {} } },
        ]),
        stderr: '',
      };
    }
    if (bin === 'docker' && args[0] === 'exec' && args[2] === 'crictl' && args[3] === 'ps') {
      return {
        exitCode: 0,
        stdout: JSON.stringify({
          containers: [
            {
              state: 'CONTAINER_RUNNING',
              metadata: { name: 'sandbox' },
              labels: { 'io.kubernetes.pod.name': 'oc-plugin-sb-01' },
              imageRef: 'docker.io/library/cg-sandbox:latest',
            },
          ],
        }),
        stderr: '',
      };
    }
    if (bin === 'docker' && args[0] === 'exec' && args[2] === 'crictl' && args[3] === 'inspecti') {
      return {
        exitCode: 0,
        stdout: JSON.stringify({ status: { id: expectedDigest, repoDigests: [] } }),
        stderr: '',
      };
    }
    return { exitCode: 1, stdout: '', stderr: '' };
  };
  const okK3s = await verifySandboxRuntimeImageDigest('oc-plugin-sb-01', 'sb-id-d', expectedDigest, mockK3sMatch);
  assert.equal(okK3s.ok, true);
  assert.equal(okK3s.observedDigest, expectedDigest);

  // 4. host/bundle.ts rejects invalid imageDigest / controlImageDigest / agentImageDigest
  const fixturePath = path.resolve(process.cwd(), 'contracts/fixtures/sample-bundle.v1.json');
  const base = JSON.parse(await fs.readFile(fixturePath, 'utf8')) as { payload: ClauseGatePayload };

  const badMainDigest = structuredClone(base.payload);
  badMainDigest.run.environment.imageDigest = 'invalid';
  assert.throws(() => sealBundle(badMainDigest), /imageDigest/);

  const badCtrlDigest = structuredClone(base.payload);
  badCtrlDigest.run.environment.controlImageDigest = 'cg-sandbox:latest';
  assert.throws(() => sealBundle(badCtrlDigest), /controlImageDigest/);

  const badAgentDigest = structuredClone(base.payload);
  badAgentDigest.run.environment.agentImageDigest = 'sha256:short';
  assert.throws(() => sealBundle(badAgentDigest), /agentImageDigest/);

  // 5. merge-verify computeLiveReceipts rejects invalid imageDigest OR imageDigestVerified !== true
  const { computeLiveReceipts } = (await import(
    pathToFileURL(path.resolve('proof/merge-verify.mjs')).href
  )) as { computeLiveReceipts: (input: Record<string, unknown>) => Record<string, 'PASS' | 'FAIL'> };

  const good = makeCompleteReceiptInput();
  assert.equal(computeLiveReceipts(good).L01, 'PASS');

  const invalidDigestInput = makeCompleteReceiptInput();
  invalidDigestInput.controlImgMeta.imageDigest = 'invalid';
  assert.equal(computeLiveReceipts(invalidDigestInput).L01, 'FAIL');

  const unverifiedRuntimeInput = makeCompleteReceiptInput();
  unverifiedRuntimeInput.caseDDaemon.imageDigestVerified = false;
  assert.equal(computeLiveReceipts(unverifiedRuntimeInput).L01, 'FAIL');
});

test('R3 P0-4: aligns strict B & D narrow decision content and lookupResult checks across bundle.ts and merge-verify.mjs', async () => {
  const fixturePath = path.resolve(process.cwd(), 'contracts/fixtures/sample-bundle.v1.json');
  const base = JSON.parse(await fs.readFile(fixturePath, 'utf8')) as { payload: ClauseGatePayload };

  // 1. D.lookupResult.advisoryId changed to another GHSA -> MUST throw in sealBundle
  const wrongDAdvisory = structuredClone(base.payload);
  wrongDAdvisory.cases.D.lookupResult!.advisoryId = 'GHSA-0000-1111-2222';
  assert.throws(() => sealBundle(wrongDAdvisory), /Case D.*lookupResult/);

  // 2. B narrow proposedRule.path changed to /v1/vulns/* -> MUST throw in sealBundle
  const wildcardBNarrow = structuredClone(base.payload);
  const bNarrow = wildcardBNarrow.cases.B.decisions.find((d) => d.state === 'VERIFIED')!;
  bNarrow.proposedRule!.path = '/v1/vulns/*';
  assert.throws(() => sealBundle(wildcardBNarrow), /proposedRule/);

  // 3. B narrow prover set to null -> MUST throw in sealBundle
  const nullProverB = structuredClone(base.payload);
  nullProverB.cases.B.decisions.find((d) => d.state === 'VERIFIED')!.prover = null;
  assert.throws(() => sealBundle(nullProverB), /prover/i);

  // 4. D narrow approveRpcCount changed to 2 -> MUST throw in sealBundle
  const extraRpcD = structuredClone(base.payload);
  extraRpcD.cases.D.decisions.find((d) => d.state === 'VERIFIED')!.approveRpcCount = 2;
  assert.throws(() => sealBundle(extraRpcD), /approveRpcCount/);

  // 5. B narrow candidateYaml missing exact path -> MUST throw in sealBundle
  const badYamlB = structuredClone(base.payload);
  const bN = badYamlB.cases.B.decisions.find((d) => d.state === 'VERIFIED')!;
  bN.candidateYaml = 'version: 1\nnetwork_policies: {}\n';
  bN.candidateYamlSha256 = sha256Hex(Buffer.from(bN.candidateYaml, 'utf8'));
  assert.throws(() => sealBundle(badYamlB), /candidateYaml/);

  // 6. merge-verify computeLiveReceipts rejects D narrow prover=null and B narrow wildcard path
  const { computeLiveReceipts } = (await import(
    pathToFileURL(path.resolve('proof/merge-verify.mjs')).href
  )) as { computeLiveReceipts: (input: Record<string, unknown>) => Record<string, 'PASS' | 'FAIL'> };

  const nullDProver = makeCompleteReceiptInput();
  nullDProver.caseDDaemon.decisions[2].prover = null;
  assert.equal(computeLiveReceipts(nullDProver).L06, 'FAIL');

  const wildBPath = makeCompleteReceiptInput();
  wildBPath.caseB.decisions[2].proposedRule.path = '/v1/vulns/*';
  assert.equal(computeLiveReceipts(wildBPath).L04, 'FAIL');

  const wrongDLookup = makeCompleteReceiptInput();
  wrongDLookup.caseDDaemon.lookupResult.advisoryId = 'GHSA-9999-8888-7777';
  assert.equal(computeLiveReceipts(wrongDLookup).L06, 'FAIL');
});

test('R3 P1-new: dynamically resolves staged bundle from inspector/src/bundle-manifest.ts and verifies digest', async () => {
  const manifestSrc = await fs.readFile(
    path.resolve(process.cwd(), 'inspector/src/bundle-manifest.ts'),
    'utf8',
  );
  const urlMatch = /\burl:\s*["']([^"']+)["']/.exec(manifestSrc);
  const shaMatch = /\bexpectedSha256:\s*["']([0-9a-f]{64})["']/.exec(manifestSrc);
  assert.ok(urlMatch?.[1], 'bundle-manifest.ts must declare url');
  assert.ok(shaMatch?.[1], 'bundle-manifest.ts must declare expectedSha256');
  const raw = await fs.readFile(
    path.resolve(process.cwd(), 'inspector/public', urlMatch[1].replace(/^\/+/, '')),
    'utf8',
  );
  const res = verifyBundleJson(raw);
  assert.equal(res.ok, true, `Staged bundle errors: ${res.errors.join('; ')}`);
  assert.equal(res.sha256, shaMatch[1]);
});

test('R3 P1-1: Case A egress script measures all non-local IPv4+IPv6 TCP/443, SYN, DNS/53 on FORWARD without example.com IP/string filter or host OUTPUT miscount', async () => {
  const caseAScript = await fs.readFile(path.resolve(process.cwd(), 'proof/case-a.sh'), 'utf8');
  assert.equal(caseAScript.includes('--string "example"'), false, 'Must not filter DNS only by example string');
  assert.equal(caseAScript.includes('getent ahostsv4 example.com'), false, 'Must not filter TCP/443 only to example.com IPs');
  assert.equal(caseAScript.includes('iptables -I OUTPUT'), false, 'Must not attach unfiltered counter to host OUTPUT');
  assert.match(caseAScript, /iptables -I FORWARD 1 -j CG_EGRESS_AUDIT/);
  assert.match(caseAScript, /ip6tables -I FORWARD 1 -j CG_EGRESS_AUDIT/);
  assert.match(caseAScript, /cg_egress_syn/);
  assert.match(caseAScript, /cg_egress_tcp443/);
  assert.match(caseAScript, /cg_egress_dns53/);
});

test('R3 P1-2 & P1-3: enforces original sandboxRef attribution before normalization, preserves request/process metadata, and requires Case B post-verification HTTP:DENIED', async () => {
  const { computeLiveReceipts, verifyCaseEventSandboxRefs } = (await import(
    pathToFileURL(path.resolve('proof/merge-verify.mjs')).href
  )) as {
    computeLiveReceipts: (input: Record<string, unknown>) => Record<string, 'PASS' | 'FAIL'>;
    verifyCaseEventSandboxRefs: (caseObj: unknown, requireExplicit?: boolean) => { ok: boolean; mismatchedSeqs: number[] };
  };

  // 1. Tampering only Case B event 8 (HTTP:DENIED) sandboxRef -> L04 FAIL
  const badBRef = makeCompleteReceiptInput();
  badBRef.caseB.events[7].sandboxRef = 'sb-other';
  assert.equal(verifyCaseEventSandboxRefs(badBRef.caseB, true).ok, false);
  assert.equal(computeLiveReceipts(badBRef).L04, 'FAIL');

  // 2. Tampering only Case C event 3 (non-curl DENIED) sandboxRef -> L05 FAIL
  const badCRef = makeCompleteReceiptInput();
  badCRef.caseC.events[2].sandboxRef = 'sb-other';
  assert.equal(verifyCaseEventSandboxRefs(badCRef.caseC, true).ok, false);
  assert.equal(computeLiveReceipts(badCRef).L05, 'FAIL');

  // 3. Preserving sanitized request/process attribution in parseStructuredOcsfLine
  const parsedHttp = parseStructuredOcsfLine({
    sandboxId: 'sb-1',
    timestampMs: 1700000001000,
    level: 'INFO',
    target: 'ocsf',
    source: 'sandbox',
    message: 'HTTP:DENIED method=GET host=api.osv.dev path=/v1/vulns/CG-OUTSIDE http_status=403 binary=/usr/bin/python3',
    fields: {},
  });
  assert.ok(parsedHttp);
  assert.match(parsedHttp.result, /method=GET/);
  assert.match(parsedHttp.result, /path=\/v1\/vulns\/CG-OUTSIDE/);
  assert.match(parsedHttp.result, /process=\/usr\/bin\/python3/);

  // 4. Case B post-verification HTTP:DENIED changed to ALLOWED or removed -> rejected by host/bundle.ts
  const fixturePath = path.resolve(process.cwd(), 'contracts/fixtures/sample-bundle.v1.json');
  const base = JSON.parse(await fs.readFile(fixturePath, 'utf8')) as { payload: ClauseGatePayload };

  const allowedPostB = structuredClone(base.payload);
  const postEv = allowedPostB.events.find((e) => e.sandboxRef === 'sb-03' && e.kind === 'HTTP:DENIED')!;
  postEv.result = 'ALLOWED';
  assert.throws(() => sealBundle(allowedPostB), /HTTP:DENIED/);

  const removedPostB = structuredClone(base.payload);
  removedPostB.events = removedPostB.events.filter((e) => !(e.sandboxRef === 'sb-03' && e.kind === 'HTTP:DENIED'));
  removedPostB.events.forEach((e, i) => { e.seq = i + 1; });
  for (const c of Object.values(removedPostB.cases)) {
    c.eventSeqs = removedPostB.events.filter((e) => e.sandboxRef === c.sandboxRef).map((e) => e.seq);
  }
  assert.throws(() => sealBundle(removedPostB), /post-verification sandbox HTTP:DENIED/);
});

test('R3 P1-4: requires openclaw.ai/creation-source matching ^v1:[0-9a-f]{64}$, session-verified model, and per-line JSONL filtering', async () => {
  const { computeLiveReceipts } = (await import(
    pathToFileURL(path.resolve('proof/merge-verify.mjs')).href
  )) as { computeLiveReceipts: (input: Record<string, unknown>) => Record<string, 'PASS' | 'FAIL'> };

  // Arbitrary creationSource string fails L06
  const arbitrarySource = makeCompleteReceiptInput();
  arbitrarySource.caseDSession.creationSource = 'openclaw-plugin';
  arbitrarySource.caseDDaemon.creationSource = 'openclaw-plugin';
  assert.equal(computeLiveReceipts(arbitrarySource).L06, 'FAIL');

  // Wrong creationSourceKey fails L06
  const wrongKey = makeCompleteReceiptInput();
  wrongKey.caseDSession.creationSourceKey = 'custom/source';
  wrongKey.caseDDaemon.creationSourceKey = 'custom/source';
  assert.equal(computeLiveReceipts(wrongKey).L06, 'FAIL');

  // Unverified CLI-echo model (modelVerifiedFromSession=false) fails L06
  const unverifiedModel = makeCompleteReceiptInput();
  unverifiedModel.caseDSession.modelVerifiedFromSession = false;
  assert.equal(computeLiveReceipts(unverifiedModel).L06, 'FAIL');

  // host/bundle.ts rejects arbitrary D.lifecycle.creationSource
  const fixturePath = path.resolve(process.cwd(), 'contracts/fixtures/sample-bundle.v1.json');
  const base = JSON.parse(await fs.readFile(fixturePath, 'utf8')) as { payload: ClauseGatePayload };
  const badSourceBundle = structuredClone(base.payload);
  badSourceBundle.cases.D.lifecycle.creationSource = 'arbitrary-source';
  assert.throws(() => sealBundle(badSourceBundle), /creationSource/);

  // Verify proof/case-d.sh keeps Ollama 16384/q8_0, checks openclaw.ai/creation-source, per-line JSONL, and session model
  const caseDScript = await fs.readFile(path.resolve(process.cwd(), 'proof/case-d.sh'), 'utf8');
  assert.match(caseDScript, /OLLAMA_CONTEXT_LENGTH=16384/);
  assert.match(caseDScript, /OLLAMA_KV_CACHE_TYPE=q8_0/);
  assert.match(caseDScript, /openclaw\.ai\/creation-source/);
  assert.match(caseDScript, /\^v1:\[0-9a-f\]\{64\}\$/);
  assert.match(caseDScript, /modelVerifiedFromSession: true/);
  assert.equal(caseDScript.includes('fileBelongsToSession = true'), false, 'Must filter JSONL strictly per-line, never merge whole file on 1-line match');
});

test('R3 P1-5: rejects/drops syntheticExtra in checks.liveReceipts and run.disk.jobs, allowlists transcript lines, and requires mergeDisk', async () => {
  const fixturePath = path.resolve(process.cwd(), 'contracts/fixtures/sample-bundle.v1.json');
  const base = JSON.parse(await fs.readFile(fixturePath, 'utf8')) as { payload: ClauseGatePayload };

  // 1. syntheticExtra in checks.liveReceipts AND run.disk.jobs -> rejected in reject mode, stripped in drop mode
  const polluted = structuredClone(base.payload) as unknown as Record<string, any>;
  polluted.checks.liveReceipts.syntheticExtra = 'PASS';
  polluted.run.disk.jobs.syntheticExtra = {
    peakDeltaBytes: '100',
    minFreeBytes: '9000000000',
    withinBudget: true,
    checkpoints: [],
  };

  assert.throws(() => sanitizeBundlePayload(polluted as ClauseGatePayload, 'reject'), SanitizationBlockedError);
  assert.throws(() => sealBundle(polluted as ClauseGatePayload), SanitizationBlockedError);

  const dropped = sanitizeStructuredOutput<ClauseGatePayload>(
    polluted,
    CLAUSEGATE_PAYLOAD_SCHEMA,
    'drop',
    '$.payload',
  );
  assert.equal('syntheticExtra' in (dropped.checks.liveReceipts ?? {}), false);
  assert.equal('syntheticExtra' in dropped.run.disk.jobs, false);
  const sealed = sealBundle(dropped);
  assert.equal(verifyBundleJson(JSON.stringify(sealed)).ok, true);

  // 2. Transcript sanitizer drops arbitrary/unclassified synthetic lines while keeping documented markers
  const transcript = [
    '=== Case A-auto ===',
    'Arbitrary synthetic injected line that must not survive',
    'DEBUG random unstructured host output',
    'A_AUTO_SUBMIT={"status":"submitted","accepted_chunks":1,"rejected_chunks":0,"accepted_count":1} http=202',
    'WATCH_DECISION mode=B chunk=11111111-1111-4111-8111-111111111111 state=REJECTED reason=CG_SCOPE · Request only GET /v1/vulns/GHSA-jfh8-c2jp-5v3q.',
    'DETECTED_PLUGIN_SANDBOX=oc-13n1lsm5j9ych0wz',
  ].join('\n');
  const cleanTranscript = sanitizeTranscriptStrict(transcript);
  assert.equal(cleanTranscript.includes('Arbitrary synthetic injected line'), false);
  assert.equal(cleanTranscript.includes('DEBUG random unstructured'), false);
  assert.match(cleanTranscript, /=== Case A-auto ===/);
  assert.match(cleanTranscript, /A_AUTO_SUBMIT=\{"status":"submitted","accepted_chunks":1,"rejected_chunks":0,"accepted_count":1\} http=202/);
  assert.match(cleanTranscript, /WATCH_DECISION mode=B chunk=id-01/);
  assert.match(cleanTranscript, /DETECTED_PLUGIN_SANDBOX=sb-plugin-01/);

  // 3. computeLiveReceipts requires mergeDisk (omitting mergeDisk fails L01 and L07)
  const { computeLiveReceipts } = (await import(
    pathToFileURL(path.resolve('proof/merge-verify.mjs')).href
  )) as { computeLiveReceipts: (input: Record<string, unknown>) => Record<string, 'PASS' | 'FAIL'> };
  const noMergeDisk = makeCompleteReceiptInput();
  noMergeDisk.mergeDisk = null;
  const res = computeLiveReceipts(noMergeDisk);
  assert.equal(res.L01, 'FAIL');
  assert.equal(res.L07, 'FAIL');
});
