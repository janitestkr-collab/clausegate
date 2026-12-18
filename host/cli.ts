import { execFile } from 'node:child_process';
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
const IMAGE_DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const CREATION_SOURCE_KEY = 'openclaw.ai/creation-source';
const CREATION_SOURCE_RE = /^v1:[0-9a-f]{64}$/;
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
): { key: string; value: string } | null {
  for (const source of [annotations, labels]) {
    if (Object.prototype.hasOwnProperty.call(source, CREATION_SOURCE_KEY)) {
      const val = String(source[CREATION_SOURCE_KEY] ?? '').trim();
      if (CREATION_SOURCE_RE.test(val)) {
        return { key: CREATION_SOURCE_KEY, value: val };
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

export function requireExpectedImageDigest(
  raw: string | undefined,
): { ok: true; digest: string } | { ok: false; reason: string } {
  const trimmed = (raw ?? '').trim().toLowerCase();
  if (!trimmed || !IMAGE_DIGEST_RE.test(trimmed)) {
    return {
      ok: false,
      reason: `Missing or invalid --expected-image-digest (exact ^sha256:[0-9a-f]{64}$ required before any decision)`,
    };
  }
  return { ok: true, digest: trimmed };
}

export type RuntimeCmdRunner = (
  bin: string,
  args: string[],
) => Promise<{ exitCode: number; stdout: string; stderr: string }>;

function defaultRuntimeCmdRunner(
  bin: string,
  args: string[],
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    execFile(
      bin,
      args,
      { shell: false, timeout: 10_000, maxBuffer: 4 * 1024 * 1024, encoding: 'utf8' },
      (err, stdout, stderr) => {
        if (err) {
          const code = typeof (err as NodeJS.ErrnoException).code === 'number'
            ? Number((err as NodeJS.ErrnoException).code)
            : 1;
          resolve({ exitCode: code, stdout: stdout ?? '', stderr: stderr || err.message });
          return;
        }
        resolve({ exitCode: 0, stdout: stdout ?? '', stderr: stderr ?? '' });
      },
    );
  });
}

function extractImmutableSha256(raw: string | null | undefined): string | null {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim().toLowerCase();
  if (IMAGE_DIGEST_RE.test(trimmed)) return trimmed;
  const atMatch = /@(sha256:[0-9a-f]{64})$/.exec(trimmed);
  if (atMatch) return atMatch[1];
  const prefMatch = /(?:^|\/)(sha256:[0-9a-f]{64})$/.exec(trimmed);
  if (prefMatch) return prefMatch[1];
  return null;
}

const SANDBOX_ID_LABEL_KEY_RE = /(?:^|[./_-])sandbox[_-]?id$/i;
const SANDBOX_NAME_LABEL_KEY_RE = /^(?:io\.kubernetes\.pod\.name|pod\.name)$|(?:^|[./_-])sandbox(?:[_-]?name)?$/i;
const ROLE_LABEL_KEY_RE = /(?:^|[./_-])(?:isolation[_-])?role$/i;

interface RuntimeContainerCandidate {
  id: string;
  name: string;
  subContainerName?: string;
  labels: Record<string, string>;
}

interface AttributionResult<T extends RuntimeContainerCandidate> {
  matched: T[];
  tier: 'tier1-id' | 'tier2-name' | 'none';
  tier1Count: number;
  tier2Count: number;
  excludedSupervisors: number;
  totalRunning: number;
  labelKeys: string[];
}

function normalizeStringLabels(raw: Record<string, unknown> | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!raw || typeof raw !== 'object') return out;
  for (const [k, v] of Object.entries(raw)) {
    if (typeof v === 'string') {
      out[k] = v.trim();
    }
  }
  return out;
}

function isSandboxIdLabelKey(key: string): boolean {
  return SANDBOX_ID_LABEL_KEY_RE.test(key);
}

function isSandboxNameLabelKey(key: string): boolean {
  return !isSandboxIdLabelKey(key) && SANDBOX_NAME_LABEL_KEY_RE.test(key);
}

function isRoleLabelKey(key: string): boolean {
  return ROLE_LABEL_KEY_RE.test(key);
}

function getRoleValues(labels: Record<string, string>): string[] {
  const roles: string[] = [];
  for (const [k, v] of Object.entries(labels)) {
    if (isRoleLabelKey(k) && v.length > 0) {
      roles.push(v.toLowerCase());
    }
  }
  return roles;
}

function isSupervisorCompanion(
  candidate: RuntimeContainerCandidate,
  sandboxName: string,
  sandboxId: string,
): boolean {
  const roles = getRoleValues(candidate.labels);
  if (roles.some((r) => r === 'supervisor')) {
    return true;
  }
  const sub = (candidate.subContainerName ?? '').trim().toLowerCase();
  if (sub === 'supervisor') {
    return true;
  }
  const normName = candidate.name.replace(/^\/+/, '').trim();
  if (
    normName.toLowerCase() === 'supervisor' &&
    normName !== sandboxName &&
    normName !== sandboxId
  ) {
    return true;
  }
  return false;
}

function getSandboxIdLabelValues(labels: Record<string, string>): string[] {
  const vals: string[] = [];
  for (const [k, v] of Object.entries(labels)) {
    if (isSandboxIdLabelKey(k) && v.length > 0) {
      vals.push(v);
    }
  }
  return vals;
}

function hasContradictingSandboxIdLabel(
  labels: Record<string, string>,
  sandboxId: string,
): boolean {
  if (!sandboxId) return false;
  const idVals = getSandboxIdLabelValues(labels);
  return idVals.some((v) => v !== sandboxId);
}

function matchesTier1SandboxId(
  candidate: RuntimeContainerCandidate,
  sandboxId: string,
): boolean {
  if (!sandboxId) return false;
  if (hasContradictingSandboxIdLabel(candidate.labels, sandboxId)) {
    return false;
  }
  const normName = candidate.name.replace(/^\/+/, '').trim();
  if (candidate.id === sandboxId || normName === sandboxId) {
    return true;
  }
  const idVals = getSandboxIdLabelValues(candidate.labels);
  return idVals.some((v) => v === sandboxId);
}

function matchesExactSandboxNameToken(value: string, sandboxName: string): boolean {
  return (
    value === sandboxName ||
    value === `openshell-sandbox-${sandboxName}` ||
    value === `openshell-${sandboxName}`
  );
}

function matchesTier2SandboxName(
  candidate: RuntimeContainerCandidate,
  sandboxName: string,
  sandboxId: string,
): boolean {
  if (!sandboxName) return false;
  if (hasContradictingSandboxIdLabel(candidate.labels, sandboxId)) {
    return false;
  }
  const normName = candidate.name.replace(/^\/+/, '').trim();
  if (matchesExactSandboxNameToken(normName, sandboxName)) {
    return true;
  }
  for (const [k, v] of Object.entries(candidate.labels)) {
    if (isSandboxNameLabelKey(k) && matchesExactSandboxNameToken(v, sandboxName)) {
      return true;
    }
  }
  return false;
}

function preferSandboxRole<T extends RuntimeContainerCandidate>(candidates: T[]): T[] {
  if (candidates.length <= 1) return candidates;
  const anyHasRoleLabel = candidates.some((c) => getRoleValues(c.labels).length > 0);
  if (!anyHasRoleLabel) return candidates;
  const sandboxRoleOnly = candidates.filter((c) =>
    getRoleValues(c.labels).includes('sandbox'),
  );
  return sandboxRoleOnly.length > 0 ? sandboxRoleOnly : candidates;
}

function attributeSandboxContainers<T extends RuntimeContainerCandidate>(
  candidates: T[],
  rawSandboxName: string,
  rawSandboxId: string,
): AttributionResult<T> {
  const sandboxName = rawSandboxName.trim();
  const sandboxId = rawSandboxId.trim();
  const labelKeySet = new Set<string>();
  let excludedSupervisors = 0;
  const eligible: T[] = [];

  for (const c of candidates) {
    for (const k of Object.keys(c.labels)) {
      labelKeySet.add(k);
    }
    if (isSupervisorCompanion(c, sandboxName, sandboxId)) {
      excludedSupervisors += 1;
      continue;
    }
    eligible.push(c);
  }

  const labelKeys = [...labelKeySet].sort();

  // Tier 1: exact sandboxId match only
  const tier1Raw = sandboxId
    ? eligible.filter((c) => matchesTier1SandboxId(c, sandboxId))
    : [];
  const tier1 = preferSandboxRole(tier1Raw);
  if (tier1.length > 0) {
    return {
      matched: tier1,
      tier: 'tier1-id',
      tier1Count: tier1.length,
      tier2Count: 0,
      excludedSupervisors,
      totalRunning: candidates.length,
      labelKeys,
    };
  }

  // Tier 2: only if Tier 1 found 0 matches, exact sandboxName match with no contradicting sandbox-id label
  const tier2Raw = sandboxName
    ? eligible.filter((c) => matchesTier2SandboxName(c, sandboxName, sandboxId))
    : [];
  const tier2 = preferSandboxRole(tier2Raw);
  return {
    matched: tier2,
    tier: tier2.length > 0 ? 'tier2-name' : 'none',
    tier1Count: 0,
    tier2Count: tier2.length,
    excludedSupervisors,
    totalRunning: candidates.length,
    labelKeys,
  };
}

function scrubUuidsFromDiag(text: string): string {
  return text
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, '<redacted-id>')
    .replace(/\boc-[a-z0-9]{8,}\b/g, '<sandbox-ref>');
}

function formatAttributionDiag(
  runtimeName: string,
  attr: AttributionResult<RuntimeContainerCandidate>,
): string {
  const safeKeys = attr.labelKeys
    .map((k) => scrubUuidsFromDiag(k))
    .slice(0, 24)
    .join(',');
  return `${runtimeName}(running=${attr.totalRunning},excludedSupervisors=${attr.excludedSupervisors},tier1=${attr.tier1Count},tier2=${attr.tier2Count},labelKeys=[${safeKeys}])`;
}

async function resolveCrictlImageDigests(
  runCmd: RuntimeCmdRunner,
  prefixBin: string,
  prefixArgs: string[],
  imageRef: string,
): Promise<string[]> {
  const digests = new Set<string>();
  const direct = extractImmutableSha256(imageRef);
  if (direct) digests.add(direct);
  if (!imageRef) return [...digests];
  const insp = await runCmd(prefixBin, [...prefixArgs, 'inspecti', '-o', 'json', imageRef]);
  if (insp.exitCode === 0 && insp.stdout.trim()) {
    try {
      const parsed = JSON.parse(insp.stdout) as {
        status?: { id?: string; repoDigests?: string[] };
      };
      const idDigest = extractImmutableSha256(parsed.status?.id);
      if (idDigest) digests.add(idDigest);
      for (const rd of parsed.status?.repoDigests ?? []) {
        const d = extractImmutableSha256(rd);
        if (d) digests.add(d);
      }
    } catch {
      // ignore malformed inspecti output
    }
  }
  return [...digests];
}

/**
 * P0-1: Verifies that the actual running sandbox container's immutable image ID/digest
 * (Docker or OpenShell k3s/containerd runtime — never tag-only) equals expectedDigest.
 * Uses exact two-tier attribution (Tier 1 sandboxId -> Tier 2 sandboxName), excludes
 * supervisor companions, requires exact match count === 1, and emits sanitized diagnostics
 * (counts + label keys, zero UUIDs) on failure.
 */
export async function verifySandboxRuntimeImageDigest(
  sandboxName: string,
  sandboxId: string,
  expectedDigest: string,
  runCmd: RuntimeCmdRunner = defaultRuntimeCmdRunner,
): Promise<{ ok: boolean; runtime: string | null; observedDigest: string | null; reason: string }> {
  const expectedCheck = requireExpectedImageDigest(expectedDigest);
  if (!expectedCheck.ok) {
    return { ok: false, runtime: null, observedDigest: null, reason: expectedCheck.reason };
  }
  const expected = expectedCheck.digest;
  const diagEntries: string[] = [];

  // 1. Host Docker daemon inspection
  const dockerPs = await runCmd('docker', ['ps', '-q']);
  if (dockerPs.exitCode === 0 && dockerPs.stdout.trim()) {
    const ids = dockerPs.stdout.trim().split(/\s+/).filter(Boolean);
    if (ids.length > 0) {
      const insp = await runCmd('docker', ['inspect', ...ids]);
      if (insp.exitCode === 0 && insp.stdout.trim()) {
        try {
          const containers = JSON.parse(insp.stdout) as Array<{
            Id?: string;
            Name?: string;
            Image?: string;
            State?: { Running?: boolean };
            Config?: { Labels?: Record<string, unknown> };
          }>;
          const clusterContainers: string[] = [];
          const dockerRunning: Array<RuntimeContainerCandidate & { image: string }> = [];

          for (const c of containers) {
            if (!c?.State?.Running) continue;
            const cName = String(c.Name ?? '').replace(/^\/+/, '');
            if (/openshell|k3s/i.test(cName)) {
              clusterContainers.push(cName);
            }
            dockerRunning.push({
              id: String(c.Id ?? '').trim(),
              name: cName,
              labels: normalizeStringLabels(c.Config?.Labels),
              image: String(c.Image ?? ''),
            });
          }

          const dockerAttr = attributeSandboxContainers(dockerRunning, sandboxName, sandboxId);
          diagEntries.push(formatAttributionDiag('docker', dockerAttr));

          if (dockerAttr.matched.length >= 2) {
            return {
              ok: false,
              runtime: null,
              observedDigest: null,
              reason: scrubUuidsFromDiag(
                `Ambiguous sandbox container attribution in docker (${dockerAttr.tier} matched ${dockerAttr.matched.length} containers; exact count === 1 required). Diagnostics: ${diagEntries.join('; ')}`,
              ),
            };
          }
          if (dockerAttr.matched.length === 1) {
            const target = dockerAttr.matched[0];
            const actual = extractImmutableSha256(target.image);
            if (actual === expected) {
              return { ok: true, runtime: 'docker', observedDigest: actual, reason: 'ok' };
            }
            return {
              ok: false,
              runtime: null,
              observedDigest: actual ?? (target.image || 'missing'),
              reason: scrubUuidsFromDiag(
                `Running sandbox immutable image ID mismatch in docker (${dockerAttr.tier}; expected ${expected}, observed ${actual ?? (target.image || 'missing')}). Diagnostics: ${diagEntries.join('; ')}`,
              ),
            };
          }

          // 2. OpenShell k3s/containerd inside cluster Docker container(s)
          for (const clusterCtr of clusterContainers) {
            const criPs = await runCmd('docker', ['exec', clusterCtr, 'crictl', 'ps', '-o', 'json']);
            if (criPs.exitCode === 0 && criPs.stdout.trim()) {
              try {
                const parsed = JSON.parse(criPs.stdout) as {
                  containers?: Array<{
                    id?: string;
                    state?: string;
                    metadata?: { name?: string };
                    labels?: Record<string, unknown>;
                    imageRef?: string;
                    image?: { image?: string };
                  }>;
                };
                const criRunning: Array<RuntimeContainerCandidate & { imageRef: string }> = [];
                for (const ctr of parsed.containers ?? []) {
                  if (ctr.state && ctr.state !== 'CONTAINER_RUNNING') continue;
                  criRunning.push({
                    id: String(ctr.id ?? '').trim(),
                    name: String(ctr.metadata?.name ?? '').trim(),
                    labels: normalizeStringLabels(ctr.labels),
                    imageRef: String(ctr.imageRef || ctr.image?.image || ''),
                  });
                }
                const criAttr = attributeSandboxContainers(criRunning, sandboxName, sandboxId);
                diagEntries.push(formatAttributionDiag(`k3s-crictl`, criAttr));

                if (criAttr.matched.length >= 2) {
                  return {
                    ok: false,
                    runtime: null,
                    observedDigest: null,
                    reason: scrubUuidsFromDiag(
                      `Ambiguous sandbox container attribution in k3s-crictl (${criAttr.tier} matched ${criAttr.matched.length} containers; exact count === 1 required). Diagnostics: ${diagEntries.join('; ')}`,
                    ),
                  };
                }
                if (criAttr.matched.length === 1) {
                  const target = criAttr.matched[0];
                  const refDigests = await resolveCrictlImageDigests(
                    runCmd,
                    'docker',
                    ['exec', clusterCtr, 'crictl'],
                    target.imageRef,
                  );
                  if (refDigests.includes(expected)) {
                    return {
                      ok: true,
                      runtime: `openshell-k3s-containerd(${clusterCtr})`,
                      observedDigest: expected,
                      reason: 'ok',
                    };
                  }
                  const obs = refDigests.length > 0 ? refDigests.join('|') : `unpinned(${target.imageRef})`;
                  return {
                    ok: false,
                    runtime: null,
                    observedDigest: obs,
                    reason: scrubUuidsFromDiag(
                      `Running sandbox immutable image ID mismatch in k3s-crictl (${criAttr.tier}; expected ${expected}, observed ${obs}). Diagnostics: ${diagEntries.join('; ')}`,
                    ),
                  };
                }
              } catch {
                // ignore malformed crictl JSON
              }
            }

            const kPods = await runCmd('docker', ['exec', clusterCtr, 'kubectl', 'get', 'pods', '-A', '-o', 'json']);
            if (kPods.exitCode === 0 && kPods.stdout.trim()) {
              try {
                const podList = JSON.parse(kPods.stdout) as {
                  items?: Array<{
                    metadata?: { uid?: string; name?: string; labels?: Record<string, unknown> };
                    status?: {
                      phase?: string;
                      containerStatuses?: Array<{
                        name?: string;
                        containerID?: string;
                        imageID?: string;
                        state?: { running?: unknown };
                      }>;
                    };
                  }>;
                };
                const podCandidates: Array<
                  RuntimeContainerCandidate & {
                    containerStatuses: Array<{
                      name?: string;
                      containerID?: string;
                      imageID?: string;
                      state?: { running?: unknown };
                    }>;
                  }
                > = [];
                for (const pod of podList.items ?? []) {
                  const runningStatuses = (pod.status?.containerStatuses ?? []).filter((cs) =>
                    Boolean(cs.state?.running),
                  );
                  if (runningStatuses.length === 0) continue;
                  podCandidates.push({
                    id: String(pod.metadata?.uid ?? '').trim(),
                    name: String(pod.metadata?.name ?? '').trim(),
                    labels: normalizeStringLabels(pod.metadata?.labels),
                    containerStatuses: runningStatuses,
                  });
                }
                const podAttr = attributeSandboxContainers(podCandidates, sandboxName, sandboxId);
                diagEntries.push(formatAttributionDiag('k3s-kubectl', podAttr));

                if (podAttr.matched.length >= 2) {
                  return {
                    ok: false,
                    runtime: null,
                    observedDigest: null,
                    reason: scrubUuidsFromDiag(
                      `Ambiguous sandbox pod attribution in k3s-kubectl (${podAttr.tier} matched ${podAttr.matched.length} pods; exact count === 1 required). Diagnostics: ${diagEntries.join('; ')}`,
                    ),
                  };
                }
                if (podAttr.matched.length === 1) {
                  const pod = podAttr.matched[0];
                  const nonSupervisorStatuses = pod.containerStatuses.filter(
                    (cs) => String(cs.name ?? '').trim().toLowerCase() !== 'supervisor',
                  );
                  const sandboxNamedStatuses = nonSupervisorStatuses.filter(
                    (cs) => String(cs.name ?? '').trim().toLowerCase() === 'sandbox',
                  );
                  const chosenStatuses =
                    sandboxNamedStatuses.length > 0 ? sandboxNamedStatuses : nonSupervisorStatuses;
                  if (chosenStatuses.length !== 1) {
                    return {
                      ok: false,
                      runtime: null,
                      observedDigest: null,
                      reason: scrubUuidsFromDiag(
                        `Ambiguous or missing running sandbox container in k3s-kubectl pod (runningNonSupervisor=${nonSupervisorStatuses.length}, sandboxNamed=${sandboxNamedStatuses.length}; exact count === 1 required). Diagnostics: ${diagEntries.join('; ')}`,
                      ),
                    };
                  }
                  const cs = chosenStatuses[0];
                  const imgDigest = extractImmutableSha256(cs.imageID);
                  if (imgDigest === expected) {
                    return {
                      ok: true,
                      runtime: `openshell-k3s-pod(${clusterCtr})`,
                      observedDigest: imgDigest,
                      reason: 'ok',
                    };
                  }
                  if (cs.imageID) {
                    const resolved = await resolveCrictlImageDigests(
                      runCmd,
                      'docker',
                      ['exec', clusterCtr, 'crictl'],
                      cs.imageID,
                    );
                    if (resolved.includes(expected)) {
                      return {
                        ok: true,
                        runtime: `openshell-k3s-pod(${clusterCtr})`,
                        observedDigest: expected,
                        reason: 'ok',
                      };
                    }
                  }
                  const obs = imgDigest ?? String(cs.imageID ?? 'missing');
                  return {
                    ok: false,
                    runtime: null,
                    observedDigest: obs,
                    reason: scrubUuidsFromDiag(
                      `Running sandbox immutable image ID mismatch in k3s-kubectl (${podAttr.tier}; expected ${expected}, observed ${obs}). Diagnostics: ${diagEntries.join('; ')}`,
                    ),
                  };
                }
              } catch {
                // ignore malformed kubectl JSON
              }
            }
          }
        } catch {
          // ignore malformed docker inspect JSON
        }
      }
    }
  }

  // 3. Host-level k3s/containerd crictl inspection
  for (const [bin, prefix] of [
    ['crictl', [] as string[]],
    ['k3s', ['crictl']],
  ] as const) {
    const criPs = await runCmd(bin, [...prefix, 'ps', '-o', 'json']);
    if (criPs.exitCode === 0 && criPs.stdout.trim()) {
      try {
        const parsed = JSON.parse(criPs.stdout) as {
          containers?: Array<{
            id?: string;
            state?: string;
            metadata?: { name?: string };
            labels?: Record<string, unknown>;
            imageRef?: string;
            image?: { image?: string };
          }>;
        };
        const hostCriRunning: Array<RuntimeContainerCandidate & { imageRef: string }> = [];
        for (const ctr of parsed.containers ?? []) {
          if (ctr.state && ctr.state !== 'CONTAINER_RUNNING') continue;
          hostCriRunning.push({
            id: String(ctr.id ?? '').trim(),
            name: String(ctr.metadata?.name ?? '').trim(),
            labels: normalizeStringLabels(ctr.labels),
            imageRef: String(ctr.imageRef || ctr.image?.image || ''),
          });
        }
        const hostCriAttr = attributeSandboxContainers(hostCriRunning, sandboxName, sandboxId);
        diagEntries.push(formatAttributionDiag(`host-crictl(${bin})`, hostCriAttr));

        if (hostCriAttr.matched.length >= 2) {
          return {
            ok: false,
            runtime: null,
            observedDigest: null,
            reason: scrubUuidsFromDiag(
              `Ambiguous sandbox container attribution in host-crictl(${bin}) (${hostCriAttr.tier} matched ${hostCriAttr.matched.length} containers; exact count === 1 required). Diagnostics: ${diagEntries.join('; ')}`,
            ),
          };
        }
        if (hostCriAttr.matched.length === 1) {
          const target = hostCriAttr.matched[0];
          const refDigests = await resolveCrictlImageDigests(
            runCmd,
            bin,
            [...prefix],
            target.imageRef,
          );
          if (refDigests.includes(expected)) {
            return {
              ok: true,
              runtime: `host-containerd(${bin})`,
              observedDigest: expected,
              reason: 'ok',
            };
          }
          const obs = refDigests.length > 0 ? refDigests.join('|') : (target.imageRef || 'missing');
          return {
            ok: false,
            runtime: null,
            observedDigest: obs,
            reason: scrubUuidsFromDiag(
              `Running sandbox immutable image ID mismatch in host-crictl(${bin}) (${hostCriAttr.tier}; expected ${expected}, observed ${obs}). Diagnostics: ${diagEntries.join('; ')}`,
            ),
          };
        }
      } catch {
        // ignore
      }
    }
  }

  return {
    ok: false,
    runtime: null,
    observedDigest: null,
    reason: scrubUuidsFromDiag(
      `Could not uniquely attribute running sandbox container (exact count === 1 required) against ${expected}. Diagnostics: ${diagEntries.length > 0 ? diagEntries.join('; ') : 'no-running-containers-inspected'}`,
    ),
  };
}

async function cmdVerifySandboxImage(flags: Record<string, string>): Promise<number> {
  const sandboxName = flags.sandbox;
  const gateway = flags.gateway ?? 'https://127.0.0.1:17670';
  const mtlsDir = flags['mtls-dir'] ?? '';
  const workspace = flags.workspace ?? 'default';
  const imgCheck = requireExpectedImageDigest(flags['expected-image-digest']);
  if (!sandboxName) {
    console.error('FATAL (P0-1): Missing --sandbox');
    return 2;
  }
  if (!imgCheck.ok) {
    console.error(`FATAL (P0-1): ${imgCheck.reason}`);
    return 2;
  }
  let sandboxId = '';
  if (mtlsDir) {
    try {
      const adapter = await LiveOpenShellAdapter.connectMtls({ gateway, mtlsDir });
      const list = await adapter.listSandboxes(workspace);
      const hit = list.find((s) => s.name === sandboxName);
      if (hit?.id) sandboxId = hit.id;
    } catch {
      // Proceed with runtime lookup by sandboxName even if mTLS metadata lookup is unavailable
    }
  }
  const res = await verifySandboxRuntimeImageDigest(sandboxName, sandboxId, imgCheck.digest);
  if (!res.ok) {
    console.error(`FAIL (P0-1): ${res.reason}`);
    return 1;
  }
  console.log(
    `SANDBOX_IMAGE_VERIFIED sandbox=${sandboxName} digest=${res.observedDigest} runtime=${res.runtime}`,
  );
  return 0;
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
  const imageDigestCheck = requireExpectedImageDigest(flags['expected-image-digest']);
  const waitForMarkerPath = flags['wait-for-marker'] ?? '';

  if (!mtlsDir || !boundaryPath || !basePath || !sandboxName || !outPath) {
    console.error(
      'Usage: watch-daemon --mtls-dir <dir> --base <yaml> --boundary <yaml> --sandbox <name> --mode <A-auto|A-gated|B|C|D> --expected-curl-sha256 <64-hex> --expected-image-digest <sha256:64-hex> --out <json>',
    );
    return 2;
  }
  if (!curlShaCheck.ok) {
    console.error(`FATAL (P0-1): ${curlShaCheck.reason}`);
    return 2;
  }
  if (!imageDigestCheck.ok) {
    console.error(`FATAL (P0-1): ${imageDigestCheck.reason}`);
    return 2;
  }
  const expectedCurlSha256 = curlShaCheck.sha256;
  const expectedImageDigest = imageDigestCheck.digest;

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
  const creationSourceInfo = sandboxMeta
    ? extractCreationSourceFromMetadata(sandboxMeta.annotations, sandboxMeta.labels)
    : null;
  const creationSource = creationSourceInfo?.value ?? null;
  const creationSourceKey = creationSourceInfo?.key ?? null;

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
  let imageDigestVerified: boolean | null = null;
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

    // P0-1: Verify running sandbox's immutable container image ID/digest matches expectedImageDigest BEFORE any decision
    const imgCheck = await verifySandboxRuntimeImageDigest(
      sandboxName,
      sandbox.id,
      expectedImageDigest,
    );
    if (!imgCheck.ok) {
      console.error(`Live sandbox image digest verification failed: ${imgCheck.reason}`);
      return 1;
    }
    imageDigestVerified = true;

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
    creationSourceKey,
    curlSha256Verified,
    imageDigestVerified,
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
    case 'verify-sandbox-image':
      exitCode = await cmdVerifySandboxImage(flags);
      break;
    default:
      console.error('Commands: verify-bundle | prover-check | seal-bundle | watch-daemon | verify-sandbox-image');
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
