import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  REQUIRED_PROVER_DOMAINS,
  type ProverReport,
  type ProverResultName,
} from '../contracts/types.js';
import { parseStrictJson, sha256Hex } from './jcs.js';

export const PROVER_EXPECTED_VERSION = '0.1.12';
export const PROVER_TIMEOUT_MS = 15_000;
export const PROVER_MAX_STDOUT_BYTES = 256 * 1024;

const REQUIRED_PROVER_DOMAIN_SET = new Set<string>(REQUIRED_PROVER_DOMAINS);

/**
 * P1-1: Enforces exact 5 required prover coverage domains
 * (filesystem, network_l4, network_rest, process, landlock) — zero missing,
 * zero empty, zero duplicates, and zero unknown domains.
 */
export function hasExactRequiredProverDomains(domains: unknown): domains is string[] {
  if (!Array.isArray(domains) || domains.length !== REQUIRED_PROVER_DOMAINS.length) {
    return false;
  }
  const seen = new Set<string>();
  for (const d of domains) {
    if (typeof d !== 'string' || !REQUIRED_PROVER_DOMAIN_SET.has(d) || seen.has(d)) {
      return false;
    }
    seen.add(d);
  }
  return seen.size === REQUIRED_PROVER_DOMAINS.length;
}

/**
 * P1-1: Shared exit-0/1/2/3 prover report contract validator reused across
 * host/bundle.ts, proof/merge-verify.mjs, and mirrored in inspector.
 * Returns null if valid, or a descriptive error string otherwise.
 */
export function validateProverReportContract(
  prover: ProverReport | null | undefined,
  expectedExitCode?: 0 | 1 | 2 | 3,
): string | null {
  if (!prover || typeof prover !== 'object' || Array.isArray(prover)) {
    return 'prover report must be a non-null object';
  }
  if (prover.schema_version !== 1) {
    return `prover schema_version must be 1 (got ${String(prover.schema_version)})`;
  }
  if (prover.prover_version !== PROVER_EXPECTED_VERSION) {
    return `prover_version must be "${PROVER_EXPECTED_VERSION}" (got "${String(prover.prover_version)}")`;
  }
  if (prover.check !== 'boundary') {
    return `prover check must be "boundary" (got "${String(prover.check)}")`;
  }
  if (typeof prover.exit_code !== 'number' || !Number.isInteger(prover.exit_code)) {
    return `prover exit_code must be an integer (got ${String(prover.exit_code)})`;
  }
  if (expectedExitCode !== undefined && prover.exit_code !== expectedExitCode) {
    return `prover exit_code must be ${expectedExitCode} (got ${prover.exit_code})`;
  }
  if (
    typeof prover.result !== 'string' ||
    !VALID_PROVER_RESULTS.has(prover.result as ProverResultName)
  ) {
    return `invalid prover result "${String(prover.result)}"`;
  }

  const hasValidCoverage =
    prover.coverage !== null &&
    typeof prover.coverage === 'object' &&
    !Array.isArray(prover.coverage) &&
    hasExactRequiredProverDomains(prover.coverage.domains);

  if (prover.coverage !== null && !hasValidCoverage) {
    return `prover coverage.domains must be exact required 5 domains [${REQUIRED_PROVER_DOMAINS.join(', ')}] with no missing/duplicate/unknown entries`;
  }

  if (prover.exit_code === 0) {
    if (prover.result !== 'within_boundary') {
      return `exit 0 requires result="within_boundary" (got "${prover.result}")`;
    }
    if (!hasValidCoverage) {
      return `exit 0 requires exact 5 prover coverage domains [${REQUIRED_PROVER_DOMAINS.join(', ')}]`;
    }
    if (prover.counterexample !== null || prover.reason_code !== null || prover.reason !== null) {
      return 'exit 0 requires null counterexample, reason_code, and reason';
    }
    return null;
  }

  if (prover.exit_code === 1) {
    if (prover.result !== 'exceeds_boundary') {
      return `exit 1 requires result="exceeds_boundary" (got "${prover.result}")`;
    }
    if (!hasValidCoverage) {
      return `exit 1 requires exact 5 prover coverage domains [${REQUIRED_PROVER_DOMAINS.join(', ')}]`;
    }
    if (
      prover.counterexample === null ||
      typeof prover.counterexample !== 'object' ||
      Array.isArray(prover.counterexample) ||
      typeof prover.counterexample.domain !== 'string' ||
      prover.counterexample.domain.trim().length === 0
    ) {
      return 'exit 1 requires non-null structured counterexample with non-empty domain';
    }
    if (prover.reason_code !== null || prover.reason !== null) {
      return 'exit 1 requires null reason_code and reason';
    }
    return null;
  }

  if (prover.exit_code === 2) {
    if (prover.result !== 'error') {
      return `exit 2 requires result="error" (got "${prover.result}")`;
    }
    return null;
  }

  if (prover.exit_code === 3) {
    if (prover.result !== 'unsupported' && prover.result !== 'inconclusive') {
      return `exit 3 requires result="unsupported" or "inconclusive" (got "${prover.result}")`;
    }
    if (!hasValidCoverage) {
      return `exit 3 requires exact 5 prover coverage domains [${REQUIRED_PROVER_DOMAINS.join(', ')}]`;
    }
    if (prover.counterexample !== null) {
      return 'exit 3 requires null counterexample';
    }
    if (typeof prover.reason_code !== 'string' || prover.reason_code.trim().length === 0) {
      return 'exit 3 requires non-empty reason_code';
    }
    return null;
  }

  return `unexpected prover exit_code ${prover.exit_code}`;
}

const HEX64_RE = /^[0-9a-f]{64}$/;
const VALID_PROVER_RESULTS = new Set<ProverResultName>([
  'within_boundary',
  'exceeds_boundary',
  'unsupported',
  'inconclusive',
  'error',
]);
const REQUIRED_PROVER_KEYS = [
  'schema_version',
  'prover_version',
  'check',
  'result',
  'exit_code',
  'coverage',
  'counterexample',
  'reason_code',
  'reason',
] as const;

export type ProverEvaluation =
  | {
      status: 'WITHIN_BOUNDARY';
      report: ProverReport;
      candidateSha256: string;
      boundarySha256: string;
      proverBinarySha256: string | null;
    }
  | {
      status: 'EXCEEDS_BOUNDARY';
      report: ProverReport;
      candidateSha256: string;
      boundarySha256: string;
      proverBinarySha256: string | null;
    }
  | {
      status: 'UNSUPPORTED' | 'INCONCLUSIVE' | 'ERROR' | 'ABORTED';
      report: ProverReport | null;
      reason: string;
      candidateSha256: string;
      boundarySha256: string;
      proverBinarySha256: string | null;
    };

export interface RawExecResult {
  exitCode: number | null;
  signal: NodeJS.Signals | null;
  timedOut: boolean;
  stdout: string;
  stderr: string;
}

export interface ProverExecHooks {
  /** Overrides child_process.execFile for offline unit tests. */
  execProver?: (
    proverPath: string,
    args: readonly string[],
    timeoutMs: number,
    maxBufferBytes: number,
  ) => Promise<RawExecResult>;
  /** Optional hook executed right after execFile to test post-exec tampering detection (T35). */
  afterExecHook?: (candidatePath: string, boundaryPath: string) => Promise<void>;
}

export interface ProverRunner {
  checkBoundary(candidateYaml: string, boundaryPath: string): Promise<ProverEvaluation>;
  getBinarySha256?(): Promise<string | null>;
}

/**
 * Validates raw stdout + process exit code from openshell-prover against §2.2 step 4.
 */
export function parseAndValidateProverOutput(
  execRes: RawExecResult,
  candidateSha256: string,
  boundarySha256: string,
  proverBinarySha256: string | null,
): ProverEvaluation {
  if (execRes.timedOut) {
    return {
      status: 'ABORTED',
      report: null,
      reason: 'Prover timed out (>15s)',
      candidateSha256,
      boundarySha256,
      proverBinarySha256,
    };
  }
  if (execRes.signal) {
    return {
      status: 'ABORTED',
      report: null,
      reason: `Prover terminated by signal ${execRes.signal}`,
      candidateSha256,
      boundarySha256,
      proverBinarySha256,
    };
  }
  if (execRes.exitCode === 130) {
    return {
      status: 'ABORTED',
      report: null,
      reason: 'Prover cancelled (exit 130)',
      candidateSha256,
      boundarySha256,
      proverBinarySha256,
    };
  }
  if (execRes.exitCode === null) {
    return {
      status: 'ABORTED',
      report: null,
      reason: 'Prover exited without exit code',
      candidateSha256,
      boundarySha256,
      proverBinarySha256,
    };
  }
  if (Buffer.byteLength(execRes.stdout, 'utf8') > PROVER_MAX_STDOUT_BYTES) {
    return {
      status: 'ABORTED',
      report: null,
      reason: `Prover stdout exceeded ${PROVER_MAX_STDOUT_BYTES} bytes`,
      candidateSha256,
      boundarySha256,
      proverBinarySha256,
    };
  }

  let parsed: unknown;
  try {
    parsed = parseStrictJson(execRes.stdout.trim(), {
      maxBytes: PROVER_MAX_STDOUT_BYTES,
      maxDepth: 20,
    });
  } catch (err: unknown) {
    return {
      status: 'ABORTED',
      report: null,
      reason: `Malformed or truncated prover JSON: ${(err as Error).message}`,
      candidateSha256,
      boundarySha256,
      proverBinarySha256,
    };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {
      status: 'ABORTED',
      report: null,
      reason: 'Prover output is not a JSON object',
      candidateSha256,
      boundarySha256,
      proverBinarySha256,
    };
  }

  const obj = parsed as Record<string, unknown>;
  for (const key of REQUIRED_PROVER_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(obj, key)) {
      return {
        status: 'ABORTED',
        report: null,
        reason: `Prover JSON missing required field "${key}"`,
        candidateSha256,
        boundarySha256,
        proverBinarySha256,
      };
    }
  }
  if (obj.schema_version !== 1) {
    return {
      status: 'ABORTED',
      report: null,
      reason: `Unexpected prover schema_version: ${String(obj.schema_version)}`,
      candidateSha256,
      boundarySha256,
      proverBinarySha256,
    };
  }
  if (obj.prover_version !== PROVER_EXPECTED_VERSION) {
    return {
      status: 'ABORTED',
      report: null,
      reason: `Unexpected prover_version: ${String(obj.prover_version)} (expected ${PROVER_EXPECTED_VERSION})`,
      candidateSha256,
      boundarySha256,
      proverBinarySha256,
    };
  }
  if (obj.check !== 'boundary') {
    return {
      status: 'ABORTED',
      report: null,
      reason: `Unexpected prover check type: ${String(obj.check)}`,
      candidateSha256,
      boundarySha256,
      proverBinarySha256,
    };
  }
  if (
    typeof obj.exit_code !== 'number' ||
    !Number.isInteger(obj.exit_code) ||
    obj.exit_code !== execRes.exitCode
  ) {
    return {
      status: 'ABORTED',
      report: null,
      reason: `Process exit code (${execRes.exitCode}) contradicts JSON exit_code (${String(obj.exit_code)})`,
      candidateSha256,
      boundarySha256,
      proverBinarySha256,
    };
  }
  if (typeof obj.result !== 'string' || !VALID_PROVER_RESULTS.has(obj.result as ProverResultName)) {
    return {
      status: 'ABORTED',
      report: null,
      reason: `Invalid prover result type/value: ${String(obj.result)}`,
      candidateSha256,
      boundarySha256,
      proverBinarySha256,
    };
  }

  let domains: string[] | null = null;
  if (obj.coverage !== null) {
    if (typeof obj.coverage !== 'object' || Array.isArray(obj.coverage)) {
      return {
        status: 'ABORTED',
        report: null,
        reason: 'Prover JSON coverage must be an object or null',
        candidateSha256,
        boundarySha256,
        proverBinarySha256,
      };
    }
    const covObj = obj.coverage as Record<string, unknown>;
    if (!Array.isArray(covObj.domains) || !covObj.domains.every((d) => typeof d === 'string')) {
      return {
        status: 'ABORTED',
        report: null,
        reason: 'Prover JSON coverage.domains must be an array of strings',
        candidateSha256,
        boundarySha256,
        proverBinarySha256,
      };
    }
    domains = [...covObj.domains];
  }

  if (
    obj.counterexample !== null &&
    (typeof obj.counterexample !== 'object' || Array.isArray(obj.counterexample))
  ) {
    return {
      status: 'ABORTED',
      report: null,
      reason: 'Prover JSON counterexample must be an object or null',
      candidateSha256,
      boundarySha256,
      proverBinarySha256,
    };
  }
  if (obj.reason_code !== null && typeof obj.reason_code !== 'string') {
    return {
      status: 'ABORTED',
      report: null,
      reason: 'Prover JSON reason_code must be a string or null',
      candidateSha256,
      boundarySha256,
      proverBinarySha256,
    };
  }
  if (obj.reason !== null && typeof obj.reason !== 'string') {
    return {
      status: 'ABORTED',
      report: null,
      reason: 'Prover JSON reason must be a string or null',
      candidateSha256,
      boundarySha256,
      proverBinarySha256,
    };
  }

  const resultName = obj.result as ProverResultName;
  const report: ProverReport = {
    schema_version: 1,
    prover_version: obj.prover_version,
    check: 'boundary',
    result: resultName,
    exit_code: obj.exit_code,
    coverage: domains ? { domains } : null,
    counterexample: obj.counterexample as ProverReport['counterexample'],
    reason_code: obj.reason_code,
    reason: obj.reason,
  };

  if (execRes.exitCode === 0) {
    if (resultName !== 'within_boundary') {
      return {
        status: 'ABORTED',
        report,
        reason: `Exit 0 must report within_boundary (got ${String(resultName)})`,
        candidateSha256,
        boundarySha256,
        proverBinarySha256,
      };
    }
    if (report.counterexample !== null || report.reason_code !== null || report.reason !== null) {
      return {
        status: 'ABORTED',
        report,
        reason: 'Exit 0 within_boundary must have null counterexample, reason_code, and reason',
        candidateSha256,
        boundarySha256,
        proverBinarySha256,
      };
    }
    if (!hasExactRequiredProverDomains(domains)) {
      return {
        status: 'INCONCLUSIVE',
        report,
        reason: `Incomplete or invalid prover domain coverage: [${(domains ?? []).join(', ')}]`,
        candidateSha256,
        boundarySha256,
        proverBinarySha256,
      };
    }
    if (proverBinarySha256 === null || !HEX64_RE.test(proverBinarySha256)) {
      return {
        status: 'ABORTED',
        report,
        reason: 'Missing or invalid 64-hex openshell-prover binary SHA-256 digest',
        candidateSha256,
        boundarySha256,
        proverBinarySha256,
      };
    }
    return {
      status: 'WITHIN_BOUNDARY',
      report,
      candidateSha256,
      boundarySha256,
      proverBinarySha256,
    };
  }

  if (execRes.exitCode === 1) {
    if (resultName !== 'exceeds_boundary' || report.counterexample === null) {
      return {
        status: 'ABORTED',
        report,
        reason: 'Exit 1 must report exceeds_boundary with a structured counterexample',
        candidateSha256,
        boundarySha256,
        proverBinarySha256,
      };
    }
    return {
      status: 'EXCEEDS_BOUNDARY',
      report,
      candidateSha256,
      boundarySha256,
      proverBinarySha256,
    };
  }

  if (execRes.exitCode === 2) {
    return {
      status: 'ERROR',
      report,
      reason: report.reason ?? 'Prover reported input/execution error (exit 2)',
      candidateSha256,
      boundarySha256,
      proverBinarySha256,
    };
  }

  if (execRes.exitCode === 3) {
    if (resultName === 'unsupported') {
      return {
        status: 'UNSUPPORTED',
        report,
        reason: report.reason ?? report.reason_code ?? 'Unsupported policy shape (exit 3)',
        candidateSha256,
        boundarySha256,
        proverBinarySha256,
      };
    }
    if (resultName === 'inconclusive') {
      return {
        status: 'INCONCLUSIVE',
        report,
        reason: report.reason ?? report.reason_code ?? 'Prover inconclusive (exit 3)',
        candidateSha256,
        boundarySha256,
        proverBinarySha256,
      };
    }
    return {
      status: 'ABORTED',
      report,
      reason: `Exit 3 had unexpected result "${String(resultName)}"`,
      candidateSha256,
      boundarySha256,
      proverBinarySha256,
    };
  }

  return {
    status: 'ABORTED',
    report,
    reason: `Unexpected prover exit code: ${execRes.exitCode}`,
    candidateSha256,
    boundarySha256,
    proverBinarySha256,
  };
}

function defaultExecProver(
  proverPath: string,
  args: readonly string[],
  timeoutMs: number,
  maxBufferBytes: number,
): Promise<RawExecResult> {
  return new Promise((resolve) => {
    execFile(
      proverPath,
      [...args],
      {
        shell: false,
        timeout: timeoutMs,
        maxBuffer: maxBufferBytes,
        encoding: 'utf8',
      },
      (err, stdout, stderr) => {
        if (!err) {
          resolve({
            exitCode: 0,
            signal: null,
            timedOut: false,
            stdout: stdout ?? '',
            stderr: stderr ?? '',
          });
          return;
        }
        const execErr = err as NodeJS.ErrnoException & {
          code?: number | string;
          signal?: NodeJS.Signals | null;
          killed?: boolean;
        };
        const timedOut = Boolean(execErr.killed && (execErr.signal === 'SIGTERM' || execErr.signal === 'SIGKILL'));
        const exitCode = typeof execErr.code === 'number' ? execErr.code : null;
        resolve({
          exitCode,
          signal: execErr.signal ?? null,
          timedOut,
          stdout: stdout ?? '',
          stderr: stderr ?? '',
        });
      },
    );
  });
}

/**
 * Host-side openshell-prover runner using execFile (zero shell interpolation),
 * 0700 host temp dir, unique 0600 candidate file, pre/post input SHA-256 check,
 * 15s cap, <=256 KiB JSON cap, and guaranteed per-run temp cleanup.
 */
export class OpenShellProverRunner implements ProverRunner {
  private readonly proverPath: string;
  private readonly hooks: ProverExecHooks;

  constructor(proverPath = '/usr/bin/openshell-prover', hooks: ProverExecHooks = {}) {
    this.proverPath = proverPath;
    this.hooks = hooks;
  }

  async getBinarySha256(): Promise<string | null> {
    try {
      const binBytes = await fs.readFile(this.proverPath);
      const digest = sha256Hex(binBytes);
      return HEX64_RE.test(digest) ? digest : null;
    } catch {
      return null;
    }
  }

  async checkBoundary(candidateYaml: string, boundaryPath: string): Promise<ProverEvaluation> {
    const tmpBase = await fs.mkdtemp(path.join(os.tmpdir(), 'clausegate-prover-'));
    try {
      await fs.chmod(tmpBase, 0o700);
    } catch {
      // Best-effort on Windows
    }

    const uniqueName = `candidate-${crypto.randomUUID()}.yaml`;
    const candidatePath = path.join(tmpBase, uniqueName);
    let candidatePreSha = '';
    let boundaryPreSha = '';
    let proverBinarySha: string | null = null;

    try {
      proverBinarySha = await this.getBinarySha256();
      if (!proverBinarySha || !HEX64_RE.test(proverBinarySha)) {
        return {
          status: 'ABORTED',
          report: null,
          reason: `Could not compute valid 64-hex SHA-256 for prover binary at ${this.proverPath}`,
          candidateSha256: '',
          boundarySha256: '',
          proverBinarySha256: null,
        };
      }

      const boundaryPreBytes = await fs.readFile(boundaryPath);
      boundaryPreSha = sha256Hex(boundaryPreBytes);

      const candidateBytes = Buffer.from(candidateYaml, 'utf8');
      candidatePreSha = sha256Hex(candidateBytes);
      const handle = await fs.open(candidatePath, 'wx', 0o600);
      try {
        await handle.writeFile(candidateBytes);
        await handle.sync();
      } finally {
        await handle.close();
      }
      try {
        await fs.chmod(candidatePath, 0o600);
      } catch {
        // Best-effort on Windows
      }

      const args = ['check', candidatePath, '--boundary', boundaryPath, '--output', 'json'] as const;
      const runner = this.hooks.execProver ?? defaultExecProver;
      const execRes = await runner(this.proverPath, args, PROVER_TIMEOUT_MS, PROVER_MAX_STDOUT_BYTES);

      if (this.hooks.afterExecHook) {
        await this.hooks.afterExecHook(candidatePath, boundaryPath);
      }

      // Post-exec input & prover binary byte integrity check (T35 + P0-1)
      const [candidatePostBytes, boundaryPostBytes, proverPostSha] = await Promise.all([
        fs.readFile(candidatePath),
        fs.readFile(boundaryPath),
        this.getBinarySha256(),
      ]);
      const candidatePostSha = sha256Hex(candidatePostBytes);
      const boundaryPostSha = sha256Hex(boundaryPostBytes);
      if (candidatePostSha !== candidatePreSha || boundaryPostSha !== boundaryPreSha) {
        return {
          status: 'ABORTED',
          report: null,
          reason: 'Input file bytes mutated during prover execution (pre/post SHA-256 mismatch)',
          candidateSha256: candidatePreSha,
          boundarySha256: boundaryPreSha,
          proverBinarySha256: proverBinarySha,
        };
      }
      if (proverPostSha !== proverBinarySha) {
        return {
          status: 'ABORTED',
          report: null,
          reason: 'Prover binary SHA-256 changed during execution',
          candidateSha256: candidatePreSha,
          boundarySha256: boundaryPreSha,
          proverBinarySha256: proverBinarySha,
        };
      }

      return parseAndValidateProverOutput(execRes, candidatePreSha, boundaryPreSha, proverBinarySha);
    } finally {
      await fs.rm(candidatePath, { force: true }).catch(() => undefined);
      await fs.rm(tmpBase, { recursive: true, force: true }).catch(() => undefined);
    }
  }
}
