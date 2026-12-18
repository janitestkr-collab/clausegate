import type { LogLine, PlatformEvent, WatchEvent } from '@ai-openshell/sdk';
import type { AuditEvent } from '../contracts/types.js';
import { Pseudonymizer } from './sanitizer.js';

export interface ParsedOcsfRecord {
  eventKind: string;
  chunkId: string | null;
  policyVersion: number | null;
  policyHash: string | null;
  actor: string;
  auto: boolean | null;
  sourceTag: string | null;
  proverDelta: string | null;
  requireBinaryIdentity: boolean | null;
  result: string;
}

const KNOWN_OCSF_KINDS = [
  'CONFIG:PROPOSED',
  'CONFIG:APPROVED',
  'CONFIG:REJECTED',
  'CONFIG:DETECTED',
  'CONFIG:CONFIGURED',
  'CONFIG:LOADED',
  'NET:OPEN',
  'HTTP:DENIED',
  'NET:DENIED',
] as const;

const ALLOWED_LOG_FIELD_KEYS = new Set([
  'event_kind',
  'ocsf_kind',
  'chunk_id',
  'policy_version',
  'version',
  'policy_hash',
  'hash',
  'actor',
  'auto',
  'source',
  'prover_delta',
  'require_binary_identity',
  'decision',
  'status',
  'action',
  'http_status',
  'method',
  'host',
  'path',
]);

/**
 * Extracts structured OCSF metadata strictly from allowlisted `fields` or verified
 * OpenShell OCSF shorthand prefixes (`CONFIG:APPROVED ... [key:val ...]`).
 * Never guesses verdicts from arbitrary free text.
 */
export function parseStructuredOcsfLine(line: LogLine): ParsedOcsfRecord | null {
  const fields: Record<string, string> = {};
  for (const [k, v] of Object.entries(line.fields ?? {})) {
    if (ALLOWED_LOG_FIELD_KEYS.has(k) && typeof v === 'string') {
      fields[k] = v;
    }
  }

  // Extract bracketed shorthand metadata e.g. [auto:true source:agent_authored version:v2 hash:abc...]
  const bracketMeta: Record<string, string> = {};
  const bracketMatches = line.message.matchAll(/\[([^\]]+)\]/g);
  for (const m of bracketMatches) {
    const inner = m[1];
    for (const token of inner.split(/\s+/)) {
      const idx = token.indexOf(':');
      if (idx > 0) {
        const k = token.slice(0, idx).trim();
        const v = token.slice(idx + 1).trim();
        if (ALLOWED_LOG_FIELD_KEYS.has(k)) {
          bracketMeta[k] = v;
        }
      }
    }
  }

  let eventKind = fields.event_kind || fields.ocsf_kind || '';
  if (!eventKind) {
    for (const known of KNOWN_OCSF_KINDS) {
      const pattern = new RegExp(`(?:^|\\s|\\])(${known.replace(':', '\\:')})(?:\\s|\\[|$)`);
      if (pattern.test(line.message)) {
        eventKind = known;
        break;
      }
    }
  }

  // Handle shorthand HTTP DENIED in sandbox logs (`HTTP ... DENIED` or `NET:OPEN ... DENIED`)
  if (!eventKind && /\bHTTP\b.*\bDENIED\b/.test(line.message)) {
    eventKind = 'HTTP:DENIED';
  }

  if (!eventKind) {
    return null;
  }

  let chunkId = fields.chunk_id || bracketMeta.chunk_id || null;
  if (!chunkId) {
    const cm = line.message.match(/\bchunk(?:_id)?[=\s:]+([0-9a-f-]{8,36})\b/i);
    if (cm) chunkId = cm[1];
  }

  const rawVer = fields.policy_version || fields.version || bracketMeta.version || '';
  const verMatch = rawVer.match(/^v?(\d+)$/);
  const policyVersion = verMatch ? Number(verMatch[1]) : null;

  const rawHash = fields.policy_hash || fields.hash || bracketMeta.policy_hash || bracketMeta.hash || '';
  const policyHash = /^[0-9a-f]{12,64}$/i.test(rawHash) ? rawHash.toLowerCase() : null;

  const autoRaw = fields.auto ?? bracketMeta.auto;
  const auto = autoRaw === 'true' ? true : autoRaw === 'false' ? false : null;

  const rbiRaw = fields.require_binary_identity ?? bracketMeta.require_binary_identity;
  const requireBinaryIdentity = rbiRaw === 'true' ? true : rbiRaw === 'false' ? false : null;

  const sourceTag = fields.source ?? bracketMeta.source ?? null;
  const proverDelta = fields.prover_delta ?? bracketMeta.prover_delta ?? null;

  const actor =
    fields.actor ||
    bracketMeta.actor ||
    (auto === true ? 'openshell-auto' : line.source === 'sandbox' ? 'openshell-supervisor' : 'openshell-gateway');

  const resultParts: string[] = [];
  if (fields.decision) resultParts.push(`decision=${fields.decision}`);
  if (fields.status) resultParts.push(`status=${fields.status}`);
  if (auto !== null) resultParts.push(`auto=${String(auto)}`);
  if (sourceTag) resultParts.push(`source=${sourceTag}`);
  if (proverDelta) resultParts.push(`prover_delta=${proverDelta}`);
  if (requireBinaryIdentity !== null) {
    resultParts.push(`require_binary_identity=${String(requireBinaryIdentity)}`);
  }
  if (resultParts.length === 0) {
    resultParts.push(eventKind);
  }

  return {
    eventKind,
    chunkId,
    policyVersion,
    policyHash,
    actor,
    auto,
    sourceTag,
    proverDelta,
    requireBinaryIdentity,
    result: resultParts.join(' '),
  };
}

export interface CollectedLogState {
  events: AuditEvent[];
  platformEvents: PlatformEvent[];
  warnings: string[];
  completeness: 'COMPLETE' | 'INCOMPLETE';
  lastCursor: string;
  seenProposedChunkIds: Set<string>;
  loadedHashesBySandbox: Map<string, Set<string>>;
  requireBinaryIdentityBySandbox: Map<string, boolean>;
  denialObservedBySandbox: Map<string, boolean>;
  autoApprovedChunks: Map<string, ParsedOcsfRecord>;
}

/**
 * Loss-aware OCSF stream collector for client.sandbox.watchLogs().
 * - Resumes strictly via opaque cursor and deduplicates repeated cursor items (T47).
 * - Marks INCOMPLETE on warning events (T48), OUT_OF_RANGE, missing timestampMs, or stream gaps.
 * - Keeps gateway and sandbox events distinct and correlated by ID/version/hash (T46).
 */
export class LogStreamCollector {
  private readonly pseudonymizer: Pseudonymizer;
  private readonly seenCursors = new Set<string>();
  private readonly events: AuditEvent[] = [];
  private readonly platformEvents: PlatformEvent[] = [];
  private readonly warnings: string[] = [];
  private completeness: 'COMPLETE' | 'INCOMPLETE' = 'COMPLETE';
  private lastCursor = '';
  private seq = 0;

  readonly seenProposedChunkIds = new Set<string>();
  readonly loadedHashesBySandbox = new Map<string, Set<string>>();
  readonly requireBinaryIdentityBySandbox = new Map<string, boolean>();
  readonly denialObservedBySandbox = new Map<string, boolean>();
  readonly autoApprovedChunks = new Map<string, ParsedOcsfRecord>();

  constructor(pseudonymizer: Pseudonymizer) {
    this.pseudonymizer = pseudonymizer;
  }

  markIncomplete(reason: string): void {
    this.completeness = 'INCOMPLETE';
    this.warnings.push(reason);
  }

  ingest(event: WatchEvent, fallbackSandboxId: string, now = new Date()): void {
    if (event.kind === 'warning') {
      this.completeness = 'INCOMPLETE';
      this.warnings.push(`watchLogs warning: ${event.message}`);
      return;
    }

    // Opaque cursor deduplication (T47)
    if (event.cursor) {
      if (this.seenCursors.has(event.cursor)) {
        return;
      }
      this.seenCursors.add(event.cursor);
      this.lastCursor = event.cursor;
    }

    if (event.kind === 'event') {
      this.platformEvents.push(event.event);
      const sourceAtUtc =
        event.event.timestampMs > 0 ? new Date(event.event.timestampMs).toISOString() : null;
      if (!sourceAtUtc) {
        this.completeness = 'INCOMPLETE';
        this.warnings.push('Platform event missing valid timestampMs');
      }
      this.seq += 1;
      this.events.push({
        seq: this.seq,
        observedAtUtc: now.toISOString(),
        sourceAtUtc,
        source: 'platform',
        sandboxRef: this.pseudonymizer.pseudonymize('sandbox', fallbackSandboxId),
        chunkRef: null,
        kind: `PLATFORM:${event.event.reason || event.event.type || 'EVENT'}`,
        actor: event.event.source || 'compute-backend',
        policyVersion: null,
        policyHash: null,
        result: event.event.type || 'event',
      });
      return;
    }

    // kind === 'log'
    const line = event.line;
    if (!line.timestampMs || line.timestampMs <= 0) {
      this.completeness = 'INCOMPLETE';
      this.warnings.push(`Log line missing valid timestampMs (source=${line.source})`);
    }

    const parsed = parseStructuredOcsfLine(line);
    if (!parsed) {
      return;
    }

    const rawSandboxId = line.sandboxId || fallbackSandboxId;
    const normalizedSource: 'gateway' | 'sandbox' =
      line.source === 'sandbox' ? 'sandbox' : 'gateway';

    if (parsed.eventKind === 'CONFIG:PROPOSED' && parsed.chunkId) {
      this.seenProposedChunkIds.add(parsed.chunkId);
    }
    if (parsed.eventKind === 'CONFIG:APPROVED' && parsed.chunkId && parsed.auto === true) {
      this.autoApprovedChunks.set(parsed.chunkId, parsed);
    }
    if (
      normalizedSource === 'sandbox' &&
      parsed.eventKind === 'CONFIG:CONFIGURED' &&
      parsed.requireBinaryIdentity !== null
    ) {
      this.requireBinaryIdentityBySandbox.set(rawSandboxId, parsed.requireBinaryIdentity);
    }
    if (
      normalizedSource === 'sandbox' &&
      parsed.eventKind === 'CONFIG:LOADED' &&
      parsed.policyHash
    ) {
      let set = this.loadedHashesBySandbox.get(rawSandboxId);
      if (!set) {
        set = new Set<string>();
        this.loadedHashesBySandbox.set(rawSandboxId, set);
      }
      set.add(parsed.policyHash);
    }
    if (
      normalizedSource === 'sandbox' &&
      (parsed.eventKind === 'NET:OPEN' ||
        parsed.eventKind === 'HTTP:DENIED' ||
        parsed.eventKind === 'NET:DENIED')
    ) {
      this.denialObservedBySandbox.set(rawSandboxId, true);
    }

    this.seq += 1;
    this.events.push({
      seq: this.seq,
      observedAtUtc: now.toISOString(),
      sourceAtUtc: line.timestampMs > 0 ? new Date(line.timestampMs).toISOString() : null,
      source: normalizedSource,
      sandboxRef: this.pseudonymizer.pseudonymize('sandbox', rawSandboxId),
      chunkRef: parsed.chunkId ? this.pseudonymizer.pseudonymize('chunk', parsed.chunkId) : null,
      kind: parsed.eventKind,
      actor: parsed.actor,
      policyVersion: parsed.policyVersion,
      policyHash: parsed.policyHash,
      result: parsed.result,
    });
  }

  recordHostEvent(input: {
    sandboxId: string;
    chunkId?: string | null;
    kind: string;
    actor?: string;
    policyVersion?: number | null;
    policyHash?: string | null;
    result: string;
    at?: Date;
  }): AuditEvent {
    const nowIso = (input.at ?? new Date()).toISOString();
    this.seq += 1;
    const ev: AuditEvent = {
      seq: this.seq,
      observedAtUtc: nowIso,
      sourceAtUtc: nowIso,
      source: 'host',
      sandboxRef: this.pseudonymizer.pseudonymize('sandbox', input.sandboxId),
      chunkRef: input.chunkId ? this.pseudonymizer.pseudonymize('chunk', input.chunkId) : null,
      kind: input.kind,
      actor: input.actor ?? 'clausegate-host',
      policyVersion: input.policyVersion ?? null,
      policyHash: input.policyHash ?? null,
      result: input.result,
    };
    this.events.push(ev);
    return ev;
  }

  hasSandboxLoadedHash(sandboxId: string, expectedHash: string): boolean {
    const set = this.loadedHashesBySandbox.get(sandboxId);
    if (!set) return false;
    const lower = expectedHash.toLowerCase();
    for (const h of set) {
      if (h === lower || lower.startsWith(h) || h.startsWith(lower)) {
        return true;
      }
    }
    return false;
  }

  getState(): CollectedLogState {
    return {
      events: [...this.events],
      platformEvents: [...this.platformEvents],
      warnings: [...this.warnings],
      completeness: this.completeness,
      lastCursor: this.lastCursor,
      seenProposedChunkIds: new Set(this.seenProposedChunkIds),
      loadedHashesBySandbox: new Map(this.loadedHashesBySandbox),
      requireBinaryIdentityBySandbox: new Map(this.requireBinaryIdentityBySandbox),
      denialObservedBySandbox: new Map(this.denialObservedBySandbox),
      autoApprovedChunks: new Map(this.autoApprovedChunks),
    };
  }
}
