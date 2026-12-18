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
  verdict: 'DENIED' | 'ALLOWED' | null;
  method: string | null;
  host: string | null;
  path: string | null;
  process: string | null;
  httpStatus: string | null;
  result: string;
}

const HEX64_RE = /^[0-9a-f]{64}$/i;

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
  'status_id',
  'disposition',
  'disposition_id',
  'verdict',
  'action',
  'action_id',
  'http_status',
  'status_code',
  'method',
  'http_method',
  'host',
  'hostname',
  'dst_host',
  'request_host',
  'path',
  'request_path',
  'url',
  'binary',
  'process',
]);

const DENIED_VERDICT_RE = /^(?:denied|deny|blocked|block|rejected|reject|failure|failed)$/i;
const ALLOWED_VERDICT_RE = /^(?:allowed|allow|permitted|permit|success|succeeded)$/i;

function sanitizeToken(raw: string, maxLen = 64): string {
  return raw.replace(/[\r\n\t]/g, ' ').trim().slice(0, maxLen);
}

function extractSafeHostAndPathFromUrl(rawUrl: string): { host: string | null; path: string | null } {
  const trimmed = rawUrl.trim();
  if (!trimmed) return { host: null, path: null };
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const u = new URL(trimmed);
      const host = u.hostname ? sanitizeToken(u.hostname, 80) : null;
      const pathname = u.pathname ? sanitizeToken(u.pathname, 80) : null;
      return { host, path: pathname };
    } catch {
      return { host: null, path: null };
    }
  }
  if (trimmed.startsWith('/')) {
    const noQuery = trimmed.split(/[?#]/)[0] ?? '';
    return { host: null, path: noQuery ? sanitizeToken(noQuery, 80) : null };
  }
  return { host: null, path: null };
}

function sanitizePathOnly(raw: string): string | null {
  const noQuery = raw.trim().split(/[?#]/)[0] ?? '';
  if (!noQuery || !noQuery.startsWith('/')) return null;
  return sanitizeToken(noQuery, 80);
}

function sanitizeHostOnly(raw: string): string | null {
  const cleaned = raw.trim().replace(/^https?:\/\//i, '').split(/[/:?#]/)[0] ?? '';
  if (!cleaned || !/^[A-Za-z0-9.-]+$/.test(cleaned)) return null;
  return sanitizeToken(cleaned, 80);
}

/**
 * Extracts structured OCSF metadata strictly from allowlisted `fields`, structured OCSF JSON,
 * or verified OpenShell OCSF shorthand prefixes (`CONFIG:APPROVED ... [key:val ...]`).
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

  // Also parse explicit allowlisted key=value tokens on structured shorthand lines
  const kvMeta: Record<string, string> = {};
  const kvMatches = line.message.matchAll(/\b([a-z_]+)=([^\s,\]]+)/gi);
  for (const m of kvMatches) {
    const k = m[1].toLowerCase();
    if (ALLOWED_LOG_FIELD_KEYS.has(k)) {
      kvMeta[k] = m[2];
    }
  }

  // Optional structured OCSF JSON line support (when ocsf_json_enabled=true emits JSON)
  const ocsfJsonMeta: Record<string, string> = {};
  const trimmedMsg = line.message.trim();
  if (trimmedMsg.startsWith('{') && trimmedMsg.endsWith('}')) {
    try {
      const parsed = JSON.parse(trimmedMsg) as Record<string, unknown>;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        if (typeof parsed.disposition === 'string') ocsfJsonMeta.disposition = parsed.disposition;
        if (typeof parsed.disposition_id === 'number') ocsfJsonMeta.disposition_id = String(parsed.disposition_id);
        if (typeof parsed.status === 'string') ocsfJsonMeta.status = parsed.status;
        if (typeof parsed.status_id === 'number') ocsfJsonMeta.status_id = String(parsed.status_id);
        if (typeof parsed.action === 'string') ocsfJsonMeta.action = parsed.action;
        if (typeof parsed.action_id === 'number') ocsfJsonMeta.action_id = String(parsed.action_id);
        if (typeof parsed.activity_name === 'string') ocsfJsonMeta.activity_name = parsed.activity_name;
        if (typeof parsed.class_name === 'string') ocsfJsonMeta.class_name = parsed.class_name;
        const httpReq = parsed.http_request as Record<string, unknown> | undefined;
        if (httpReq && typeof httpReq === 'object') {
          if (typeof httpReq.http_method === 'string') ocsfJsonMeta.method = httpReq.http_method;
          if (typeof httpReq.url === 'string') {
            const parsedUrl = extractSafeHostAndPathFromUrl(httpReq.url);
            if (parsedUrl.host && !ocsfJsonMeta.host) ocsfJsonMeta.host = parsedUrl.host;
            if (parsedUrl.path && !ocsfJsonMeta.path) ocsfJsonMeta.path = parsedUrl.path;
          } else {
            const urlObj = httpReq.url as Record<string, unknown> | undefined;
            if (urlObj && typeof urlObj === 'object') {
              if (typeof urlObj.path === 'string') ocsfJsonMeta.path = urlObj.path;
              if (typeof urlObj.hostname === 'string') ocsfJsonMeta.host = urlObj.hostname;
              if (typeof urlObj.url_string === 'string') {
                const parsedUrl = extractSafeHostAndPathFromUrl(urlObj.url_string);
                if (parsedUrl.host && !ocsfJsonMeta.host) ocsfJsonMeta.host = parsedUrl.host;
                if (parsedUrl.path && !ocsfJsonMeta.path) ocsfJsonMeta.path = parsedUrl.path;
              }
            }
          }
        }
        if (typeof parsed.method === 'string' && !ocsfJsonMeta.method) ocsfJsonMeta.method = parsed.method;
        if (typeof parsed.host === 'string' && !ocsfJsonMeta.host) ocsfJsonMeta.host = parsed.host;
        if (typeof parsed.path === 'string' && !ocsfJsonMeta.path) ocsfJsonMeta.path = parsed.path;
        if (typeof parsed.url === 'string') {
          const parsedUrl = extractSafeHostAndPathFromUrl(parsed.url);
          if (parsedUrl.host && !ocsfJsonMeta.host) ocsfJsonMeta.host = parsedUrl.host;
          if (parsedUrl.path && !ocsfJsonMeta.path) ocsfJsonMeta.path = parsedUrl.path;
        }
        const httpResp = parsed.http_response as Record<string, unknown> | undefined;
        if (httpResp && typeof httpResp.code === 'number') {
          ocsfJsonMeta.http_status = String(httpResp.code);
        }
        const dstEp = parsed.dst_endpoint as Record<string, unknown> | undefined;
        if (dstEp && typeof dstEp.hostname === 'string' && !ocsfJsonMeta.host) {
          ocsfJsonMeta.host = dstEp.hostname;
        }
        const actorObj = parsed.actor as Record<string, unknown> | undefined;
        const procObj = (actorObj?.process ?? parsed.process) as Record<string, unknown> | undefined;
        if (procObj && typeof procObj === 'object') {
          const fileObj = procObj.file as Record<string, unknown> | undefined;
          if (typeof fileObj?.path === 'string') {
            ocsfJsonMeta.binary = fileObj.path;
          } else if (typeof procObj.name === 'string') {
            ocsfJsonMeta.process = procObj.name;
          }
        }
      }
    } catch {
      // Not valid JSON; treat as shorthand text
    }
  }

  const getMeta = (key: string): string | undefined =>
    fields[key] ?? bracketMeta[key] ?? kvMeta[key] ?? ocsfJsonMeta[key];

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
  if (!eventKind && /\bHTTP\b.*\b(?:DENIED|BLOCKED)\b/.test(line.message)) {
    eventKind = 'HTTP:DENIED';
  }
  if (!eventKind && ocsfJsonMeta.class_name) {
    if (/HTTP/i.test(ocsfJsonMeta.class_name)) {
      const disp = ocsfJsonMeta.disposition || ocsfJsonMeta.status || ocsfJsonMeta.action || '';
      if (DENIED_VERDICT_RE.test(disp) || ocsfJsonMeta.http_status === '403') {
        eventKind = 'HTTP:DENIED';
      }
    } else if (/Network/i.test(ocsfJsonMeta.class_name)) {
      const disp = ocsfJsonMeta.disposition || ocsfJsonMeta.status || ocsfJsonMeta.action || '';
      eventKind = DENIED_VERDICT_RE.test(disp) ? 'NET:DENIED' : 'NET:OPEN';
    }
  }

  if (!eventKind) {
    return null;
  }

  let chunkId = getMeta('chunk_id') ?? null;
  if (!chunkId) {
    const cm = line.message.match(/\bchunk(?:_id)?[=\s:]+([0-9a-f-]{8,36})\b/i);
    if (cm) chunkId = cm[1];
  }

  const rawVer = getMeta('policy_version') || getMeta('version') || '';
  const verMatch = rawVer.match(/^v?(\d+)$/);
  const policyVersion = verMatch ? Number(verMatch[1]) : null;

  // P0-3: Require exact 64-char hex SHA-256 policy hash (no prefix acceptance)
  const rawHash = getMeta('policy_hash') || getMeta('hash') || '';
  const policyHash = HEX64_RE.test(rawHash) ? rawHash.toLowerCase() : null;

  const autoRaw = getMeta('auto');
  const auto = autoRaw === 'true' ? true : autoRaw === 'false' ? false : null;

  const rbiRaw = getMeta('require_binary_identity');
  const requireBinaryIdentity = rbiRaw === 'true' ? true : rbiRaw === 'false' ? false : null;

  const sourceTag = getMeta('source') ?? null;
  const proverDelta = getMeta('prover_delta') ?? null;
  const urlMeta = getMeta('url');
  const fromUrlMeta = urlMeta ? extractSafeHostAndPathFromUrl(urlMeta) : { host: null, path: null };

  // Also extract shorthand `GET https://host/path` when structured fields omit them (never preserves query strings)
  let shorthandMethod: string | null = null;
  let shorthandHost: string | null = null;
  let shorthandPath: string | null = null;
  const urlInMsg = /\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(https?:\/\/[^\s"'\]<>]+|\/[A-Za-z0-9._~:/@-]+)/.exec(
    line.message,
  );
  if (urlInMsg) {
    shorthandMethod = urlInMsg[1];
    const extracted = extractSafeHostAndPathFromUrl(urlInMsg[2]);
    shorthandHost = extracted.host;
    shorthandPath = extracted.path;
  }

  const rawMethod = getMeta('method') || getMeta('http_method') || shorthandMethod || undefined;
  const method = rawMethod && /^[A-Z]{3,10}$/.test(rawMethod.trim().toUpperCase())
    ? rawMethod.trim().toUpperCase()
    : null;
  const rawHost =
    getMeta('host') ||
    getMeta('hostname') ||
    getMeta('dst_host') ||
    getMeta('request_host') ||
    fromUrlMeta.host ||
    shorthandHost ||
    '';
  const host = rawHost ? sanitizeHostOnly(rawHost) : null;
  const rawPath = getMeta('path') || getMeta('request_path') || fromUrlMeta.path || shorthandPath || '';
  const reqPath = rawPath ? sanitizePathOnly(rawPath) : null;
  const rawProc = getMeta('binary') || getMeta('process') || '';
  const sanitizedProc =
    rawProc && /^(\/usr\/(?:local\/)?bin\/[A-Za-z0-9._-]+|\/bin\/[A-Za-z0-9._-]+|[A-Za-z0-9._-]+)$/.test(rawProc.trim())
      ? sanitizeToken(rawProc.trim(), 64)
      : null;
  const httpStatus = getMeta('http_status') || getMeta('status_code') || null;

  // P1-2: Determine explicit denial vs allow verdict; never infer denial from bare NET:OPEN
  let verdict: 'DENIED' | 'ALLOWED' | null = null;
  if (eventKind === 'HTTP:DENIED' || eventKind === 'NET:DENIED') {
    verdict = 'DENIED';
  } else {
    const verdictCandidates = [
      getMeta('decision'),
      getMeta('verdict'),
      getMeta('disposition'),
      getMeta('action'),
      getMeta('status'),
    ].filter((v): v is string => typeof v === 'string' && v.length > 0);
    for (const cand of verdictCandidates) {
      if (DENIED_VERDICT_RE.test(cand)) {
        verdict = 'DENIED';
        break;
      }
      if (ALLOWED_VERDICT_RE.test(cand)) {
        verdict = 'ALLOWED';
        break;
      }
    }
    if (verdict === null) {
      const dispId = getMeta('disposition_id');
      const actId = getMeta('action_id');
      const stId = getMeta('status_id');
      if (dispId === '2' || dispId === '15' || actId === '2' || stId === '2') {
        verdict = 'DENIED';
      } else if (dispId === '1' || actId === '1' || stId === '1') {
        verdict = 'ALLOWED';
      }
    }
    if (verdict === null && httpStatus === '403') {
      verdict = 'DENIED';
    }
    if (
      verdict === null &&
      eventKind === 'NET:OPEN' &&
      /(?:^|[\s\[|])(?:DENIED|BLOCKED|REJECTED)(?:$|[\s\]|,:])/i.test(line.message) &&
      !/\bnot\s+(?:denied|blocked|rejected)\b/i.test(line.message)
    ) {
      verdict = 'DENIED';
    } else if (
      verdict === null &&
      eventKind === 'NET:OPEN' &&
      /(?:^|[\s\[|])(?:ALLOWED|PERMITTED)(?:$|[\s\]|,:])/i.test(line.message)
    ) {
      verdict = 'ALLOWED';
    }
  }

  const actor =
    getMeta('actor') ||
    (auto === true ? 'openshell-auto' : line.source === 'sandbox' ? 'openshell-supervisor' : 'openshell-gateway');

  const resultParts: string[] = [];
  if (verdict) resultParts.push(verdict);
  if (fields.decision) resultParts.push(`decision=${sanitizeToken(fields.decision, 32)}`);
  if (fields.status) resultParts.push(`status=${sanitizeToken(fields.status, 32)}`);
  if (httpStatus && /^\d{3}$/.test(httpStatus)) resultParts.push(`http_status=${httpStatus}`);
  if (method) resultParts.push(`method=${method}`);
  if (host) resultParts.push(`host=${host}`);
  if (reqPath) resultParts.push(`path=${reqPath}`);
  if (sanitizedProc) resultParts.push(`process=${sanitizedProc}`);
  if (auto !== null) resultParts.push(`auto=${String(auto)}`);
  if (sourceTag) resultParts.push(`source=${sanitizeToken(sourceTag, 32)}`);
  if (proverDelta) resultParts.push(`prover_delta=${sanitizeToken(proverDelta, 32)}`);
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
    actor: sanitizeToken(actor, 80),
    auto,
    sourceTag,
    proverDelta,
    requireBinaryIdentity,
    verdict,
    method,
    host,
    path: reqPath,
    process: sanitizedProc,
    httpStatus,
    result: resultParts.join(' ').slice(0, 200),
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
  readonly firstDenialTimestampMsBySandbox = new Map<string, number>();
  readonly denialCountBySandbox = new Map<string, number>();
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
      (parsed.eventKind === 'HTTP:DENIED' ||
        parsed.eventKind === 'NET:DENIED' ||
        (parsed.eventKind === 'NET:OPEN' && parsed.verdict === 'DENIED'))
    ) {
      this.denialObservedBySandbox.set(rawSandboxId, true);
      this.denialCountBySandbox.set(
        rawSandboxId,
        (this.denialCountBySandbox.get(rawSandboxId) ?? 0) + 1,
      );
      if (line.timestampMs > 0 && !this.firstDenialTimestampMsBySandbox.has(rawSandboxId)) {
        this.firstDenialTimestampMsBySandbox.set(rawSandboxId, line.timestampMs);
      }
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
    if (!HEX64_RE.test(expectedHash)) {
      return false;
    }
    const set = this.loadedHashesBySandbox.get(sandboxId);
    if (!set) return false;
    const lower = expectedHash.toLowerCase();
    for (const h of set) {
      if (HEX64_RE.test(h) && h === lower) {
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
