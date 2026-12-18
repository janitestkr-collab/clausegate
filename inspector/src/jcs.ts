export class CanonicalJsonError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CanonicalJsonError';
  }
}

export const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
export const MAX_BUNDLE_BYTES = 2 * 1024 * 1024;
export const MAX_BUNDLE_DEPTH = 20;

const utf8Encoder = new TextEncoder();
const utf8FatalDecoder = new TextDecoder('utf-8', { fatal: true });

export function encodeUtf8(input: string): Uint8Array {
  return utf8Encoder.encode(input);
}

export function decodeUtf8Fatal(bytes: Uint8Array | ArrayBuffer): string {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (view.byteLength > MAX_BUNDLE_BYTES) {
    throw new CanonicalJsonError(
      `JSON payload exceeds maximum byte size (${MAX_BUNDLE_BYTES})`,
    );
  }
  try {
    return utf8FatalDecoder.decode(view);
  } catch {
    throw new CanonicalJsonError('Input is not valid UTF-8');
  }
}

/**
 * RFC 8785 JSON Canonicalization Scheme (JCS) serializer.
 * Mirrors host/jcs.ts identically: UTF-16 code unit key order, -0 -> 0,
 * rejects non-finite numbers, BigInt, functions, symbols, undefined, and
 * prototype-pollution keys.
 */
export function canonicalizeJcs(value: unknown, maxDepth = 64): string {
  return serializeValue(value, 0, maxDepth);
}

function serializeValue(value: unknown, depth: number, maxDepth: number): string {
  if (depth > maxDepth) {
    throw new CanonicalJsonError(`JSON depth exceeds limit (${maxDepth})`);
  }

  if (value === null) {
    return 'null';
  }

  const kind = typeof value;
  if (kind === 'boolean') {
    return value ? 'true' : 'false';
  }
  if (kind === 'number') {
    const num = value as number;
    if (!Number.isFinite(num)) {
      throw new CanonicalJsonError(
        `Non-finite number cannot be canonicalized: ${String(num)}`,
      );
    }
    if (Object.is(num, -0)) {
      return '0';
    }
    return JSON.stringify(num);
  }
  if (kind === 'string') {
    return JSON.stringify(value);
  }
  if (
    kind === 'bigint' ||
    kind === 'function' ||
    kind === 'symbol' ||
    kind === 'undefined'
  ) {
    throw new CanonicalJsonError(`Unsupported value type in canonical JSON: ${kind}`);
  }

  if (Array.isArray(value)) {
    const parts: string[] = [];
    for (let i = 0; i < value.length; i += 1) {
      if (value[i] === undefined) {
        throw new CanonicalJsonError(`Undefined array element at index ${i}`);
      }
      parts.push(serializeValue(value[i], depth + 1, maxDepth));
    }
    return `[${parts.join(',')}]`;
  }

  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined);
  for (const k of keys) {
    if (DANGEROUS_KEYS.has(k)) {
      throw new CanonicalJsonError(`Forbidden object key: ${k}`);
    }
  }
  keys.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  const entries: string[] = [];
  for (const key of keys) {
    entries.push(`${JSON.stringify(key)}:${serializeValue(obj[key], depth + 1, maxDepth)}`);
  }
  return `{${entries.join(',')}}`;
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const bytes = typeof input === 'string' ? encodeUtf8(input) : input;
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', copy.buffer);
  const out = new Uint8Array(digest);
  let hex = '';
  for (let i = 0; i < out.length; i += 1) {
    hex += out[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export async function jcsSha256Hex(value: unknown): Promise<string> {
  const canonical = canonicalizeJcs(value);
  return sha256Hex(canonical);
}

export interface StrictJsonParseOptions {
  maxBytes?: number;
  maxDepth?: number;
}

/**
 * Strict JSON parser enforcing UTF-8 byte cap (<= 2 MiB), max depth (<= 20),
 * rejecting duplicate object keys, prototype-pollution keys, unescaped control
 * characters, non-finite numbers, and trailing tokens.
 */
export function parseStrictJson(
  raw: string,
  opts: StrictJsonParseOptions = {},
): unknown {
  const maxBytes = opts.maxBytes ?? MAX_BUNDLE_BYTES;
  const maxDepth = opts.maxDepth ?? MAX_BUNDLE_DEPTH;

  if (encodeUtf8(raw).byteLength > maxBytes) {
    throw new CanonicalJsonError(`JSON payload exceeds maximum byte size (${maxBytes})`);
  }

  let pos = 0;
  const len = raw.length;

  function skipWs(): void {
    while (pos < len) {
      const ch = raw.charCodeAt(pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        pos += 1;
      } else {
        break;
      }
    }
  }

  function parseString(): string {
    if (raw[pos] !== '"') {
      throw new CanonicalJsonError(`Expected '"' at offset ${pos}`);
    }
    const start = pos;
    pos += 1;
    while (pos < len) {
      const ch = raw[pos];
      if (ch === '\\') {
        pos += 2;
        if (pos > len) {
          throw new CanonicalJsonError('Unterminated escape sequence in string');
        }
        continue;
      }
      if (ch === '"') {
        pos += 1;
        return JSON.parse(raw.slice(start, pos)) as string;
      }
      if (raw.charCodeAt(pos) < 0x20) {
        throw new CanonicalJsonError(
          `Unescaped control character in string at offset ${pos}`,
        );
      }
      pos += 1;
    }
    throw new CanonicalJsonError('Unterminated JSON string');
  }

  function parseLiteral(lit: string, val: unknown): unknown {
    if (raw.slice(pos, pos + lit.length) !== lit) {
      throw new CanonicalJsonError(`Unexpected token at offset ${pos}`);
    }
    pos += lit.length;
    return val;
  }

  function parseNumber(): number {
    const start = pos;
    if (raw[pos] === '-') pos += 1;
    if (raw[pos] === '0') {
      pos += 1;
    } else if (raw[pos] >= '1' && raw[pos] <= '9') {
      while (pos < len && raw[pos] >= '0' && raw[pos] <= '9') pos += 1;
    } else {
      throw new CanonicalJsonError(`Invalid number at offset ${pos}`);
    }
    if (raw[pos] === '.') {
      pos += 1;
      if (!(raw[pos] >= '0' && raw[pos] <= '9')) {
        throw new CanonicalJsonError(`Invalid fraction in number at offset ${pos}`);
      }
      while (pos < len && raw[pos] >= '0' && raw[pos] <= '9') pos += 1;
    }
    if (raw[pos] === 'e' || raw[pos] === 'E') {
      pos += 1;
      if (raw[pos] === '+' || raw[pos] === '-') pos += 1;
      if (!(raw[pos] >= '0' && raw[pos] <= '9')) {
        throw new CanonicalJsonError(`Invalid exponent in number at offset ${pos}`);
      }
      while (pos < len && raw[pos] >= '0' && raw[pos] <= '9') pos += 1;
    }
    const n = Number(raw.slice(start, pos));
    if (!Number.isFinite(n)) {
      throw new CanonicalJsonError(`Non-finite number at offset ${start}`);
    }
    return n;
  }

  function parseVal(depth: number): unknown {
    skipWs();
    if (pos >= len) {
      throw new CanonicalJsonError('Unexpected end of JSON input');
    }
    const ch = raw[pos];
    if (ch === '{') {
      if (depth + 1 > maxDepth) {
        throw new CanonicalJsonError(`JSON depth exceeds limit (${maxDepth})`);
      }
      pos += 1;
      skipWs();
      const obj = Object.create(null) as Record<string, unknown>;
      const seen = new Set<string>();
      if (raw[pos] === '}') {
        pos += 1;
        return { ...obj };
      }
      while (true) {
        skipWs();
        const key = parseString();
        if (DANGEROUS_KEYS.has(key)) {
          throw new CanonicalJsonError(`Forbidden object key: ${key}`);
        }
        if (seen.has(key)) {
          throw new CanonicalJsonError(`Duplicate object key: ${key}`);
        }
        seen.add(key);
        skipWs();
        if (raw[pos] !== ':') {
          throw new CanonicalJsonError(`Expected ':' after key at offset ${pos}`);
        }
        pos += 1;
        obj[key] = parseVal(depth + 1);
        skipWs();
        if (raw[pos] === ',') {
          pos += 1;
          continue;
        }
        if (raw[pos] === '}') {
          pos += 1;
          return { ...obj };
        }
        throw new CanonicalJsonError(`Expected ',' or '}' at offset ${pos}`);
      }
    }
    if (ch === '[') {
      if (depth + 1 > maxDepth) {
        throw new CanonicalJsonError(`JSON depth exceeds limit (${maxDepth})`);
      }
      pos += 1;
      skipWs();
      const arr: unknown[] = [];
      if (raw[pos] === ']') {
        pos += 1;
        return arr;
      }
      while (true) {
        arr.push(parseVal(depth + 1));
        skipWs();
        if (raw[pos] === ',') {
          pos += 1;
          continue;
        }
        if (raw[pos] === ']') {
          pos += 1;
          return arr;
        }
        throw new CanonicalJsonError(`Expected ',' or ']' at offset ${pos}`);
      }
    }
    if (ch === '"') return parseString();
    if (ch === 't') return parseLiteral('true', true);
    if (ch === 'f') return parseLiteral('false', false);
    if (ch === 'n') return parseLiteral('null', null);
    if (ch === '-' || (ch >= '0' && ch <= '9')) return parseNumber();
    throw new CanonicalJsonError(`Unexpected character '${ch}' at offset ${pos}`);
  }

  const result = parseVal(0);
  skipWs();
  if (pos !== len) {
    throw new CanonicalJsonError(
      `Trailing characters after JSON document at offset ${pos}`,
    );
  }
  return result;
}
