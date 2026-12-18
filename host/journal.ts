import fs from 'node:fs/promises';
import path from 'node:path';
import type { IntentJournalEntry } from '../contracts/types.js';
import { sha256Hex } from './jcs.js';

export interface IntentJournal {
  recordIntent(entry: Omit<IntentJournalEntry, 'recordedAtUtc' | 'reviewTokenSha256'> & {
    reviewToken?: string | null;
  }): Promise<IntentJournalEntry>;
  updateIntent(
    requestId: string,
    patch: Partial<Pick<IntentJournalEntry, 'status' | 'policyVersion' | 'policyHash'>>,
  ): Promise<IntentJournalEntry>;
  findByRequestId(requestId: string): Promise<IntentJournalEntry | undefined>;
  findLatestForChunk(sandboxId: string, chunkId: string): Promise<IntentJournalEntry | undefined>;
  listAll(): Promise<IntentJournalEntry[]>;
}

/**
 * Durable host-side intent journal persisted atomically (temp file + rename)
 * with 0700 directory / 0600 file permissions. Never writes raw review_token.
 */
export class FileIntentJournal implements IntentJournal {
  private readonly filePath: string;
  private entries: IntentJournalEntry[] = [];
  private loaded = false;

  constructor(filePath: string) {
    this.filePath = filePath;
  }

  private async ensureLoaded(): Promise<void> {
    if (this.loaded) return;
    try {
      const raw = await fs.readFile(this.filePath, 'utf8');
      const parsed = JSON.parse(raw) as unknown;
      if (Array.isArray(parsed)) {
        this.entries = parsed as IntentJournalEntry[];
      }
    } catch (err: unknown) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== 'ENOENT') {
        throw err;
      }
      this.entries = [];
    }
    this.loaded = true;
  }

  private async persist(): Promise<void> {
    const dir = path.dirname(this.filePath);
    await fs.mkdir(dir, { recursive: true, mode: 0o700 });
    try {
      await fs.chmod(dir, 0o700);
    } catch {
      // Best-effort on non-POSIX filesystems
    }
    const tmpPath = `${this.filePath}.tmp.${process.pid}.${Date.now()}`;
    const serialized = `${JSON.stringify(this.entries, null, 2)}\n`;
    const handle = await fs.open(tmpPath, 'w', 0o600);
    try {
      await handle.writeFile(serialized, 'utf8');
      await handle.sync();
    } finally {
      await handle.close();
    }
    await fs.rename(tmpPath, this.filePath);
    try {
      await fs.chmod(this.filePath, 0o600);
    } catch {
      // Best-effort on non-POSIX filesystems
    }
  }

  async recordIntent(
    input: Omit<IntentJournalEntry, 'recordedAtUtc' | 'reviewTokenSha256'> & {
      reviewToken?: string | null;
    },
  ): Promise<IntentJournalEntry> {
    await this.ensureLoaded();
    const { reviewToken, ...rest } = input;
    const entry: IntentJournalEntry = {
      ...rest,
      recordedAtUtc: new Date().toISOString(),
      reviewTokenSha256: reviewToken ? sha256Hex(reviewToken) : null,
    };
    this.entries.push(entry);
    await this.persist();
    return { ...entry };
  }

  async updateIntent(
    requestId: string,
    patch: Partial<Pick<IntentJournalEntry, 'status' | 'policyVersion' | 'policyHash'>>,
  ): Promise<IntentJournalEntry> {
    await this.ensureLoaded();
    const idx = this.entries.findIndex((e) => e.requestId === requestId);
    if (idx === -1) {
      throw new Error(`Intent journal entry not found for requestId=${requestId}`);
    }
    const updated: IntentJournalEntry = {
      ...this.entries[idx],
      ...patch,
    };
    this.entries[idx] = updated;
    await this.persist();
    return { ...updated };
  }

  async findByRequestId(requestId: string): Promise<IntentJournalEntry | undefined> {
    await this.ensureLoaded();
    const found = this.entries.find((e) => e.requestId === requestId);
    return found ? { ...found } : undefined;
  }

  async findLatestForChunk(sandboxId: string, chunkId: string): Promise<IntentJournalEntry | undefined> {
    await this.ensureLoaded();
    for (let i = this.entries.length - 1; i >= 0; i -= 1) {
      const e = this.entries[i];
      if (e.sandboxId === sandboxId && e.chunkId === chunkId) {
        return { ...e };
      }
    }
    return undefined;
  }

  async listAll(): Promise<IntentJournalEntry[]> {
    await this.ensureLoaded();
    return this.entries.map((e) => ({ ...e }));
  }
}

/**
 * In-memory intent journal for offline unit tests (T01-T50).
 */
export class MemoryIntentJournal implements IntentJournal {
  private readonly entries: IntentJournalEntry[] = [];

  async recordIntent(
    input: Omit<IntentJournalEntry, 'recordedAtUtc' | 'reviewTokenSha256'> & {
      reviewToken?: string | null;
    },
  ): Promise<IntentJournalEntry> {
    const { reviewToken, ...rest } = input;
    const entry: IntentJournalEntry = {
      ...rest,
      recordedAtUtc: new Date().toISOString(),
      reviewTokenSha256: reviewToken ? sha256Hex(reviewToken) : null,
    };
    this.entries.push(entry);
    return { ...entry };
  }

  async updateIntent(
    requestId: string,
    patch: Partial<Pick<IntentJournalEntry, 'status' | 'policyVersion' | 'policyHash'>>,
  ): Promise<IntentJournalEntry> {
    const idx = this.entries.findIndex((e) => e.requestId === requestId);
    if (idx === -1) {
      throw new Error(`Intent journal entry not found for requestId=${requestId}`);
    }
    const updated: IntentJournalEntry = { ...this.entries[idx], ...patch };
    this.entries[idx] = updated;
    return { ...updated };
  }

  async findByRequestId(requestId: string): Promise<IntentJournalEntry | undefined> {
    const found = this.entries.find((e) => e.requestId === requestId);
    return found ? { ...found } : undefined;
  }

  async findLatestForChunk(sandboxId: string, chunkId: string): Promise<IntentJournalEntry | undefined> {
    for (let i = this.entries.length - 1; i >= 0; i -= 1) {
      const e = this.entries[i];
      if (e.sandboxId === sandboxId && e.chunkId === chunkId) {
        return { ...e };
      }
    }
    return undefined;
  }

  async listAll(): Promise<IntentJournalEntry[]> {
    return this.entries.map((e) => ({ ...e }));
  }
}
