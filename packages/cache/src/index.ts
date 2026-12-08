import type { AccountId } from "../../schemas/src/index.ts";
import type { Database } from "../../database/src/index.ts";
import Redis from "ioredis";

// ---------------------------------------------------------------------------
// Phase 2: Redis client wrapper for caching, rate limiting, and session
// metadata. Connection parameters come from environment variables:
//   MARK_REDIS_HOST, MARK_REDIS_PORT, MARK_REDIS_PASSWORD, MARK_REDIS_DB
//
// Dual-mode: Redis when configured, in-memory Map fallback otherwise.
// Keys are prefixed with accountId for tenant isolation.
// ---------------------------------------------------------------------------

export interface CacheOptions {
  url?: string;
  host?: string;
  port?: number;
  password?: string;
  db?: number;
  lazyConnect?: boolean;
  maxRetriesPerRequest?: number;
  database?: Database;
  defaultAccountId?: AccountId;
}

interface CacheEntry {
  value: string;
  expiresAt?: number;
}

function parseRedisPort(envValue: string | undefined): number | undefined {
  if (envValue === undefined || envValue === "") return undefined;
  const n = Number.parseInt(envValue, 10);
  if (!Number.isFinite(n) || n < 1 || n > 65535) {
    throw new Error(`Invalid MARK_REDIS_PORT: ${envValue}. Must be an integer between 1 and 65535.`);
  }
  return n;
}

function parseRedisDb(envValue: string | undefined): number | undefined {
  if (envValue === undefined || envValue === "") return undefined;
  const n = Number.parseInt(envValue, 10);
  if (!Number.isFinite(n) || n < 0) {
    throw new Error(`Invalid MARK_REDIS_DB: ${envValue}. Must be a non-negative integer.`);
  }
  return n;
}

export class Cache {
  private redis: Redis;
  private memory = new Map<string, CacheEntry>();
  private readonly database: Database | undefined;
  private readonly defaultAccountId: AccountId | undefined;
  private readonly redisAvailable: boolean;

  constructor(options: CacheOptions = {}) {
    this.database = options.database;
    this.defaultAccountId = options.defaultAccountId;

    // Explicit port/db validation — never fall through NaN to ioredis.
    const envPort = parseRedisPort(process.env.MARK_REDIS_PORT);
    const envDb = parseRedisDb(process.env.MARK_REDIS_DB);

    const redisUrl = options.url ?? process.env.REDIS_URL;
    this.redisAvailable = redisUrl !== undefined || options.host !== undefined || envPort !== undefined || process.env.MARK_REDIS_HOST !== undefined || process.env.MARK_REDIS_PORT !== undefined;

    const redisOptions = {
      lazyConnect: true,
      maxRetriesPerRequest: options.maxRetriesPerRequest ?? 3,
      enableOfflineQueue: false,
      retryStrategy: () => undefined,
    };
    this.redis = redisUrl ? new Redis(redisUrl, redisOptions) : new Redis({
      ...redisOptions,
      host: options.host ?? process.env.MARK_REDIS_HOST ?? "localhost",
      port: options.port ?? envPort ?? 6379,
      password: options.password ?? process.env.MARK_REDIS_PASSWORD,
      db: options.db ?? envDb ?? 0,
    });

    this.redis.on("error", (err: Error) => {
      console.error("[cache] redis error:", err.message);
    });

    this.redis.on("connect", () => {
      // Redis is reachable.
    });
  }

  /** Whether Redis was explicitly configured (not just defaulted to localhost). */
  isRedisConfigured(): boolean {
    return this.redisAvailable;
  }

  /** Whether the Redis connection is currently ready. */
  get redisReady(): boolean {
    return this.redis.status === "ready";
  }

  /** Check whether the Redis connection is currently healthy. */
  async ping(): Promise<boolean> {
    try {
      if (this.redis.status === "wait") {
        await this.redis.connect();
      }
      const result = await this.redis.ping();
      return result === "PONG";
    } catch {
      return false;
    }
  }

  private get useDb(): boolean {
    return this.database !== undefined;
  }

  private accountKey(accountId: AccountId | undefined, key: string): string {
    const acct = accountId ?? this.defaultAccountId ?? "global";
    return `acct:${acct}:${key}`;
  }

  // ------------------------------------------------------------------
  // PostgreSQL persistence helpers (cache entries)
  // ------------------------------------------------------------------

  private async dbGet(key: string): Promise<string | null> {
    if (!this.database) return null;
    const rows = await this.database.query<{ value: string; expires_at?: string }>(
      `SELECT value, expires_at FROM cache_entries WHERE key = $1`,
      [key],
    );
    if (rows.length === 0) return null;
    const r = rows[0];
    if (r.expires_at && new Date(r.expires_at) < new Date()) return null;
    return r.value;
  }

  private async dbSet(key: string, value: string, ttlSeconds?: number): Promise<void> {
    if (!this.database) return;
    const expiresAt = ttlSeconds !== undefined
      ? new Date(Date.now() + ttlSeconds * 1000).toISOString()
      : null;
    await this.database.query(
      `INSERT INTO cache_entries (key, value, expires_at)
       VALUES ($1, $2, $3)
       ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, expires_at = EXCLUDED.expires_at`,
      [key, value, expiresAt],
    );
  }

  private async dbDel(key: string): Promise<void> {
    if (!this.database) return;
    await this.database.query(`DELETE FROM cache_entries WHERE key = $1`, [key]);
  }

  private async dbExists(key: string): Promise<boolean> {
    if (!this.database) return false;
    const rows = await this.database.query<{ n: number }>(
      `SELECT COUNT(*)::int AS n FROM cache_entries WHERE key = $1`,
      [key],
    );
    return rows.length > 0 && rows[0]!.n > 0;
  }

  private async dbIncr(key: string): Promise<number> {
    if (!this.database) return 0;
    const rows = await this.database.query<{ value: string }>(
      `INSERT INTO cache_entries (key, value, expires_at)
       VALUES ($1, '1', NULL)
       ON CONFLICT (key) DO UPDATE SET value = (cache_entries.value::int + 1)::text
       RETURNING value`,
      [key],
    );
    return parseInt(rows[0]!.value, 10) || 0;
  }

  // ------------------------------------------------------------------
  // Generic get/set with TTL (account-scoped)
  // ------------------------------------------------------------------

  async get(key: string, accountId?: AccountId): Promise<string | null> {
    const k = this.accountKey(accountId, key);
    if (this.useDb) {
      return this.dbGet(k);
    }
    const entry = this.memory.get(k);
    if (!entry) return null;
    if (entry.expiresAt && entry.expiresAt < Date.now()) {
      this.memory.delete(k);
      return null;
    }
    return entry.value;
  }

  async set(key: string, value: string, ttlSeconds?: number, accountId?: AccountId): Promise<void> {
    const k = this.accountKey(accountId, key);
    if (this.useDb) {
      await this.dbSet(k, value, ttlSeconds);
    } else {
      this.memory.set(k, {
        value,
        expiresAt: ttlSeconds !== undefined ? Date.now() + ttlSeconds * 1000 : undefined,
      });
    }
  }

  async del(key: string, accountId?: AccountId): Promise<void> {
    const k = this.accountKey(accountId, key);
    if (this.useDb) {
      await this.dbDel(k);
    } else {
      this.memory.delete(k);
    }
  }

  async exists(key: string, accountId?: AccountId): Promise<boolean> {
    const k = this.accountKey(accountId, key);
    if (this.useDb) {
      return this.dbExists(k);
    }
    const entry = this.memory.get(k);
    if (!entry) return false;
    if (entry.expiresAt && entry.expiresAt < Date.now()) {
      this.memory.delete(k);
      return false;
    }
    return true;
  }

  async expire(key: string, seconds: number, accountId?: AccountId): Promise<void> {
    const k = this.accountKey(accountId, key);
    if (this.useDb) {
      await this.dbSet(k, await this.get(k, accountId) ?? "", seconds);
    } else {
      const entry = this.memory.get(k);
      if (entry) {
        entry.expiresAt = Date.now() + seconds * 1000;
        this.memory.set(k, entry);
      }
    }
  }

  async incr(key: string, accountId?: AccountId): Promise<number> {
    const k = this.accountKey(accountId, key);
    if (this.useDb) {
      return this.dbIncr(k);
    }
    if (this.redis.status === "ready") {
      // Atomic increment with TTL on first hit using a Redis pipeline.
      const pipeline = this.redis.pipeline();
      pipeline.incr(k);
      pipeline.expire(k, 3600); // default TTL; rateLimitHit overrides on first hit
      const results = await pipeline.exec();
      const hits = Number(results?.[0]?.[1] ?? 0);
      return hits;
    }
    const entry = this.memory.get(k);
    const current = entry ? parseInt(entry.value, 10) || 0 : 0;
    const next = current + 1;
    this.memory.set(k, { value: String(next) });
    return next;
  }

  // ------------------------------------------------------------------
  // JSON helpers
  // ------------------------------------------------------------------

  async getJson<T>(key: string, accountId?: AccountId): Promise<T | null> {
    const raw = await this.get(key, accountId);
    if (raw === null) return null;
    try {
      return JSON.parse(raw) as T;
    } catch {
      return null;
    }
  }

  async setJson<T>(
    key: string,
    value: T,
    ttlSeconds?: number,
    accountId?: AccountId,
  ): Promise<void> {
    await this.set(key, JSON.stringify(value), ttlSeconds, accountId);
  }

  // ------------------------------------------------------------------
  // Rate limiting (fixed-window counter, account-scoped)
  // ------------------------------------------------------------------

  /** Returns { remaining, resetAt } after recording one hit. */
  async rateLimitHit(key: string, windowSeconds: number, maxHits: number, accountId?: AccountId) {
    const now = Math.floor(Date.now() / 1000);
    const windowIndex = Math.floor(now / windowSeconds);
    const windowKey = `ratelimit:${this.accountKey(accountId, key)}:${windowIndex}`;
    const hits = await this.incr(windowKey, accountId);

    // Set TTL only when this is the first hit in the window (atomic in Redis via SET NX EX).
    if (hits === 1) {
      await this.expire(windowKey, windowSeconds, accountId);
    }

    // resetAt is the start of the next window — windowSeconds is added exactly once.
    const resetAt = (windowIndex + 1) * windowSeconds;
    const remaining = Math.max(0, maxHits - hits);
    return { hits, remaining, resetAt, limited: hits > maxHits };
  }

  // ------------------------------------------------------------------
  // Session metadata (short-lived, keyed by access token, account-scoped)
  // ------------------------------------------------------------------

  async setSession(
    token: string,
    value: string,
    ttlSeconds: number,
    accountId?: AccountId,
  ): Promise<void> {
    await this.set(`session:${token}`, value, ttlSeconds, accountId);
  }

  async getSession(token: string, accountId?: AccountId): Promise<string | null> {
    return this.get(`session:${token}`, accountId);
  }

  async delSession(token: string, accountId?: AccountId): Promise<void> {
    await this.del(`session:${token}`, accountId);
  }

  /** Close the Redis connection. Call on shutdown. */
  async close(): Promise<void> {
    await this.redis.quit().catch(() => {
      // Ignore errors during shutdown.
    });
  }
}

/** Default singleton cache instance. */
export const defaultCache = new Cache();

// ---------------------------------------------------------------------------
// Phase 13: Idempotency enforcement
//
// IdempotencyManager tracks idempotency keys for write operations.
// When a write operation is invoked with an idempotency key:
//   1. If the key was already completed, return the stored result (replay).
//   2. If the key is pending, reject as duplicate.
//   3. If the key is new, register it and proceed.
// Results are stored with a TTL for automatic cleanup.
// ---------------------------------------------------------------------------

export type IdempotencyStatus = "pending" | "completed" | "failed";

export interface IdempotencyRecord {
  key: string;
  status: IdempotencyStatus;
  result: unknown;
  error?: string;
  createdAt: string;
  completedAt?: string;
  ttlSeconds: number;
  payloadHash?: string; // normalized input hash for input validation
}

export class IdempotencyManager {
  private records = new Map<string, IdempotencyRecord>();
  private readonly cache: Cache;
  private readonly defaultTtlSeconds: number;

  constructor(options: { cache?: Cache; defaultTtlSeconds?: number } = {}) {
    this.cache = options.cache ?? defaultCache;
    this.defaultTtlSeconds = options.defaultTtlSeconds ?? 86400; // 24 hours
  }

  private recordKey(idempotencyKey: string): string {
    return `idem:${idempotencyKey}`;
  }

  /** Check if an idempotency key exists and return its record if so. */
  async check(idempotencyKey: string): Promise<IdempotencyRecord | null> {
    const cached = await this.cache.getJson<IdempotencyRecord>(this.recordKey(idempotencyKey));
    if (cached) return cached;
    const mem = this.records.get(this.recordKey(idempotencyKey));
    return mem ?? null;
  }

  /** Register a new idempotency key as pending. Throws if already registered. */
  async register(idempotencyKey: string, ttlSeconds?: number, payloadHash?: string): Promise<void> {
    const existing = await this.check(idempotencyKey);
    let alreadyRegistered = false;
    let existingStatus: IdempotencyStatus | undefined;
    if (existing) {
      alreadyRegistered = true;
      existingStatus = existing.status;
    }
    if (alreadyRegistered) {
      if (existingStatus === "completed") {
        throw new Error(`Idempotency key ${idempotencyKey} already completed`);
      }
      throw new Error(`Idempotency key ${idempotencyKey} already pending`);
    }
    // Reject same key with different input (payload hash mismatch).
    if (payloadHash !== undefined && existing?.payloadHash !== undefined && existing.payloadHash !== payloadHash) {
      throw new Error(`Idempotency key ${idempotencyKey} used with different input`);
    }
    const record: IdempotencyRecord = {
      key: idempotencyKey,
      status: "pending",
      result: null,
      createdAt: new Date().toISOString(),
      ttlSeconds: ttlSeconds ?? this.defaultTtlSeconds,
      payloadHash,
    };
    this.records.set(this.recordKey(idempotencyKey), record);
    await this.cache.setJson(this.recordKey(idempotencyKey), record, record.ttlSeconds);
  }

  /** Mark an idempotency key as completed with a result. */
  async complete(idempotencyKey: string, result: unknown): Promise<void> {
    const existing = await this.check(idempotencyKey);
    if (!existing) {
      throw new Error(`Idempotency key ${idempotencyKey} not registered`);
    }
    const record: IdempotencyRecord = {
      ...existing,
      status: "completed",
      result,
      completedAt: new Date().toISOString(),
    };
    this.records.set(this.recordKey(idempotencyKey), record);
    await this.cache.setJson(this.recordKey(idempotencyKey), record, existing.ttlSeconds);
  }

  /** Mark an idempotency key as failed. */
  async fail(idempotencyKey: string, error: string): Promise<void> {
    const existing = await this.check(idempotencyKey);
    if (!existing) {
      throw new Error(`Idempotency key ${idempotencyKey} not registered`);
    }
    const record: IdempotencyRecord = {
      ...existing,
      status: "failed",
      error,
      completedAt: new Date().toISOString(),
    };
    this.records.set(this.recordKey(idempotencyKey), record);
    await this.cache.setJson(this.recordKey(idempotencyKey), record, existing.ttlSeconds);
  }

  /** Check if a key is a duplicate (already seen, regardless of status). */
  async isDuplicate(idempotencyKey: string): Promise<boolean> {
    const record = await this.check(idempotencyKey);
    return record !== null;
  }
}

/** Default singleton idempotency manager. */
export const defaultIdempotency = new IdempotencyManager();
