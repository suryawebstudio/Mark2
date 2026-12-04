import Redis from "ioredis";

// ---------------------------------------------------------------------------
// Phase 2: Redis client wrapper for caching, rate limiting, and session
// metadata. Connection parameters come from environment variables:
//   MARK_REDIS_HOST, MARK_REDIS_PORT, MARK_REDIS_PASSWORD, MARK_REDIS_DB
// ---------------------------------------------------------------------------

export interface CacheOptions {
  host?: string;
  port?: number;
  password?: string;
  db?: number;
  lazyConnect?: boolean;
  maxRetriesPerRequest?: number;
}

export class Cache {
  private redis: Redis;

  constructor(options: CacheOptions = {}) {
    this.redis = new Redis({
      host: options.host ?? process.env.MARK_REDIS_HOST ?? "localhost",
      port: options.port ?? Number(process.env.MARK_REDIS_PORT) ?? 6379,
      password: options.password ?? process.env.MARK_REDIS_PASSWORD,
      db: options.db ?? Number(process.env.MARK_REDIS_DB) ?? 0,
      lazyConnect: options.lazyConnect ?? false,
      maxRetriesPerRequest: options.maxRetriesPerRequest ?? 3,
      enableOfflineQueue: false,
    });

    this.redis.on("error", (err: Error) => {
      console.error("[cache] redis error:", err.message);
    });
  }

  // ------------------------------------------------------------------
  // Generic get/set with TTL
  // ------------------------------------------------------------------

  async get(key: string): Promise<string | null> {
    return this.redis.get(key);
  }

  async set(key: string, value: string, ttlSeconds?: number): Promise<void> {
    if (ttlSeconds !== undefined) {
      await this.redis.set(key, value, "EX", ttlSeconds);
    } else {
      await this.redis.set(key, value);
    }
  }

  async del(key: string): Promise<void> {
    await this.redis.del(key);
  }

  async exists(key: string): Promise<boolean> {
    const n = await this.redis.exists(key);
    return n === 1;
  }

  async expire(key: string, seconds: number): Promise<void> {
    await this.redis.expire(key, seconds);
  }

  async incr(key: string): Promise<number> {
    return this.redis.incr(key);
  }

  // ------------------------------------------------------------------
  // JSON helpers
  // ------------------------------------------------------------------

  async getJson<T>(key: string): Promise<T | null> {
    const raw = await this.get(key);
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
  ): Promise<void> {
    await this.set(key, JSON.stringify(value), ttlSeconds);
  }

  // ------------------------------------------------------------------
  // Rate limiting (fixed-window counter)
  // ------------------------------------------------------------------

  /** Returns { remaining, resetAt } after recording one hit. */
  async rateLimitHit(key: string, windowSeconds: number, maxHits: number) {
    const now = Math.floor(Date.now() / 1000);
    const windowKey = `ratelimit:${key}:${Math.floor(now / windowSeconds)}`;
    const hits = await this.incr(windowKey);
    await this.redis.expire(windowKey, windowSeconds);

    const resetAt =
      (Math.floor(now / windowSeconds) + 1) * windowSeconds + windowSeconds;
    const remaining = Math.max(0, maxHits - hits);
    return { hits, remaining, resetAt, limited: hits > maxHits };
  }

  // ------------------------------------------------------------------
  // Session metadata (short-lived, keyed by access token)
  // ------------------------------------------------------------------

  async setSession(
    token: string,
    value: string,
    ttlSeconds: number,
  ): Promise<void> {
    await this.set(`session:${token}`, value, ttlSeconds);
  }

  async getSession(token: string): Promise<string | null> {
    return this.get(`session:${token}`);
  }

  async delSession(token: string): Promise<void> {
    await this.del(`session:${token}`);
  }

  /** Close the Redis connection. Call on shutdown. */
  async close(): Promise<void> {
    await this.redis.quit();
  }
}

/** Default singleton cache instance. */
export const defaultCache = new Cache();
