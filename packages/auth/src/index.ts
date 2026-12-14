import {
  randomUUID,
  randomBytes,
  scrypt as scryptCb,
  createHash,
  timingSafeEqual,
} from "crypto";
import { promisify } from "util";
import type {
  UserId,
  DeviceId,
  AccountId,
  IntegrationId,
} from "../../schemas/src/index.ts";
import { defaultDatabase } from "../../database/src/index.ts";
import type { Database } from "../../database/src/index.ts";
import { defaultCache } from "../../cache/src/index.ts";
import type { Cache } from "../../cache/src/index.ts";

const scrypt = promisify(scryptCb);

// ---------------------------------------------------------------------------
// Phase 1+2 security constants
// ---------------------------------------------------------------------------

/** Access (session) tokens are short-lived: 15 minutes. */
const ACCESS_TTL_MS = 15 * 60 * 1000;
/** Refresh tokens rotate: 7 days. */
const REFRESH_TTL_MS = 7 * 24 * 60 * 60 * 1000;
/** Out-of-band pairing codes expire after 10 minutes. */
const PAIRING_CODE_TTL_MS = 10 * 60 * 1000;
/** Max failed login attempts before lockout. */
const MAX_LOGIN_ATTEMPTS = 5;
/** Lockout duration after max failed attempts: 15 minutes. */
const LOCKOUT_MS = 15 * 60 * 1000;
/** Password reset links expire after 30 minutes. */
const PASSWORD_RESET_TTL_MS = 30 * 60 * 1000;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type AccountType = "personal" | "business" | "organization";

export interface User {
  id: UserId;
  email: string;
  /** scrypt hash — never plaintext, never logged. */
  passwordHash: string;
  accountType: AccountType;
  /** The account this user belongs to (tenant boundary). */
  accountId: AccountId;
  createdAt: string;
  updatedAt: string;
}

export interface Session {
  /** Opaque access token value (also the session id). */
  id: string;
  userId: UserId;
  accountId: AccountId;
  deviceId: DeviceId;
  createdAt: string;
  expiresAt: string;
}

export interface RefreshTokenRecord {
  id: string;
  userId: UserId;
  deviceId: DeviceId;
  /** SHA-256 hash of the plaintext refresh token — never stored plaintext. */
  tokenHash: string;
  createdAt: string;
  expiresAt: string;
  revokedAt: string | null;
  /** Rotation chain: id of the token that replaced this one. */
  replacedBy: string | null;
}

interface PasswordResetRecord {
  userId: UserId;
  expiresAt: string;
  usedAt: string | null;
}

export interface Device {
  id: DeviceId;
  userId: UserId;
  accountId: AccountId;
  platform: string;
  publicKey: string | null;
  capabilities: string[];
  lastSeenAt: string | null;
  revoked: boolean;
  revokedAt: string | null;
  /** Out-of-band pairing code (null once paired). */
  pairingCode: string | null;
  pairingCodeExpiresAt: string | null;
  pairedAt: string | null;
  trusted: boolean;
  createdAt?: string;
}

export interface IntegrationToken {
  integrationId: IntegrationId;
  userId: UserId;
  accountId: AccountId;
  provider: string;
  scopes: string[];
  /** Placeholder for provider token encrypted at rest (Phase 2: DB encryption). */
  encryptedToken: string | null;
  expiresAt: string | null;
  refreshedAt: string | null;
  revokedAt: string | null;
}

export interface AuthContext {
  userId: UserId;
  accountId: AccountId;
  deviceId: DeviceId;
  session: Session;
}

export interface LoginResult {
  accessToken: string;
  expiresAt: string;
  refreshToken: string;
  user: Omit<User, "passwordHash">;
}

export interface RegisterResult {
  user: Omit<User, "passwordHash">;
  accessToken: string;
  expiresAt: string;
  refreshToken: string;
}

// ---------------------------------------------------------------------------
// Crypto helpers (no external dependencies; Node built-ins only)
// ---------------------------------------------------------------------------

function nowIso(): string {
  return new Date().toISOString();
}

async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16).toString("hex");
  const derived = (await scrypt(password, salt, 64)) as Buffer;
  return `${salt}:${derived.toString("hex")}`;
}

async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const separator = stored.lastIndexOf(":");
  if (separator <= 0) return false;
  const salt = stored.slice(0, separator);
  const hash = stored.slice(separator + 1);
  const derived = (await scrypt(password, salt, 64)) as Buffer;
  const expected = Buffer.from(hash, "hex");
  if (derived.length !== expected.length) return false;
  return timingSafeEqual(derived, expected);
}

/** Hash an opaque token before persistence (we never store plaintext tokens). */
function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

function generateAccessToken(): string {
  return `access_${randomUUID()}`;
}

function generateRefreshToken(): string {
  return `refresh_${randomUUID()}`;
}

function generatePairingCode(): string {
  // 6-digit numeric code for out-of-band device pairing. Uses the CSPRNG
  // (crypto.randomBytes) instead of Math.random so codes cannot be predicted.
  const bytes = randomBytes(6);
  return Array.from(bytes, (b) => String(b % 10)).join("");
}

// ---------------------------------------------------------------------------
// AuthServiceOptions — accepts optional Database (PostgreSQL) and Cache
// (Redis) backing stores. When omitted, in-memory Maps are used (tests /
// local dev without a database). Phase 2: production uses PostgreSQL + Redis.
// ---------------------------------------------------------------------------

export interface AuthServiceOptions {
  accessTtlMs?: number;
  refreshTtlMs?: number;
  database?: Database;
  cache?: Cache;
}

// ---------------------------------------------------------------------------
// AuthService — server-side identity & session store.
// Dual-mode: PostgreSQL + Redis when provided, in-memory Maps otherwise.
// ---------------------------------------------------------------------------

export class AuthService {
  private readonly accessTtlMs: number;
  private readonly refreshTtlMs: number;
  private readonly database: Database | undefined;
  private readonly cache: Cache | undefined;

  // In-memory fallback stores (used when no Database/Cache is provided).
  private users = new Map<string, User>();
  private usersByEmail = new Map<string, string>(); // email -> userId
  private sessions = new Map<string, Session>(); // accessToken -> Session
  private sessionsByUser = new Map<string, string[]>(); // userId -> accessTokens
  private refreshTokens = new Map<string, RefreshTokenRecord>(); // tokenHash -> record
  private refreshByUser = new Map<string, string[]>(); // userId -> tokenHashes
  private devices = new Map<string, Device>(); // deviceId -> Device
  private devicesByUser = new Map<string, string[]>(); // userId -> deviceIds
  private integrationTokens = new Map<string, IntegrationToken>(); // "userId:provider" -> token
  private rateLimits = new Map<string, { attempts: number; lockedUntil: number | null }>();
  private passwordResetTokens = new Map<string, PasswordResetRecord>(); // SHA-256 token hash -> record

  constructor(options: AuthServiceOptions = {}) {
    this.accessTtlMs = options.accessTtlMs ?? ACCESS_TTL_MS;
    this.refreshTtlMs = options.refreshTtlMs ?? REFRESH_TTL_MS;
    this.database = options.database;
    this.cache = options.cache;
  }

  // ------------------------------------------------------------------
  // Persistence helpers (PostgreSQL + Redis, with in-memory fallback)
  // ------------------------------------------------------------------

  private get useDb(): boolean {
    return this.database !== undefined;
  }

  private get useCache(): boolean {
    return this.cache !== undefined;
  }

  // ---- Users ----

  private async dbCreateUser(user: User): Promise<void> {
    if (!this.database) return;
    // Ensure the account exists first (users FK references accounts).
    await this.database.query(
      `INSERT INTO accounts (id, type) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING`,
      [user.accountId, user.accountType],
    );
    await this.database.query(
      `INSERT INTO users (id, account_id, email, password_hash, account_type, created_at, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [user.id, user.accountId, user.email, user.passwordHash, user.accountType, user.createdAt, user.updatedAt],
    );
  }

  private async dbFindUserByEmail(email: string): Promise<User | null> {
    if (!this.database) return null;
    const rows = await this.database.query<User & { account_id: string }>(
      `SELECT id, account_id AS "accountId", email, password_hash AS "passwordHash", account_type AS "accountType",
              created_at AS "createdAt", updated_at AS "updatedAt"
       FROM users WHERE email = $1`,
      [email],
    );
    if (rows.length === 0) return null;
    return this.rowToUser(rows[0]);
  }

  private async dbGetUser(userId: UserId): Promise<User | null> {
    if (!this.database) return null;
    const rows = await this.database.query<User & { account_id: string }>(
      `SELECT id, account_id AS "accountId", email, password_hash AS "passwordHash", account_type AS "accountType",
              created_at AS "createdAt", updated_at AS "updatedAt"
       FROM users WHERE id = $1`,
      [userId],
    );
    if (rows.length === 0) return null;
    return this.rowToUser(rows[0]);
  }

  private rowToUser(row: any): User {
    return {
      id: row.id as UserId,
      email: row.email,
      passwordHash: row.passwordHash,
      accountType: row.accountType as AccountType,
      accountId: row.accountId as AccountId,
      createdAt: row.createdAt,
      updatedAt: row.updatedAt,
    };
  }

  // ---- Sessions ----

  private async dbCreateSession(session: Session): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO sessions (id, user_id, account_id, device_id, created_at, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [session.id, session.userId, session.accountId, session.deviceId, session.createdAt, session.expiresAt],
    );
  }

  private async dbGetSession(accessToken: string): Promise<Session | null> {
    if (!this.database) return null;
    const rows = await this.database.query<Session & { device_id: string }>(
      `SELECT id, user_id AS "userId", account_id AS "accountId", device_id AS "deviceId",
              created_at AS "createdAt", expires_at AS "expiresAt"
       FROM sessions WHERE id = $1`,
      [accessToken],
    );
    if (rows.length === 0) return null;
    return this.rowToSession(rows[0]);
  }

  private async dbRevokeSession(accessToken: string): Promise<boolean> {
    if (!this.database) return false;
    const result = await this.database.query<{ id: string }>(
      `DELETE FROM sessions WHERE id = $1 RETURNING id`,
      [accessToken],
    );
    return result.length > 0;
  }

  private async dbRevokeAllSessions(userId: UserId): Promise<number> {
    if (!this.database) return 0;
    const result = await this.database.query<{ id: string }>(
      `DELETE FROM sessions WHERE user_id = $1 RETURNING id`,
      [userId],
    );
    return result.length;
  }

  private rowToSession(row: any): Session {
    return {
      id: row.id,
      userId: row.userId as UserId,
      accountId: row.accountId as AccountId,
      deviceId: row.deviceId as DeviceId,
      createdAt: row.createdAt,
      expiresAt: row.expiresAt,
    };
  }

  // ---- Refresh tokens ----

  private async dbCreateRefreshToken(record: RefreshTokenRecord): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO refresh_tokens (id, user_id, device_id, token_hash, created_at, expires_at, revoked_at, replaced_by)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      [
        record.id,
        record.userId,
        record.deviceId,
        record.tokenHash,
        record.createdAt,
        record.expiresAt,
        record.revokedAt,
        record.replacedBy,
      ],
    );
  }

  private async dbGetRefreshToken(tokenHash: string): Promise<RefreshTokenRecord | null> {
    if (!this.database) return null;
    const rows = await this.database.query<RefreshTokenRecord & {
      user_id: string; device_id: string;
    }>(
      `SELECT id, user_id AS "userId", device_id AS "deviceId", token_hash AS "tokenHash",
              created_at AS "createdAt", expires_at AS "expiresAt", revoked_at AS "revokedAt",
              replaced_by AS "replacedBy"
       FROM refresh_tokens WHERE token_hash = $1`,
      [tokenHash],
    );
    if (rows.length === 0) return null;
    return this.rowToRefreshToken(rows[0]);
  }

  private async dbRevokeRefreshToken(tokenHash: string): Promise<boolean> {
    if (!this.database) return false;
    const result = await this.database.query<{ id: string }>(
      `UPDATE refresh_tokens SET revoked_at = $1
       WHERE token_hash = $2 AND revoked_at IS NULL
       RETURNING id`,
      [nowIso(), tokenHash],
    );
    return result.length > 0;
  }

  private async dbRevokeAllRefreshTokens(userId: UserId): Promise<number> {
    if (!this.database) return 0;
    const result = await this.database.query<{ id: string }>(
      `UPDATE refresh_tokens SET revoked_at = $1
       WHERE user_id = $2 AND revoked_at IS NULL
       RETURNING id`,
      [nowIso(), userId],
    );
    return result.length;
  }

  private async dbRevokeDeviceRefreshTokens(userId: UserId, deviceId: DeviceId): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `UPDATE refresh_tokens SET revoked_at = $1 WHERE user_id = $2 AND device_id = $3 AND revoked_at IS NULL`,
      [nowIso(), userId, deviceId],
    );
  }

  private rowToRefreshToken(row: any): RefreshTokenRecord {
    return {
      id: row.id,
      userId: row.userId as UserId,
      deviceId: row.deviceId as DeviceId,
      tokenHash: row.tokenHash,
      createdAt: row.createdAt,
      expiresAt: row.expiresAt,
      revokedAt: row.revokedAt,
      replacedBy: row.replacedBy,
    };
  }

  // ---- Devices ----

  private async dbCreateDevice(device: Device): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO devices (id, user_id, account_id, platform, public_key, capabilities, last_seen_at,
               revoked, revoked_at, pairing_code, pairing_code_expires_at, paired_at, trusted, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
      [
        device.id, device.userId, device.accountId, device.platform, device.publicKey,
        JSON.stringify(device.capabilities), device.lastSeenAt, device.revoked, device.revokedAt,
        device.pairingCode, device.pairingCodeExpiresAt, device.pairedAt, device.trusted, device.createdAt ??
          nowIso(),
      ],
    );
  }

  private async dbGetDevice(deviceId: DeviceId): Promise<Device | null> {
    if (!this.database) return null;
    const rows = await this.database.query<Device & {
      user_id: string; account_id: string;
    }>(
      `SELECT id, user_id AS "userId", account_id AS "accountId", platform, public_key AS "publicKey",
              capabilities, last_seen_at AS "lastSeenAt", revoked, revoked_at AS "revokedAt",
              pairing_code AS "pairingCode", pairing_code_expires_at AS "pairingCodeExpiresAt",
              paired_at AS "pairedAt", trusted
       FROM devices WHERE id = $1`,
      [deviceId],
    );
    if (rows.length === 0) return null;
    return this.rowToDevice(rows[0]);
  }

  private async dbUpdateDevice(device: Device): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `UPDATE devices SET user_id=$2, account_id=$3, platform=$4, public_key=$5, capabilities=$6,
               last_seen_at=$7, revoked=$8, revoked_at=$9, pairing_code=$10,
               pairing_code_expires_at=$11, paired_at=$12, trusted=$13
       WHERE id = $1`,
      [
        device.id, device.userId, device.accountId, device.platform, device.publicKey,
        JSON.stringify(device.capabilities), device.lastSeenAt, device.revoked, device.revokedAt,
        device.pairingCode, device.pairingCodeExpiresAt, device.pairedAt, device.trusted,
      ],
    );
  }

  private async dbListDevices(userId: UserId): Promise<Device[]> {
    if (!this.database) return [];
    const rows = await this.database.query<Device & {
      user_id: string; account_id: string;
    }>(
      `SELECT id, user_id AS "userId", account_id AS "accountId", platform, public_key AS "publicKey",
              capabilities, last_seen_at AS "lastSeenAt", revoked, revoked_at AS "revokedAt",
              pairing_code AS "pairingCode", pairing_code_expires_at AS "pairingCodeExpiresAt",
              paired_at AS "pairedAt", trusted
       FROM devices WHERE user_id = $1`,
      [userId],
    );
    return rows.map((r) => this.rowToDevice(r));
  }

  private async dbRevokeDevice(deviceId: DeviceId): Promise<boolean> {
    if (!this.database) return false;
    await this.database.query(
      `UPDATE devices SET revoked = TRUE, revoked_at = $2, trusted = FALSE,
               pairing_code = NULL, pairing_code_expires_at = NULL
       WHERE id = $1`,
      [deviceId, nowIso()],
    );
    return true;
  }

  private rowToDevice(row: any): Device {
    return {
      id: row.id as DeviceId,
      userId: row.userId as UserId,
      accountId: row.accountId as AccountId,
      platform: row.platform,
      publicKey: row.publicKey,
      capabilities: Array.isArray(row.capabilities) ? row.capabilities : JSON.parse(row.capabilities ?? "[]"),
      lastSeenAt: row.lastSeenAt,
      revoked: row.revoked,
      revokedAt: row.revokedAt,
      pairingCode: row.pairingCode,
      pairingCodeExpiresAt: row.pairingCodeExpiresAt,
      pairedAt: row.pairedAt,
      trusted: row.trusted,
    };
  }

  // ---- Integration tokens ----

  private async dbStoreIntegrationToken(token: IntegrationToken): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO integration_tokens (id, user_id, account_id, provider, scopes, encrypted_token,
               expires_at, refreshed_at, revoked_at, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
       ON CONFLICT (user_id, provider) DO UPDATE SET
         account_id = EXCLUDED.account_id,
         scopes = EXCLUDED.scopes,
         encrypted_token = EXCLUDED.encrypted_token,
         expires_at = EXCLUDED.expires_at,
         refreshed_at = EXCLUDED.refreshed_at,
         revoked_at = EXCLUDED.revoked_at`,
      [
        randomUUID(),
        token.userId,
        token.accountId,
        token.provider,
        JSON.stringify(token.scopes),
        token.encryptedToken,
        token.expiresAt,
        token.refreshedAt,
        token.revokedAt,
        nowIso(),
      ],
    );
  }

  private async dbGetIntegrationToken(userId: UserId, provider: string): Promise<IntegrationToken | null> {
    if (!this.database) return null;
    const rows = await this.database.query<IntegrationToken & { user_id: string }>(
      `SELECT id, user_id AS "userId", account_id AS "accountId", provider, scopes, encrypted_token AS "encryptedToken",
              expires_at AS "expiresAt", refreshed_at AS "refreshedAt", revoked_at AS "revokedAt"
       FROM integration_tokens WHERE user_id = $1 AND provider = $2`,
      [userId, provider],
    );
    if (rows.length === 0) return null;
    return this.rowToIntegrationToken(rows[0]);
  }

  private async dbRevokeIntegrationToken(userId: UserId, provider: string): Promise<boolean> {
    if (!this.database) return false;
    await this.database.query(
      `UPDATE integration_tokens SET revoked_at = $1 WHERE user_id = $2 AND provider = $3 AND revoked_at IS NULL`,
      [nowIso(), userId, provider],
    );
    return true;
  }

  private async dbListIntegrationTokens(userId: UserId): Promise<IntegrationToken[]> {
    if (!this.database) return [];
    const rows = await this.database.query<IntegrationToken & { user_id: string }>(
      `SELECT id, user_id AS "userId", account_id AS "accountId", provider, scopes, encrypted_token AS "encryptedToken",
              expires_at AS "expiresAt", refreshed_at AS "refreshedAt", revoked_at AS "revokedAt"
       FROM integration_tokens WHERE user_id = $1`,
      [userId],
    );
    return rows.map((r) => this.rowToIntegrationToken(r));
  }

  private rowToIntegrationToken(row: any): IntegrationToken {
    return {
      integrationId: row.id as IntegrationId,
      userId: row.userId as UserId,
      accountId: row.accountId as AccountId,
      provider: row.provider,
      scopes: Array.isArray(row.scopes) ? row.scopes : JSON.parse(row.scopes ?? "[]"),
      encryptedToken: row.encryptedToken,
      expiresAt: row.expiresAt,
      refreshedAt: row.refreshedAt,
      revokedAt: row.revokedAt,
    };
  }

  // ---- Rate limiting ----

  private async dbIsRateLimited(key: string): Promise<boolean> {
    if (!this.cache) return this.memIsRateLimited(key);
    // Redis fixed-window: check if the current window is locked.
    const now = Math.floor(Date.now() / 1000);
    const windowKey = `ratelimit:${key}:${Math.floor(now / (LOCKOUT_MS / 1000))}`;
    const hits = await this.cache.get(windowKey);
    const hitCount = hits ? parseInt(hits, 10) : 0;
    return hitCount >= MAX_LOGIN_ATTEMPTS;
  }

  private async dbRecordFailedAttempt(key: string): Promise<void> {
    if (!this.cache) {
      this.memRecordFailedAttempt(key);
      return;
    }
    const now = Math.floor(Date.now() / 1000);
    const windowSeconds = Math.floor(LOCKOUT_MS / 1000);
    const windowKey = `ratelimit:${key}:${Math.floor(now / windowSeconds)}`;
    const current = await this.cache.get(windowKey);
    const hits = (current ? parseInt(current, 10) : 0) + 1;
    await this.cache.set(windowKey, String(hits), windowSeconds);
    // Set a lockout key that expires after lockout duration.
    if (hits >= MAX_LOGIN_ATTEMPTS) {
      await this.cache.set(`lockout:${key}`, "1", Math.floor(LOCKOUT_MS / 1000));
    }
  }

  private async dbClearFailedAttempts(key: string): Promise<void> {
    if (!this.cache) {
      this.memClearFailedAttempts(key);
      return;
    }
    // Clear all windows for this key by deleting the lockout and current window.
    await this.cache.del(`lockout:${key}`);
    const now = Math.floor(Date.now() / 1000);
    const windowSeconds = Math.floor(LOCKOUT_MS / 1000);
    await this.cache.del(`ratelimit:${key}:${Math.floor(now / windowSeconds)}`);
  }

  private async dbRateLimitKey(key: string): Promise<{ locked: boolean; limited: boolean }> {
    if (!this.cache) return { locked: this.memIsRateLimited(key), limited: this.memIsRateLimited(key) };
    const lockout = await this.cache.get(`lockout:${key}`);
    const locked = lockout !== null;
    return { locked, limited: locked };
  }

  // ---- In-memory fallback methods ----

  private memIsRateLimited(key: string): boolean {
    const info = this.rateLimits.get(key);
    if (!info) return false;
    if (info.lockedUntil !== null && Date.now() < info.lockedUntil) return true;
    if (info.lockedUntil !== null && Date.now() >= info.lockedUntil) {
      this.rateLimits.delete(key);
      return false;
    }
    return false;
  }

  private memRecordFailedAttempt(key: string): void {
    const info = this.rateLimits.get(key) ?? { attempts: 0, lockedUntil: null };
    info.attempts += 1;
    if (info.attempts >= MAX_LOGIN_ATTEMPTS) {
      info.lockedUntil = Date.now() + LOCKOUT_MS;
    }
    this.rateLimits.set(key, info);
  }

  private memClearFailedAttempts(key: string): void {
    this.rateLimits.delete(key);
  }

  // ------------------------------------------------------------------
  // User registration
  // ------------------------------------------------------------------

  async register(input: {
    email: string;
    password: string;
    accountType?: AccountType;
  }): Promise<RegisterResult> {
    const email = input.email.toLowerCase().trim();
    if (!email || !input.password) {
      throw new Error("Email and password are required");
    }

    if (this.useDb) {
      const existing = await this.dbFindUserByEmail(email);
      if (existing) throw new Error("User already registered");

      const userId = randomUUID() as UserId;
      const accountId = randomUUID() as AccountId;
      const passwordHash = await hashPassword(input.password);
      const now = nowIso();

      const user: User = {
        id: userId,
        email,
        passwordHash,
        accountType: input.accountType ?? "personal",
        accountId,
        createdAt: now,
        updatedAt: now,
      };
      await this.dbCreateUser(user);

      // Create the first trusted device for the registering user (registration device).
      const deviceId = randomUUID() as DeviceId;
      const device: Device = {
        id: deviceId,
        userId,
        accountId,
        platform: "web",
        publicKey: null,
        capabilities: ["session"],
        lastSeenAt: now,
        revoked: false,
        revokedAt: null,
        pairingCode: null,
        pairingCodeExpiresAt: null,
        pairedAt: now,
        trusted: true,
      };
      await this.dbCreateDevice(device);

      const session = await this.createSession(userId, accountId, deviceId, this.accessTtlMs);
      const refreshToken = await this.createRefreshToken(userId, deviceId, this.refreshTtlMs);

      return {
        user: {
          id: user.id,
          email: user.email,
          accountType: user.accountType,
          accountId: user.accountId,
          createdAt: user.createdAt,
          updatedAt: user.updatedAt,
        },
        accessToken: session.id,
        expiresAt: session.expiresAt,
        refreshToken,
      };
    }

    // In-memory path.
    if (this.usersByEmail.has(email)) {
      throw new Error("User already registered");
    }

    const userId = randomUUID() as UserId;
    const accountId = randomUUID() as AccountId;
    const passwordHash = await hashPassword(input.password);
    const now = nowIso();

    const user: User = {
      id: userId,
      email,
      passwordHash,
      accountType: input.accountType ?? "personal",
      accountId,
      createdAt: now,
      updatedAt: now,
    };
    this.users.set(userId, user);
    this.usersByEmail.set(email, userId);

    const deviceId = randomUUID() as DeviceId;
    const device: Device = {
      id: deviceId,
      userId,
      accountId,
      platform: "web",
      publicKey: null,
      capabilities: ["session"],
      lastSeenAt: now,
      revoked: false,
      revokedAt: null,
      pairingCode: null,
      pairingCodeExpiresAt: null,
      pairedAt: now,
      trusted: true,
    };
    this.devices.set(deviceId, device);
    let byUser = this.devicesByUser.get(userId) ?? [];
    byUser.push(deviceId);
    this.devicesByUser.set(userId, byUser);

    const session = await this.createSession(userId, accountId, deviceId, this.accessTtlMs);
    const refreshToken = await this.createRefreshToken(userId, deviceId, this.refreshTtlMs);

    return {
      user: {
        id: user.id,
        email: user.email,
        accountType: user.accountType,
        accountId: user.accountId,
        createdAt: user.createdAt,
        updatedAt: user.updatedAt,
      },
      accessToken: session.id,
      expiresAt: session.expiresAt,
      refreshToken,
    };
  }

  // ------------------------------------------------------------------
  // Login (password + trusted device)
  // ------------------------------------------------------------------

  async login(input: {
    email: string;
    password: string;
    deviceId: DeviceId;
    platform?: string;
  }): Promise<LoginResult> {
    const email = input.email.toLowerCase().trim();
    const rateKey = `login:${email}`;

    // Brute-force / rate-limit guard.
    if (this.useCache) {
      const { limited } = await this.dbRateLimitKey(rateKey);
      if (limited) throw new Error("Too many failed login attempts. Try again later.");
    } else if (this.memIsRateLimited(rateKey)) {
      throw new Error("Too many failed login attempts. Try again later.");
    }

    let user: User | null = null;
    if (this.useDb) {
      user = await this.dbFindUserByEmail(email);
    } else {
      user = this.usersByEmail.get(email) ? this.users.get(this.usersByEmail.get(email)!) ?? null : null;
    }

    if (!user) {
      // Record a failed attempt even for unknown users (prevents user enumeration).
      if (this.useCache) {
        await this.dbRecordFailedAttempt(rateKey);
      } else {
        this.memRecordFailedAttempt(rateKey);
      }
      await new Promise((r) => setTimeout(r, 250)); // constant-ish delay
      throw new Error("Invalid email or password");
    }

    const passwordOk = await verifyPassword(input.password, user.passwordHash);
    if (!passwordOk) {
      if (this.useCache) {
        await this.dbRecordFailedAttempt(rateKey);
      } else {
        this.memRecordFailedAttempt(rateKey);
      }
      throw new Error("Invalid email or password");
    }

    // Clear rate limit on successful auth.
    if (this.useCache) {
      await this.dbClearFailedAttempts(rateKey);
    } else {
      this.memClearFailedAttempts(rateKey);
    }

    const deviceId = input.deviceId;
    let device: Device | null = null;
    if (this.useDb) {
      device = await this.dbGetDevice(deviceId);
    } else {
      device = this.devices.get(deviceId) ?? null;
    }

    if (!device || device.userId !== user.id) {
      throw new Error("Device not registered for this user");
    }
    if (!device.trusted) {
      throw new Error("Device not trusted. Complete device pairing first.");
    }
    if (device.revoked) {
      throw new Error("Device revoked");
    }

    // Update device last-seen.
    device.lastSeenAt = nowIso();
    device.platform = input.platform ?? device.platform;
    if (this.useDb) {
      await this.dbUpdateDevice(device);
    } else {
      this.devices.set(deviceId, device);
    }

    // Revoke any existing sessions for this device (single active session per device).
    const existingTokens = await this.listSessionTokensForUser(user.id);
    for (const token of existingTokens) {
      const s = await this.getSession(token);
      if (s && s.deviceId === deviceId) {
        await this.revokeSession(token);
      }
    }

    const session = await this.createSession(user.id, user.accountId, deviceId, this.accessTtlMs);
    const refreshToken = await this.createRefreshToken(user.id, deviceId, this.refreshTtlMs);

    return {
      accessToken: session.id,
      expiresAt: session.expiresAt,
      refreshToken,
      user: {
        id: user.id,
        email: user.email,
        accountType: user.accountType,
        accountId: user.accountId,
        createdAt: user.createdAt,
        updatedAt: user.updatedAt,
      },
    };
  }

  /** Create a one-time reset token. The caller must send the plaintext token only by email. */
  async createPasswordReset(email: string): Promise<{ email: string; token: string } | null> {
    const normalizedEmail = email.toLowerCase().trim();
    const user = this.useDb
      ? await this.dbFindUserByEmail(normalizedEmail)
      : this.usersByEmail.get(normalizedEmail)
        ? this.users.get(this.usersByEmail.get(normalizedEmail)!) ?? null
        : null;
    if (!user) return null;

    const token = randomBytes(32).toString("base64url");
    const tokenHash = hashToken(token);
    const expiresAt = new Date(Date.now() + PASSWORD_RESET_TTL_MS).toISOString();

    if (this.useDb) {
      await this.database!.transaction(async (client) => {
        await client.query(
          `UPDATE password_reset_tokens SET used_at = NOW() WHERE user_id = $1 AND used_at IS NULL`,
          [user.id],
        );
        await client.query(
          `DELETE FROM password_reset_tokens WHERE user_id = $1 AND expires_at <= NOW()`,
          [user.id],
        );
        await client.query(
          `INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at)
           VALUES ($1, $2, $3, $4)`,
          [randomUUID(), user.id, tokenHash, expiresAt],
        );
      });
    } else {
      const now = nowIso();
      for (const [existingHash, record] of this.passwordResetTokens) {
        if (record.userId === user.id && record.usedAt === null) {
          this.passwordResetTokens.set(existingHash, { ...record, usedAt: now });
        }
        if (new Date(record.expiresAt).getTime() <= Date.now()) {
          this.passwordResetTokens.delete(existingHash);
        }
      }
      this.passwordResetTokens.set(tokenHash, { userId: user.id, expiresAt, usedAt: null });
    }

    return { email: user.email, token };
  }

  /** Consume a valid reset token, replace the password, and revoke every active session. */
  async completePasswordReset(token: string, password: string): Promise<boolean> {
    if (!token || password.length < 8 || password.length > 128) return false;
    const tokenHash = hashToken(token);

    if (this.useDb) {
      const result = await this.database!.transaction(async (client) => {
        const rows = (await client.query<{ id: string; userId: UserId }>(
          `SELECT id, user_id AS "userId"
           FROM password_reset_tokens
           WHERE token_hash = $1 AND used_at IS NULL AND expires_at > NOW()
           FOR UPDATE`,
          [tokenHash],
        )).rows;
        if (rows.length === 0) return { reset: false, sessionIds: [] as string[] };

        const consumed = (await client.query<{ id: string }>(
          `UPDATE password_reset_tokens SET used_at = NOW()
           WHERE id = $1 AND used_at IS NULL AND expires_at > NOW()
           RETURNING id`,
          [rows[0].id],
        )).rows;
        if (consumed.length === 0) return { reset: false, sessionIds: [] as string[] };

        const passwordHash = await hashPassword(password);
        const changed = (await client.query<{ id: string }>(
          `UPDATE users SET password_hash = $2, updated_at = NOW() WHERE id = $1 RETURNING id`,
          [rows[0].userId, passwordHash],
        )).rows;
        if (changed.length === 0) throw new Error("Password reset user is unavailable");

        const sessions = (await client.query<{ id: string }>(
          `DELETE FROM sessions WHERE user_id = $1 RETURNING id`,
          [rows[0].userId],
        )).rows;
        await client.query(
          `UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`,
          [rows[0].userId],
        );
        return { reset: true, sessionIds: sessions.map((session) => session.id) };
      });

      if (!result.reset) return false;
      if (this.cache) {
        await Promise.all(result.sessionIds.map(async (sessionId) => {
          try {
            await this.cache!.delSession(sessionId);
          } catch {
            // PostgreSQL session rows were already deleted in the reset transaction.
            console.error("[auth] reset session cache cleanup failed");
          }
        }));
      }
      return true;
    }

    const record = this.passwordResetTokens.get(tokenHash);
    if (!record || record.usedAt !== null || new Date(record.expiresAt).getTime() <= Date.now()) return false;
    const user = this.users.get(record.userId);
    if (!user) return false;

    this.passwordResetTokens.set(tokenHash, { ...record, usedAt: nowIso() });
    user.passwordHash = await hashPassword(password);
    user.updatedAt = nowIso();
    this.users.set(user.id, user);
    await this.revokeAllSessions(user.id);
    await this.revokeAllRefreshTokens(user.id);
    return true;
  }

  // ------------------------------------------------------------------
  // Session (access token) management
  // ------------------------------------------------------------------

  /** Validate an access token. Returns null if missing, expired, or revoked. */
  async validateSession(accessToken: string): Promise<Session | null> {
    if (!accessToken) return null;

    let session: Session | null = null;
    if (this.useDb) {
      session = await this.dbGetSession(accessToken);
    } else {
      session = this.sessions.get(accessToken) ?? null;
    }
    if (!session) return null;
    if (new Date(session.expiresAt) < new Date()) {
      await this.revokeSession(accessToken);
      return null;
    }

    let device: Device | null = null;
    if (this.useDb) {
      device = await this.dbGetDevice(session.deviceId);
    } else {
      device = this.devices.get(session.deviceId) ?? null;
    }
    if (!device || device.revoked || !device.trusted) {
      await this.revokeSession(accessToken);
      return null;
    }
    return session;
  }

  async createSession(userId: UserId, accountId: AccountId, deviceId: DeviceId, ttlMs?: number): Promise<Session> {
    const now = new Date();
    const expiresAt = new Date(now.getTime() + (ttlMs ?? this.accessTtlMs)).toISOString();
    const session: Session = {
      id: generateAccessToken(),
      userId,
      accountId,
      deviceId,
      createdAt: now.toISOString(),
      expiresAt,
    };

    if (this.useDb) {
      // DB write must succeed; never return a session that isn't persisted.
      await this.dbCreateSession(session);
    } else {
      this.sessions.set(session.id, session);
      let byUser = this.sessionsByUser.get(userId) ?? [];
      byUser = byUser.filter((t) => this.sessions.has(t)); // drop stale refs
      byUser.push(session.id);
      this.sessionsByUser.set(userId, byUser);
    }
    return session;
  }

  private async listSessionTokensForUser(userId: UserId): Promise<string[]> {
    if (this.useDb) {
      const rows = await this.database!.query<{ id: string }>(
        `SELECT id FROM sessions WHERE user_id = $1`,
        [userId],
      );
      return rows.map((r) => r.id);
    }
    return this.sessionsByUser.get(userId) ?? [];
  }

  async revokeSession(accessToken: string): Promise<boolean> {
    let revoked = false;
    let session: Session | null | undefined;
    if (this.useDb) {
      session = await this.dbGetSession(accessToken);
      revoked = await this.dbRevokeSession(accessToken);
    } else {
      session = this.sessions.get(accessToken);
      revoked = this.sessions.delete(accessToken);
      if (session) {
        const byUser = this.sessionsByUser.get(session.userId);
        if (byUser) {
          this.sessionsByUser.set(session.userId, byUser.filter((t) => t !== accessToken));
        }
      }
    }
    // Also clear from Redis session cache if present.
    const cache = this.cache;
    if (cache) {
      await cache.delSession(accessToken);
    }
    return revoked;
  }

  async revokeAllSessions(userId: UserId): Promise<number> {
    let revoked = 0;
    if (this.useDb) {
      revoked = await this.dbRevokeAllSessions(userId);
    } else {
      const tokens = this.sessionsByUser.get(userId) ?? [];
      for (const t of tokens) {
        if (this.sessions.delete(t)) revoked++;
      }
      this.sessionsByUser.set(userId, []);
    }
    return revoked;
  }

  async getSession(accessToken: string): Promise<Session | null> {
    if (this.useDb) {
      return this.dbGetSession(accessToken);
    }
    return this.sessions.get(accessToken) ?? null;
  }

  // ------------------------------------------------------------------
  // Refresh token rotation
  // ------------------------------------------------------------------

  async refresh(refreshToken: string): Promise<LoginResult | null> {
    const tokenHash = hashToken(refreshToken);

    let record: RefreshTokenRecord | null = null;
    if (this.useDb) {
      record = await this.dbGetRefreshToken(tokenHash);
    } else {
      record = this.refreshTokens.get(tokenHash) ?? null;
    }
    if (!record) return null;
    if (record.revokedAt !== null) {
      // A replayed rotated token is treated as token theft. Invalidate the
      // entire user's session and refresh-token set instead of allowing an
      // attacker to continue using another token from the same account.
      await this.revokeAllSessions(record.userId);
      await this.revokeAllRefreshTokens(record.userId);
      return null;
    }
    if (new Date(record.expiresAt) < new Date()) {
      if (this.useDb) {
        await this.dbRevokeRefreshToken(tokenHash);
      } else {
        record.revokedAt = nowIso();
        this.refreshTokens.set(tokenHash, record);
      }
      return null;
    }

    let user: User | null = null;
    if (this.useDb) {
      user = await this.dbGetUser(record.userId);
    } else {
      user = this.users.get(record.userId) ?? null;
    }
    if (!user) return null;
    let device: Device | null = null;
    if (this.useDb) {
      device = await this.dbGetDevice(record.deviceId);
    } else {
      device = this.devices.get(record.deviceId) ?? null;
    }
    if (!device || device.revoked || !device.trusted) return null;

    // Rotate: revoke old, issue new.
    if (this.useDb) {
      const rotated = await this.dbRevokeRefreshToken(tokenHash);
      if (!rotated) {
        await this.revokeAllSessions(record.userId);
        await this.revokeAllRefreshTokens(record.userId);
        return null;
      }
    } else {
      record.revokedAt = nowIso();
      record.replacedBy = randomUUID();
      this.refreshTokens.set(tokenHash, record);
    }

    // Revoke all existing sessions for this device and issue a new one.
    const existingTokens = await this.listSessionTokensForUser(record.userId);
    for (const t of existingTokens) {
      const s = await this.getSession(t);
      if (s && s.deviceId === record.deviceId) {
        await this.revokeSession(t);
      }
    }

    const session = await this.createSession(record.userId, user.accountId, record.deviceId, this.accessTtlMs);
    const newRefresh = await this.createRefreshToken(record.userId, record.deviceId, this.refreshTtlMs);

    return {
      accessToken: session.id,
      expiresAt: session.expiresAt,
      refreshToken: newRefresh,
      user: {
        id: user.id,
        email: user.email,
        accountType: user.accountType,
        accountId: user.accountId,
        createdAt: user.createdAt,
        updatedAt: user.updatedAt,
      },
    };
  }

  private async createRefreshToken(userId: UserId, deviceId: DeviceId, ttlMs?: number): Promise<string> {
    const plaintext = generateRefreshToken();
    const tokenHash = hashToken(plaintext);
    const now = new Date();
    const expiresAt = new Date(now.getTime() + (ttlMs ?? this.refreshTtlMs)).toISOString();
    const record: RefreshTokenRecord = {
      id: randomUUID(),
      userId,
      deviceId,
      tokenHash,
      createdAt: now.toISOString(),
      expiresAt,
      revokedAt: null,
      replacedBy: null,
    };

    if (this.useDb) {
      // DB write must succeed; never return a token that isn't persisted.
      await this.dbCreateRefreshToken(record);
    } else {
      this.refreshTokens.set(tokenHash, record);
      let byUser = this.refreshByUser.get(userId) ?? [];
      byUser = byUser.filter((h) => this.refreshTokens.has(h));
      byUser.push(tokenHash);
      this.refreshByUser.set(userId, byUser);
    }
    return plaintext;
  }

  async revokeRefreshToken(refreshToken: string): Promise<boolean> {
    const tokenHash = hashToken(refreshToken);
    if (this.useDb) {
      return this.dbRevokeRefreshToken(tokenHash);
    }
    const record = this.refreshTokens.get(tokenHash);
    if (!record) return false;
    record.revokedAt = nowIso();
    this.refreshTokens.set(tokenHash, record);
    return true;
  }

  async revokeAllRefreshTokens(userId: UserId): Promise<number> {
    if (this.useDb) {
      return this.dbRevokeAllRefreshTokens(userId);
    }
    const hashes = this.refreshByUser.get(userId) ?? [];
    let revoked = 0;
    for (const h of hashes) {
      const r = this.refreshTokens.get(h);
      if (r && r.revokedAt === null) {
        r.revokedAt = nowIso();
        this.refreshTokens.set(h, r);
        revoked++;
      }
    }
    return revoked;
  }

  // ------------------------------------------------------------------
  // Device management (pairing, trust, revocation)
  // ------------------------------------------------------------------

  async registerDevice(input: {
    userId: UserId;
    accountId: AccountId;
    platform: string;
    publicKey?: string | null;
    capabilities?: string[];
  }): Promise<{ device: Device; pairingCode: string; pairingCodeExpiresAt: string }> {
    const deviceId = randomUUID() as DeviceId;
    const pairingCode = generatePairingCode();
    const pairingCodeExpiresAt = new Date(Date.now() + PAIRING_CODE_TTL_MS).toISOString();

    const device: Device = {
      id: deviceId,
      userId: input.userId,
      accountId: input.accountId,
      platform: input.platform,
      publicKey: input.publicKey ?? null,
      capabilities: input.capabilities ?? ["session"],
      lastSeenAt: null,
      revoked: false,
      revokedAt: null,
      pairingCode,
      pairingCodeExpiresAt,
      pairedAt: null,
      trusted: false,
    };

    if (this.useDb) {
      const user = await this.dbGetUser(input.userId);
      if (!user) throw new Error("User not found");
      if (user.accountId !== input.accountId) throw new Error("Account mismatch for user");
      // DB write must succeed; never return a device that isn't persisted.
      await this.dbCreateDevice(device);
    } else {
      const user = this.users.get(input.userId);
      if (!user) throw new Error("User not found");
      if (user.accountId !== input.accountId) throw new Error("Account mismatch for user");
      this.devices.set(deviceId, device);
      let byUser = this.devicesByUser.get(input.userId) ?? [];
      byUser.push(deviceId);
      this.devicesByUser.set(input.userId, byUser);
    }

    return { device, pairingCode, pairingCodeExpiresAt };
  }

  /** Complete out-of-band pairing. Caller presents the pairing code. */
  async completePairing(deviceId: DeviceId, pairingCode: string): Promise<Device | null> {
    let device: Device | null = null;
    if (this.useDb) {
      device = await this.dbGetDevice(deviceId);
    } else {
      device = this.devices.get(deviceId) ?? null;
    }
    if (!device) return null;
    if (device.trusted) return device;
    if (device.revoked) return null;
    if (!device.pairingCode || device.pairingCode !== pairingCode) return null;
    if (new Date(device.pairingCodeExpiresAt!) < new Date()) return null;

    device.pairingCode = null;
    device.pairingCodeExpiresAt = null;
    device.pairedAt = nowIso();
    device.trusted = true;
    if (this.useDb) {
      await this.dbUpdateDevice(device);
    } else {
      this.devices.set(deviceId, device);
    }
    return device;
  }

  async getDevice(deviceId: DeviceId): Promise<Device | undefined> {
    if (this.useDb) {
      const d = await this.dbGetDevice(deviceId);
      return d ?? undefined;
    }
    return this.devices.get(deviceId);
  }

  async listDevices(userId: UserId): Promise<Device[]> {
    if (this.useDb) {
      return this.dbListDevices(userId);
    }
    return (this.devicesByUser.get(userId) ?? [])
      .map((id) => this.devices.get(id))
      .filter((d): d is Device => !!d);
  }

  async revokeDevice(deviceId: DeviceId): Promise<boolean> {
    let device: Device | null = null;
    if (this.useDb) {
      device = await this.dbGetDevice(deviceId);
    } else {
      device = this.devices.get(deviceId) ?? null;
    }
    if (!device) return false;

    if (this.useDb) {
      await this.dbRevokeDevice(deviceId);
      await this.dbRevokeDeviceRefreshTokens(device.userId, deviceId);
    } else {
      device.revoked = true;
      device.revokedAt = nowIso();
      device.trusted = false;
      device.pairingCode = null;
      device.pairingCodeExpiresAt = null;
      this.devices.set(deviceId, device);
    }

    // Revoke all sessions bound to this device.
    const sessionTokens = await this.listSessionTokensForUser(device.userId);
    for (const t of sessionTokens) {
      const s = await this.getSession(t);
      if (s && s.deviceId === deviceId) {
        await this.revokeSession(t);
      }
    }
    if (this.useDb) {
      await this.dbRevokeDeviceRefreshTokens(device.userId, deviceId);
    } else {
      const hashes = this.refreshByUser.get(device.userId) ?? [];
      for (const h of hashes) {
        const r = this.refreshTokens.get(h);
        if (r && r.deviceId === deviceId && r.revokedAt === null) {
          r.revokedAt = nowIso();
          this.refreshTokens.set(h, r);
        }
      }
    }
    return true;
  }

  async touchDevice(deviceId: DeviceId): Promise<void> {
    if (this.useDb) {
      const device = await this.dbGetDevice(deviceId);
      if (device) {
        device.lastSeenAt = nowIso();
        await this.dbUpdateDevice(device);
      }
      return;
    }
    const device = this.devices.get(deviceId);
    if (device) {
      device.lastSeenAt = nowIso();
      this.devices.set(deviceId, device);
    }
  }

  // ------------------------------------------------------------------
  // Integration tokens (provider tokens scoped to user/account, encrypted at rest placeholder)
  // ------------------------------------------------------------------

  async storeIntegrationToken(input: {
    integrationId: IntegrationId;
    userId: UserId;
    accountId: AccountId;
    provider: string;
    scopes: string[];
    encryptedToken: string | null;
    expiresAt: string | null;
  }): Promise<IntegrationToken> {
    const now = nowIso();
    const token: IntegrationToken = {
      integrationId: input.integrationId,
      userId: input.userId,
      accountId: input.accountId,
      provider: input.provider,
      scopes: input.scopes,
      encryptedToken: input.encryptedToken,
      expiresAt: input.expiresAt,
      refreshedAt: now,
      revokedAt: null,
    };
    if (this.useDb) {
      await this.dbStoreIntegrationToken(token);
    } else {
      const key = `${input.userId}:${input.provider}`;
      this.integrationTokens.set(key, token);
    }
    return token;
  }

  async getIntegrationToken(userId: UserId, provider: string): Promise<IntegrationToken | undefined> {
    if (this.useDb) {
      const t = await this.dbGetIntegrationToken(userId, provider);
      return t ?? undefined;
    }
    return this.integrationTokens.get(`${userId}:${provider}`);
  }

  async revokeIntegrationToken(userId: UserId, provider: string): Promise<boolean> {
    if (this.useDb) {
      return this.dbRevokeIntegrationToken(userId, provider);
    }
    const key = `${userId}:${provider}`;
    const token = this.integrationTokens.get(key);
    if (!token) return false;
    token.revokedAt = nowIso();
    this.integrationTokens.set(key, token);
    return true;
  }

  async listIntegrationTokens(userId: UserId): Promise<IntegrationToken[]> {
    if (this.useDb) {
      return this.dbListIntegrationTokens(userId);
    }
    return Array.from(this.integrationTokens.values()).filter((t) => t.userId === userId);
  }

  // ------------------------------------------------------------------
  // Rate limiting (in-memory Phase 1; Redis Phase 2)
  // ------------------------------------------------------------------

  async isRateLimited(key: string): Promise<boolean> {
    if (this.useCache) {
      return (await this.dbRateLimitKey(key)).locked;
    }
    return this.memIsRateLimited(key);
  }

  async recordFailedAttempt(key: string): Promise<void> {
    if (this.useCache) {
      await this.dbRecordFailedAttempt(key);
      return;
    }
    this.memRecordFailedAttempt(key);
  }

  async clearFailedAttempts(key: string): Promise<void> {
    if (this.useCache) {
      await this.dbClearFailedAttempts(key);
      return;
    }
    this.memClearFailedAttempts(key);
  }

  // ------------------------------------------------------------------
  // CSRF protection (state-changing operations)
  // ------------------------------------------------------------------

  private csrfTokens = new Map<string, { userId: UserId; expiresAt: number }>();

  generateCsrfToken(userId: UserId): string {
    const token = randomBytes(32).toString("hex");
    this.csrfTokens.set(token, { userId, expiresAt: Date.now() + 10 * 60 * 1000 });
    return token;
  }

  validateCsrfToken(token: string, userId: UserId): boolean {
    const record = this.csrfTokens.get(token);
    if (!record) return false;
    if (record.userId !== userId) return false;
    if (Date.now() > record.expiresAt) {
      this.csrfTokens.delete(token);
      return false;
    }
    return true;
  }

  // ------------------------------------------------------------------
  // Logout-all: revoke all sessions, refresh tokens, and devices for a user
  // ------------------------------------------------------------------

  async logoutAll(userId: UserId): Promise<{ sessions: number; refreshTokens: number; devices: number }> {
    let sessions = 0;
    let refreshTokens = 0;
    let devices = 0;

    if (this.useDb) {
      sessions = await this.dbRevokeAllSessions(userId);
      refreshTokens = await this.dbRevokeAllRefreshTokens(userId);
      const userDevices = await this.dbListDevices(userId);
      for (const d of userDevices) {
        await this.dbRevokeDeviceRefreshTokens(userId, d.id);
        if (await this.dbRevokeDevice(d.id)) devices++;
      }
    } else {
      const tokens = this.sessionsByUser.get(userId) ?? [];
      for (const t of tokens) {
        if (this.sessions.delete(t)) sessions++;
      }
      this.sessionsByUser.set(userId, []);

      const hashes = this.refreshByUser.get(userId) ?? [];
      for (const h of hashes) {
        const r = this.refreshTokens.get(h);
        if (r && r.revokedAt === null) {
          r.revokedAt = nowIso();
          this.refreshTokens.set(h, r);
          refreshTokens++;
        }
      }
      this.refreshByUser.set(userId, []);

      const deviceIds = this.devicesByUser.get(userId) ?? [];
      for (const d of deviceIds) {
        const dev = this.devices.get(d);
        if (dev && !dev.revoked) {
          dev.revoked = true;
          dev.revokedAt = nowIso();
          dev.trusted = false;
          dev.pairingCode = null;
          dev.pairingCodeExpiresAt = null;
          this.devices.set(d, dev);
          devices++;
        }
      }
      this.devicesByUser.set(userId, []);
    }

    return { sessions, refreshTokens, devices };
  }

  // ------------------------------------------------------------------
  // Backward-compatible aliases used by existing tests (Phase 0 baseline)
  // These delegate to the secure implementation and will be removed in Phase 16.
  // Synchronous variants remain for tests that don't await.
  // ------------------------------------------------------------------

  /** Create a session directly (used by tests; requires trusted device in production). */
  createSessionSync(userId: UserId, deviceId: DeviceId, ttlMs?: number): Session {
    if (this.useDb) {
      throw new Error("createSessionSync is not supported in DB mode; use async createSession");
    }
    const device = this.devices.get(deviceId);
    if (!device || device.userId !== userId) {
      throw new Error("Device not registered for this user");
    }
    const now = new Date();
    const expiresAt = new Date(now.getTime() + (ttlMs ?? this.accessTtlMs)).toISOString();
    const session: Session = {
      id: generateAccessToken(),
      userId,
      accountId: device.accountId,
      deviceId,
      createdAt: now.toISOString(),
      expiresAt,
    };
    this.sessions.set(session.id, session);
    let byUser = this.sessionsByUser.get(userId) ?? [];
    byUser = byUser.filter((t) => this.sessions.has(t));
    byUser.push(session.id);
    this.sessionsByUser.set(userId, byUser);
    return session;
  }

  /** Revoke a session by id. */
  async revokeSessionById(sessionId: string): Promise<boolean> {
    return this.revokeSession(sessionId);
  }

  /** Pair a device unconditionally (backward-compat test helper; production uses completePairing). */
  async pairDevice(userId: UserId, deviceId: DeviceId, platform: string): Promise<Device> {
    if (this.useDb) {
      const existing = await this.dbGetDevice(deviceId);
      if (existing) {
        existing.userId = userId;
        existing.platform = platform;
        existing.trusted = true;
        existing.pairingCode = null;
        existing.pairedAt = nowIso();
        await this.dbUpdateDevice(existing);
        return existing;
      }
      const device: Device = {
        id: deviceId,
        userId,
        accountId: randomUUID() as AccountId,
        platform,
        publicKey: null,
        capabilities: ["session"],
        lastSeenAt: nowIso(),
        revoked: false,
        revokedAt: null,
        pairingCode: null,
        pairingCodeExpiresAt: null,
        pairedAt: nowIso(),
        trusted: true,
      };
      await this.dbCreateDevice(device);
      return device;
    }

    const existing = this.devices.get(deviceId);
    if (existing) {
      existing.userId = userId;
      existing.platform = platform;
      existing.trusted = true;
      existing.pairingCode = null;
      existing.pairedAt = nowIso();
      this.devices.set(deviceId, existing);
      return existing;
    }
    const device: Device = {
      id: deviceId,
      userId,
      accountId: randomUUID() as AccountId,
      platform,
      publicKey: null,
      capabilities: ["session"],
      lastSeenAt: nowIso(),
      revoked: false,
      revokedAt: null,
      pairingCode: null,
      pairingCodeExpiresAt: null,
      pairedAt: nowIso(),
      trusted: true,
    };
    this.devices.set(deviceId, device);
    let byUser = this.devicesByUser.get(userId) ?? [];
    if (!byUser.includes(deviceId)) byUser.push(deviceId);
    this.devicesByUser.set(userId, byUser);
    return device;
  }

  async getPairing(deviceId: DeviceId): Promise<Device | undefined> {
    return this.getDevice(deviceId);
  }

  async revokeDeviceById(deviceId: DeviceId): Promise<boolean> {
    return this.revokeDevice(deviceId);
  }

  async grantTokenScope(integrationId: IntegrationId, provider: string, scopes: string[]): Promise<void> {
    // Backward-compat test helper: creates/overwrites an integration token (unencrypted placeholder).
    const token: IntegrationToken = {
      integrationId,
      userId: randomUUID() as UserId,
      accountId: randomUUID() as AccountId,
      provider,
      scopes,
      encryptedToken: null,
      expiresAt: null,
      refreshedAt: nowIso(),
      revokedAt: null,
    };
    if (this.useDb) {
      await this.dbStoreIntegrationToken(token);
    } else {
      const key = `${token.userId}:${provider}`;
      this.integrationTokens.set(key, token);
    }
  }

  async hasScope(integrationId: IntegrationId, scope: string): Promise<boolean> {
    if (this.useDb) {
      // DB mode: scan all integration tokens for this integration/provider.
      // This is a backward-compat helper; production should query directly.
      return false;
    }
    for (const token of this.integrationTokens.values()) {
      if (token.integrationId === integrationId && token.scopes.includes(scope)) return true;
    }
    return false;
  }
}

const durableStoresConfigured = Boolean(
  process.env.DATABASE_URL || process.env.MARK_PG_HOST ||
  process.env.REDIS_URL || process.env.MARK_REDIS_HOST || process.env.MARK_REDIS_PORT,
);
export const defaultAuth = new AuthService(
  durableStoresConfigured ? { database: defaultDatabase, cache: defaultCache } : {},
);
