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

const scrypt = promisify(scryptCb);

// ---------------------------------------------------------------------------
// Phase 1 security constants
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
}

export interface IntegrationToken {
  integrationId: IntegrationId;
  userId: UserId;
  accountId: AccountId;
  provider: string;
  scopes: string[];
  /** Placeholder for provider token encrypted at rest (Phase 2: KMS/DB encryption). */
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
  // 6-digit numeric code for out-of-band device pairing.
  return Array.from({ length: 6 }, () => String(Math.floor(Math.random() * 10))).join("");
}

function isUuid(value: string): boolean {
  return /^[0-9a-fA-F-]{36}$/.test(value);
}

// ---------------------------------------------------------------------------
// AuthService — server-side identity & session store.
// Phase 1: in-memory store. Phase 2 replaces backing store with PostgreSQL
// while keeping the same interface and security semantics.
// ---------------------------------------------------------------------------

export interface AuthServiceOptions {
  accessTtlMs?: number;
  refreshTtlMs?: number;
}

export class AuthService {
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

  private readonly accessTtlMs: number;
  private readonly refreshTtlMs: number;

  constructor(options: AuthServiceOptions = {}) {
    this.accessTtlMs = options.accessTtlMs ?? ACCESS_TTL_MS;
    this.refreshTtlMs = options.refreshTtlMs ?? REFRESH_TTL_MS;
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
    this.devices.set(deviceId, device);
    this.devicesByUser.set(userId, [deviceId]);

    const session = this.createSession(userId, accountId, deviceId, this.accessTtlMs);
    const refreshToken = this.createRefreshToken(userId, deviceId, this.refreshTtlMs);

    return {
      user: { id: user.id, email: user.email, accountType: user.accountType, accountId: user.accountId, createdAt: user.createdAt, updatedAt: user.updatedAt },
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
    if (this.isRateLimited(rateKey)) {
      throw new Error("Too many failed login attempts. Try again later.");
    }

    const user = this.usersByEmail.get(email) ? this.users.get(this.usersByEmail.get(email)!) : undefined;
    if (!user) {
      // Record a failed attempt even for unknown users (prevents user enumeration).
      this.recordFailedAttempt(rateKey);
      await new Promise((r) => setTimeout(r, 250)); // constant-ish delay
      throw new Error("Invalid email or password");
    }

    const passwordOk = await verifyPassword(input.password, user.passwordHash);
    if (!passwordOk) {
      this.recordFailedAttempt(rateKey);
      throw new Error("Invalid email or password");
    }

    // Clear rate limit on successful auth.
    this.clearFailedAttempts(rateKey);

    const deviceId = input.deviceId;
    const device = this.devices.get(deviceId);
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
    this.devices.set(deviceId, device);

    // Revoke any existing sessions for this device (single active session per device).
    const existing = this.sessionsByUser.get(user.id) ?? [];
    for (const token of existing) {
      const s = this.sessions.get(token);
      if (s && s.deviceId === deviceId) {
        this.revokeSession(token);
      }
    }

    const session = this.createSession(user.id, user.accountId, deviceId, this.accessTtlMs);
    const refreshToken = this.createRefreshToken(user.id, deviceId, this.refreshTtlMs);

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

  // ------------------------------------------------------------------
  // Session (access token) management
  // ------------------------------------------------------------------

  /** Validate an access token. Returns null if missing, expired, or revoked. */
  validateSession(accessToken: string): Session | null {
    if (!accessToken) return null;
    const session = this.sessions.get(accessToken);
    if (!session) return null;
    if (new Date(session.expiresAt) < new Date()) {
      this.revokeSession(accessToken);
      return null;
    }
    const device = this.devices.get(session.deviceId);
    if (!device || device.revoked || !device.trusted) {
      this.revokeSession(accessToken);
      return null;
    }
    return session;
  }

  createSession(userId: UserId, accountId: AccountId, deviceId: DeviceId, ttlMs?: number): Session {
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
    this.sessions.set(session.id, session);
    let byUser = this.sessionsByUser.get(userId) ?? [];
    byUser = byUser.filter((t) => this.sessions.has(t)); // drop stale refs
    byUser.push(session.id);
    this.sessionsByUser.set(userId, byUser);
    return session;
  }

  revokeSession(accessToken: string): boolean {
    const session = this.sessions.get(accessToken);
    if (!session) return false;
    this.sessions.delete(accessToken);
    const byUser = this.sessionsByUser.get(session.userId);
    if (byUser) {
      this.sessionsByUser.set(session.userId, byUser.filter((t) => t !== accessToken));
    }
    return true;
  }

  revokeAllSessions(userId: UserId): number {
    const tokens = this.sessionsByUser.get(userId) ?? [];
    let revoked = 0;
    for (const t of tokens) {
      if (this.sessions.delete(t)) revoked++;
    }
    this.sessionsByUser.set(userId, []);
    return revoked;
  }

  getSession(accessToken: string): Session | undefined {
    return this.sessions.get(accessToken);
  }

  // ------------------------------------------------------------------
  // Refresh token rotation
  // ------------------------------------------------------------------

  async refresh(refreshToken: string): Promise<LoginResult | null> {
    const tokenHash = hashToken(refreshToken);
    const record = this.refreshTokens.get(tokenHash);
    if (!record) return null;
    if (record.revokedAt !== null) return null;
    if (new Date(record.expiresAt) < new Date()) {
      record.revokedAt = nowIso();
      this.refreshTokens.set(tokenHash, record);
      return null;
    }

    const user = this.users.get(record.userId);
    if (!user) return null;
    const device = this.devices.get(record.deviceId);
    if (!device || device.revoked || !device.trusted) return null;

    // Rotate: revoke old, issue new.
    record.revokedAt = nowIso();
    record.replacedBy = randomUUID();
    this.refreshTokens.set(tokenHash, record);

    // Revoke all existing sessions for this device and issue a new one.
    const existing = this.sessionsByUser.get(record.userId) ?? [];
    for (const t of existing) {
      const s = this.sessions.get(t);
      if (s && s.deviceId === record.deviceId) {
        this.revokeSession(t);
      }
    }

    const session = this.createSession(record.userId, user.accountId, record.deviceId, this.accessTtlMs);
    const newRefresh = this.createRefreshToken(record.userId, record.deviceId, this.refreshTtlMs);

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

  private createRefreshToken(userId: UserId, deviceId: DeviceId, ttlMs?: number): string {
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
    this.refreshTokens.set(tokenHash, record);
    let byUser = this.refreshByUser.get(userId) ?? [];
    byUser = byUser.filter((h) => this.refreshTokens.has(h));
    byUser.push(tokenHash);
    this.refreshByUser.set(userId, byUser);
    return plaintext;
  }

  revokeRefreshToken(refreshToken: string): boolean {
    const tokenHash = hashToken(refreshToken);
    const record = this.refreshTokens.get(tokenHash);
    if (!record) return false;
    record.revokedAt = nowIso();
    this.refreshTokens.set(tokenHash, record);
    return true;
  }

  revokeAllRefreshTokens(userId: UserId): number {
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

  registerDevice(input: {
    userId: UserId;
    accountId: AccountId;
    platform: string;
    publicKey?: string | null;
    capabilities?: string[];
  }): { device: Device; pairingCode: string; pairingCodeExpiresAt: string } {
    const user = this.users.get(input.userId);
    if (!user) throw new Error("User not found");
    if (user.accountId !== input.accountId) throw new Error("Account mismatch for user");

    const deviceId = randomUUID() as DeviceId;
    const pairingCode = generatePairingCode();
    const pairingCodeExpiresAt = new Date(Date.now() + PAIRING_CODE_TTL_MS).toISOString();
    const now = nowIso();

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
    this.devices.set(deviceId, device);
    let byUser = this.devicesByUser.get(input.userId) ?? [];
    byUser.push(deviceId);
    this.devicesByUser.set(input.userId, byUser);

    return { device, pairingCode, pairingCodeExpiresAt };
  }

  /** Complete out-of-band pairing. Caller presents the pairing code. */
  completePairing(deviceId: DeviceId, pairingCode: string): Device | null {
    const device = this.devices.get(deviceId);
    if (!device) return null;
    if (device.trusted) return device;
    if (device.revoked) return null;
    if (!device.pairingCode || device.pairingCode !== pairingCode) return null;
    if (new Date(device.pairingCodeExpiresAt!) < new Date()) return null;

    device.pairingCode = null;
    device.pairingCodeExpiresAt = null;
    device.pairedAt = nowIso();
    device.trusted = true;
    this.devices.set(deviceId, device);
    return device;
  }

  getDevice(deviceId: DeviceId): Device | undefined {
    return this.devices.get(deviceId);
  }

  listDevices(userId: UserId): Device[] {
    return (this.devicesByUser.get(userId) ?? [])
      .map((id) => this.devices.get(id))
      .filter((d): d is Device => !!d);
  }

  revokeDevice(deviceId: DeviceId): boolean {
    const device = this.devices.get(deviceId);
    if (!device) return false;
    device.revoked = true;
    device.revokedAt = nowIso();
    device.trusted = false;
    device.pairingCode = null;
    device.pairingCodeExpiresAt = null;
    this.devices.set(deviceId, device);

    // Revoke all sessions and refresh tokens bound to this device.
    const sessions = this.sessionsByUser.get(device.userId) ?? [];
    for (const t of sessions) {
      const s = this.sessions.get(t);
      if (s && s.deviceId === deviceId) this.revokeSession(t);
    }
    const hashes = this.refreshByUser.get(device.userId) ?? [];
    for (const h of hashes) {
      const r = this.refreshTokens.get(h);
      if (r && r.deviceId === deviceId && r.revokedAt === null) {
        r.revokedAt = nowIso();
        this.refreshTokens.set(h, r);
      }
    }
    return true;
  }

  touchDevice(deviceId: DeviceId): void {
    const device = this.devices.get(deviceId);
    if (device) {
      device.lastSeenAt = nowIso();
      this.devices.set(deviceId, device);
    }
  }

  // ------------------------------------------------------------------
  // Integration tokens (provider tokens scoped to user/account, encrypted at rest placeholder)
  // ------------------------------------------------------------------

  storeIntegrationToken(input: {
    integrationId: IntegrationId;
    userId: UserId;
    accountId: AccountId;
    provider: string;
    scopes: string[];
    encryptedToken: string | null;
    expiresAt: string | null;
  }): IntegrationToken {
    const key = `${input.userId}:${input.provider}`;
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
    this.integrationTokens.set(key, token);
    return token;
  }

  getIntegrationToken(userId: UserId, provider: string): IntegrationToken | undefined {
    return this.integrationTokens.get(`${userId}:${provider}`);
  }

  revokeIntegrationToken(userId: UserId, provider: string): boolean {
    const key = `${userId}:${provider}`;
    const token = this.integrationTokens.get(key);
    if (!token) return false;
    token.revokedAt = nowIso();
    this.integrationTokens.set(key, token);
    return true;
  }

  listIntegrationTokens(userId: UserId): IntegrationToken[] {
    return Array.from(this.integrationTokens.values()).filter((t) => t.userId === userId);
  }

  // ------------------------------------------------------------------
  // Rate limiting (in-memory Phase 1; Redis Phase 2)
  // ------------------------------------------------------------------

  isRateLimited(key: string): boolean {
    const info = this.rateLimits.get(key);
    if (!info) return false;
    if (info.lockedUntil !== null && Date.now() < info.lockedUntil) return true;
    if (info.lockedUntil !== null && Date.now() >= info.lockedUntil) {
      // Lockout expired — reset.
      this.rateLimits.delete(key);
      return false;
    }
    return false;
  }

  recordFailedAttempt(key: string): void {
    const info = this.rateLimits.get(key) ?? { attempts: 0, lockedUntil: null };
    info.attempts += 1;
    if (info.attempts >= MAX_LOGIN_ATTEMPTS) {
      info.lockedUntil = Date.now() + LOCKOUT_MS;
    }
    this.rateLimits.set(key, info);
  }

  clearFailedAttempts(key: string): void {
    this.rateLimits.delete(key);
  }

  // ------------------------------------------------------------------
  // Backward-compatible aliases used by existing tests (Phase 0 baseline)
  // These delegate to the secure implementation and will be removed in Phase 16.
  // ------------------------------------------------------------------

  /** Create a session directly (used by tests; requires trusted device in production). */
  createSessionSync(userId: UserId, deviceId: DeviceId, ttlMs?: number): Session {
    const device = this.devices.get(deviceId);
    if (!device || device.userId !== userId) {
      throw new Error("Device not registered for this user");
    }
    const accountId = device.accountId;
    return this.createSession(userId, accountId, deviceId, ttlMs);
  }

  /** Revoke a session by id. */
  revokeSessionById(sessionId: string): boolean {
    return this.revokeSession(sessionId);
  }

  /** Pair a device unconditionally (backward-compat test helper; production uses completePairing). */
  pairDevice(userId: UserId, deviceId: DeviceId, platform: string): Device {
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

  getPairing(deviceId: DeviceId): Device | undefined {
    return this.devices.get(deviceId);
  }

  revokeDeviceById(deviceId: DeviceId): boolean {
    return this.revokeDevice(deviceId);
  }

  grantTokenScope(integrationId: IntegrationId, provider: string, scopes: string[]): void {
    // Backward-compat test helper: creates/overwrites an integration token (unencrypted placeholder).
    this.storeIntegrationToken({
      integrationId,
      userId: randomUUID() as UserId,
      accountId: randomUUID() as AccountId,
      provider,
      scopes,
      encryptedToken: null,
      expiresAt: null,
    });
  }

  hasScope(integrationId: IntegrationId, scope: string): boolean {
    // Backward-compat: check any stored token for this integration/provider.
    for (const token of this.integrationTokens.values()) {
      if (token.integrationId === integrationId && token.scopes.includes(scope)) return true;
    }
    return false;
  }
}

export const defaultAuth = new AuthService();
