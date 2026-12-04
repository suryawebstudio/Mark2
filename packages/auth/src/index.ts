import { randomUUID } from "crypto";
import type { UserId, DeviceId, IntegrationId } from "../../schemas/src/index.ts";

export interface Session {
  id: string;
  userId: UserId;
  deviceId: DeviceId;
  createdAt: string;
  expiresAt: string;
}

export interface DevicePairing {
  deviceId: DeviceId;
  userId: UserId;
  platform: string;
  pairedAt: string;
  trusted: boolean;
}

export interface TokenScope {
  integrationId: IntegrationId;
  provider: string;
  scopes: string[];
}

// ---------------------------------------------------------------------------
// In-memory auth service (Phase 1 foundation). Replace with secure store + DB.
// ---------------------------------------------------------------------------

export class AuthService {
  private sessions = new Map<string, Session>();
  private pairings = new Map<string, DevicePairing>();
  private tokens = new Map<string, TokenScope[]>();

  createSession(userId: UserId, deviceId: DeviceId, ttlMs = 7 * 24 * 60 * 60 * 1000): Session {
    const now = new Date();
    const session: Session = {
      id: randomUUID(),
      userId,
      deviceId,
      createdAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + ttlMs).toISOString(),
    };
    this.sessions.set(session.id, session);
    return session;
  }

  validateSession(sessionId: string): Session | null {
    const s = this.sessions.get(sessionId);
    if (!s) return null;
    if (new Date(s.expiresAt) < new Date()) {
      this.sessions.delete(sessionId);
      return null;
    }
    return s;
  }

  revokeSession(sessionId: string): boolean {
    return this.sessions.delete(sessionId);
  }

  pairDevice(userId: UserId, deviceId: DeviceId, platform: string): DevicePairing {
    const pairing: DevicePairing = {
      deviceId,
      userId,
      platform,
      pairedAt: new Date().toISOString(),
      trusted: true,
    };
    this.pairings.set(deviceId, pairing);
    return pairing;
  }

  getPairing(deviceId: DeviceId): DevicePairing | undefined {
    return this.pairings.get(deviceId);
  }

  revokeDevice(deviceId: DeviceId): boolean {
    return this.pairings.delete(deviceId);
  }

  grantTokenScope(integrationId: IntegrationId, provider: string, scopes: string[]): TokenScope {
    const scope: TokenScope = { integrationId, provider, scopes };
    const existing = this.tokens.get(integrationId) ?? [];
    existing.push(scope);
    this.tokens.set(integrationId, existing);
    return scope;
  }

  hasScope(integrationId: IntegrationId, scope: string): boolean {
    const scopes = this.tokens.get(integrationId) ?? [];
    return scopes.some((s) => s.scopes.includes(scope));
  }
}

export const defaultAuth = new AuthService();
