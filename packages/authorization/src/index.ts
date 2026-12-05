import type {
  AccountId,
  UserId,
  DeviceId,
  ToolRisk,
  Platform,
} from "../../schemas/src/index.ts";
import type { Database } from "../../database/src/index.ts";
import { defaultPolicy } from "../../policy/src/index.ts";
import { defaultAudit } from "../../audit/src/index.ts";

// ---------------------------------------------------------------------------
// Centralized tenant/object authorization service (spec Section 8).
//
// All authorization decisions flow through this service. It combines
// authentication (AuthService) with policy evaluation (PolicyEngine) and
// enforces tenant isolation at the object level.
//
// Dual-mode: PostgreSQL + Redis when configured, in-memory Maps otherwise.
// ---------------------------------------------------------------------------

export interface AuthorizationContext {
  userId: UserId;
  accountId: AccountId;
  deviceId: DeviceId;
}

export interface AuthorizationResult {
  allowed: boolean;
  reason: string;
  requiresConfirmation: boolean;
  idempotencyKey?: string;
}

export class AuthorizationService {
  private readonly database: Database | undefined;

  constructor(options: { database?: Database } = {}) {
    this.database = options.database;
  }

  private get useDb(): boolean {
    return this.database !== undefined;
  }

  // ------------------------------------------------------------------
  // Authorize an action: evaluate policy for a tool execution.
  // Returns the policy decision including whether confirmation is required.
  // ------------------------------------------------------------------

  async authorizeAction(
    ctx: AuthorizationContext,
    toolId: string,
    risk: ToolRisk,
    platform: Platform,
    input: Record<string, unknown> = {},
  ): Promise<AuthorizationResult> {
    // Identity is derived solely from the session context — never from caller input.
    const response = await defaultPolicy.evaluate({
      actor: ctx.userId,
      accountId: ctx.accountId,
      toolId,
      input,
      risk,
      platform,
    });

    const result: AuthorizationResult = {
      allowed: response.decision !== "deny",
      reason: response.reasons.join("; "),
      requiresConfirmation: response.requiredConfirmation,
      idempotencyKey: response.idempotencyKey,
    };

    if (!result.allowed) {
      await defaultAudit.log({
        actor: ctx.userId,
        accountId: ctx.accountId,
        resource: `tool:${toolId}`,
        action: "authorization_denied",
        policy: response.reasons.join("; "),
        tool: toolId,
        result: { decision: response.decision },
      });
    }

    return result;
  }

  // ------------------------------------------------------------------
  // Tenant isolation: check if an object's account matches the actor's account.
  // Denies cross-account access.
  // ------------------------------------------------------------------

  checkTenantAccess(ctx: AuthorizationContext, objectAccountId: AccountId | undefined | null): AuthorizationResult {
    if (objectAccountId === undefined || objectAccountId === null) {
      // Object has no account — allow (system-level resource).
      return { allowed: true, reason: "No account boundary", requiresConfirmation: false };
    }
    if (!ctx.accountId) {
      return { allowed: false, reason: "Actor has no account", requiresConfirmation: false };
    }
    if (ctx.accountId !== objectAccountId) {
      return {
        allowed: false,
        reason: `Account mismatch: object belongs to ${objectAccountId}, actor is in ${ctx.accountId}`,
        requiresConfirmation: false,
      };
    }
    return { allowed: true, reason: "Tenant access OK", requiresConfirmation: false };
  }

  // ------------------------------------------------------------------
  // Ownership check: check if an object's userId matches the actor's userId.
  // ------------------------------------------------------------------

  checkOwnership(ctx: AuthorizationContext, objectUserId: UserId | undefined | null): AuthorizationResult {
    if (objectUserId === undefined || objectUserId === null) {
      return { allowed: true, reason: "No owner boundary", requiresConfirmation: false };
    }
    if (objectUserId !== ctx.userId) {
      return {
        allowed: false,
        reason: `Ownership mismatch: object owned by ${objectUserId}, actor is ${ctx.userId}`,
        requiresConfirmation: false,
      };
    }
    return { allowed: true, reason: "Ownership OK", requiresConfirmation: false };
  }

  // ------------------------------------------------------------------
  // Combined access check: tenant isolation AND ownership.
  // ------------------------------------------------------------------

  checkAccess(
    ctx: AuthorizationContext,
    objectUserId: UserId | undefined | null,
    objectAccountId: AccountId | undefined | null,
  ): AuthorizationResult {
    const ownership = this.checkOwnership(ctx, objectUserId);
    if (!ownership.allowed) return ownership;
    const tenancy = this.checkTenantAccess(ctx, objectAccountId);
    if (!tenancy.allowed) return tenancy;
    return { allowed: true, reason: "Access OK", requiresConfirmation: false };
  }

  // ------------------------------------------------------------------
  // Require authorization: throw if not allowed.
  // ------------------------------------------------------------------

  async requireAuthorization(
    ctx: AuthorizationContext,
    toolId: string,
    risk: ToolRisk,
    platform: Platform,
    input: Record<string, unknown> = {},
  ): Promise<AuthorizationResult> {
    const result = await this.authorizeAction(ctx, toolId, risk, platform, input);
    if (!result.allowed) {
      throw new Error(`Authorization denied: ${result.reason}`);
    }
    return result;
  }

  // ------------------------------------------------------------------
  // Require tenant access: throw if cross-account.
  // ------------------------------------------------------------------

  requireTenantAccess(
    ctx: AuthorizationContext,
    objectAccountId: AccountId | undefined | null,
  ): void {
    const result = this.checkTenantAccess(ctx, objectAccountId);
    if (!result.allowed) {
      throw new Error(`Tenant access denied: ${result.reason}`);
    }
  }

  // ------------------------------------------------------------------
  // Require ownership: throw if not the owner.
  // ------------------------------------------------------------------

  requireOwnership(
    ctx: AuthorizationContext,
    objectUserId: UserId | undefined | null,
  ): void {
    const result = this.checkOwnership(ctx, objectUserId);
    if (!result.allowed) {
      throw new Error(`Ownership denied: ${result.reason}`);
    }
  }
}

/** Default singleton authorization instance. */
export const defaultAuthz = new AuthorizationService();
