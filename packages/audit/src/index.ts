import { randomUUID } from "crypto";
import type { AuditEvent, UserId } from "../../schemas/src/index.ts";

// Fields that must never be written to the audit log (spec section 15).
const REDACT_KEYS = /password|token|otp|secret|pin|credential|api_key|apikey/i;

/** Privacy-minimizing redaction of arbitrary objects. */
export function redact(value: unknown): unknown {
  if (value === null || value === undefined) return value;
  if (typeof value === "string") {
    return REDACT_KEYS.test(value) ? "[REDACTED]" : value;
  }
  if (Array.isArray(value)) return value.map(redact);
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = REDACT_KEYS.test(k) ? "[REDACTED]" : redact(v);
    }
    return out;
  }
  return value;
}

export interface AuditLoggerOptions {
  maxEvents?: number;
}

export class AuditLogger {
  private events: AuditEvent[] = [];
  private readonly maxEvents: number;

  constructor(options: AuditLoggerOptions = {}) {
    this.maxEvents = options.maxEvents ?? 10000;
  }

  log(event: Omit<AuditEvent, "id" | "when">): AuditEvent {
    const auditEvent: AuditEvent = {
      id: randomUUID(),
      when: new Date().toISOString(),
      ...event,
      result: event.result ? redact(event.result) : undefined,
    };
    this.events.unshift(auditEvent);
    if (this.events.length > this.maxEvents) this.events.pop();
    return auditEvent;
  }

  list(filter?: {
    actor?: string;
    accountId?: UserId;
    resource?: string;
    action?: string;
  }): AuditEvent[] {
    let result = [...this.events];
    if (filter?.actor) result = result.filter((e) => e.actor === filter.actor);
    if (filter?.accountId) result = result.filter((e) => e.accountId === filter.accountId);
    if (filter?.resource) result = result.filter((e) => e.resource === filter.resource);
    if (filter?.action) result = result.filter((e) => e.action === filter.action);
    return result;
  }

  get(id: string): AuditEvent | undefined {
    return this.events.find((e) => e.id === id);
  }

  count(): number {
    return this.events.length;
  }
}

export const defaultAudit = new AuditLogger();
