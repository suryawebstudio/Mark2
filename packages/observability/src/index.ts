import { z } from "zod";
import type { AccountId } from "../../schemas/src/index.ts";
import { AccountIdSchema } from "../../schemas/src/index.ts";
import { defaultDatabase } from "../../database/src/index.ts";
import type { Database } from "../../database/src/index.ts";

// ---------------------------------------------------------------------------
// Observability (spec section 7, 21)
// Measure latency, task completion, tool success, policy compliance,
// escalation quality, duplicate-action rate, human override rate,
// privacy incidents, user satisfaction, repeat-contact rate.
// Logs privacy-minimized: no raw credentials or unnecessary screen/camera/message content.
// ---------------------------------------------------------------------------

export const MetricPointSchema = z.object({
  name: z.string(),
  value: z.number(),
  labels: z.record(z.string(), z.string()).default({}),
  accountId: AccountIdSchema.optional(), // tenant boundary for isolation
  timestamp: z.string().datetime(),
});
export type MetricPoint = z.infer<typeof MetricPointSchema>;

export const LogEntrySchema = z.object({
  level: z.enum(["debug", "info", "warn", "error", "fatal"]),
  message: z.string(),
  service: z.string(),
  accountId: AccountIdSchema.optional(), // tenant boundary for isolation
  labels: z.record(z.string(), z.string()).default({}),
  // Privacy: sensitive fields redacted before storage
  redacted: z.boolean().default(false),
  timestamp: z.string().datetime(),
});
export type LogEntry = z.infer<typeof LogEntrySchema>;

export const HealthCheckSchema = z.object({
  service: z.string(),
  status: z.enum(["healthy", "degraded", "unhealthy"]),
  latencyMs: z.number(),
  checks: z.array(z.object({ name: z.string(), ok: z.boolean(), detail: z.string().optional() })),
  accountId: AccountIdSchema.optional(), // tenant boundary for isolation
  timestamp: z.string().datetime(),
});
export type HealthCheck = z.infer<typeof HealthCheckSchema>;

export const AlertSchema = z.object({
  id: z.string().uuid(),
  rule: z.string(),
  severity: z.enum(["info", "warning", "critical"]),
  message: z.string(),
  triggeredAt: z.string().datetime(),
  resolvedAt: z.string().datetime().optional(),
  accountId: AccountIdSchema.optional(), // tenant boundary for isolation
});
export type Alert = z.infer<typeof AlertSchema>;

// ---------------------------------------------------------------------------
// Observability service with dual-mode persistence (PostgreSQL + in-memory)
// ---------------------------------------------------------------------------

export class ObservabilityService {
  private metrics: MetricPoint[] = [];
  private logs: LogEntry[] = [];
  private alerts = new Map<string, Alert>();
  private health = new Map<string, HealthCheck>();
  private readonly maxPoints = 10000;
  private readonly maxLogs = 10000;
  private readonly database: Database | undefined;

  constructor(options: { database?: Database } = {}) {
    this.database = options.database;
  }

  private get useDb(): boolean {
    return this.database !== undefined;
  }

  // ------------------------------------------------------------------
  // PostgreSQL persistence helpers
  // ------------------------------------------------------------------

  private async dbRecordMetric(point: MetricPoint): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO observability_metrics (name, value, labels, account_id, timestamp)
       VALUES ($1, $2, $3, $4, $5)`,
      [point.name, point.value, JSON.stringify(point.labels), point.accountId ?? null, point.timestamp],
    );
  }

  private async dbListMetrics(name?: string, accountId?: AccountId): Promise<MetricPoint[]> {
    if (!this.database) return [];
    let sql = `SELECT name, value, labels, account_id AS "accountId", timestamp
               FROM observability_metrics`;
    const params: unknown[] = [];
    const conditions: string[] = [];
    if (name) {
      conditions.push(`name = $${params.length + 1}`);
      params.push(name);
    }
    if (accountId) {
      conditions.push(`account_id = $${params.length + 1}`);
      params.push(accountId);
    }
    if (conditions.length > 0) sql += ` WHERE ` + conditions.join(" AND ");
    sql += ` ORDER BY timestamp DESC LIMIT 10000`;
    const rows = await this.database.query<MetricPoint & { labels: unknown }>(sql, params);
    return rows.map((r) => ({
      name: r.name,
      value: r.value,
      labels: typeof r.labels === "string" ? JSON.parse(r.labels) : r.labels,
      accountId: r.accountId,
      timestamp: r.timestamp,
    }));
  }

  private async dbRecordLog(entry: LogEntry): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO observability_logs (level, message, service, account_id, labels, redacted, timestamp)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [entry.level, entry.message, entry.service, entry.accountId ?? null,
       JSON.stringify(entry.labels), entry.redacted, entry.timestamp],
    );
  }

  private async dbListLogs(level?: string, service?: string, accountId?: AccountId): Promise<LogEntry[]> {
    if (!this.database) return [];
    let sql = `SELECT level, message, service, account_id AS "accountId", labels, redacted, timestamp
               FROM observability_logs`;
    const params: unknown[] = [];
    const conditions: string[] = [];
    if (level) {
      conditions.push(`level = $${params.length + 1}`);
      params.push(level);
    }
    if (service) {
      conditions.push(`service = $${params.length + 1}`);
      params.push(service);
    }
    if (accountId) {
      conditions.push(`account_id = $${params.length + 1}`);
      params.push(accountId);
    }
    if (conditions.length > 0) sql += ` WHERE ` + conditions.join(" AND ");
    sql += ` ORDER BY timestamp DESC LIMIT 10000`;
    const rows = await this.database.query<LogEntry & { labels: unknown }>(sql, params);
    return rows.map((r) => ({
      level: r.level,
      message: r.message,
      service: r.service,
      accountId: r.accountId,
      labels: typeof r.labels === "string" ? JSON.parse(r.labels) : r.labels,
      redacted: r.redacted,
      timestamp: r.timestamp,
    }));
  }

  private async dbSetHealth(check: HealthCheck): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO observability_health (service, status, latency_ms, checks, account_id, timestamp)
       VALUES ($1, $2, $3, $4, $5, $6)
       ON CONFLICT (service) DO UPDATE SET
         status = EXCLUDED.status,
         latency_ms = EXCLUDED.latency_ms,
         checks = EXCLUDED.checks,
         account_id = EXCLUDED.account_id,
         timestamp = EXCLUDED.timestamp`,
      [check.service, check.status, check.latencyMs, JSON.stringify(check.checks),
       check.accountId ?? null, check.timestamp],
    );
  }

  private async dbListHealth(accountId?: AccountId): Promise<HealthCheck[]> {
    if (!this.database) return [];
    let sql = `SELECT service, status, latency_ms AS "latencyMs", checks, account_id AS "accountId", timestamp
               FROM observability_health`;
    const params: unknown[] = [];
    if (accountId) {
      sql += ` WHERE account_id = $${params.length + 1}`;
      params.push(accountId);
    }
    const rows = await this.database.query<HealthCheck & { checks: unknown }>(sql, params);
    return rows.map((r) => ({
      service: r.service,
      status: r.status,
      latencyMs: r.latencyMs,
      checks: typeof r.checks === "string" ? JSON.parse(r.checks) : r.checks,
      accountId: r.accountId,
      timestamp: r.timestamp,
    }));
  }

  private async dbTriggerAlert(alert: Alert): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO observability_alerts (id, rule, severity, message, triggered_at, resolved_at, account_id)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [alert.id, alert.rule, alert.severity, alert.message, alert.triggeredAt,
       alert.resolvedAt ?? null, alert.accountId ?? null],
    );
  }

  private async dbListAlerts(resolved?: boolean, accountId?: AccountId): Promise<Alert[]> {
    if (!this.database) return [];
    let sql = `SELECT id, rule, severity, message, triggered_at AS "triggeredAt",
                     resolved_at AS "resolvedAt", account_id AS "accountId"
               FROM observability_alerts`;
    const params: unknown[] = [];
    const conditions: string[] = [];
    if (resolved !== undefined) {
      conditions.push(`resolved_at IS ${resolved ? "NOT NULL" : "NULL"}`);
    }
    if (accountId) {
      conditions.push(`account_id = $${params.length + 1}`);
      params.push(accountId);
    }
    if (conditions.length > 0) sql += ` WHERE ` + conditions.join(" AND ");
    sql += ` ORDER BY triggered_at DESC`;
    const rows = await this.database.query<Alert>(sql, params);
    return rows;
  }

  // Record a metric (e.g. task completion, tool success rate).
  async recordMetric(name: string, value: number, labels: Record<string, string> = {}, accountId?: AccountId): Promise<void> {
    const point: MetricPoint = { name, value, labels, accountId, timestamp: new Date().toISOString() };
    if (this.useDb) {
      // DB write must succeed; metric is not valid until persisted.
      await this.dbRecordMetric(point);
    } else {
      this.metrics.push(point);
      if (this.metrics.length > this.maxPoints) this.metrics.shift();
    }
  }

  async getMetricsAsync(name?: string, accountId?: AccountId): Promise<MetricPoint[]> {
    if (this.useDb) {
      return this.dbListMetrics(name, accountId);
    }
    let result = [...this.metrics];
    if (name) result = result.filter((m) => m.name === name);
    if (accountId) result = result.filter((m) => m.accountId && m.accountId === accountId);
    return Promise.resolve(result);
  }

  getMetrics(name?: string, accountId?: AccountId): MetricPoint[] {
    if (this.useDb) {
      throw new Error("getMetrics not available synchronously in DB mode; use getMetricsAsync");
    }
    let result = [...this.metrics];
    if (name) result = result.filter((m) => m.name === name);
    if (accountId) result = result.filter((m) => m.accountId && m.accountId === accountId);
    return result;
  }

  // Privacy-minimized log: redact sensitive fields.
  async log(level: LogEntry["level"], message: string, service: string, labels: Record<string, string> = {}, accountId?: AccountId): Promise<void> {
    const entry: LogEntry = {
      level,
      message: this.redact(message),
      service,
      accountId,
      labels: this.redactLabels(labels),
      redacted: true,
      timestamp: new Date().toISOString(),
    };
    if (this.useDb) {
      // DB write must succeed; log entry is not valid until persisted.
      await this.dbRecordLog(entry);
    } else {
      this.logs.push(entry);
      if (this.logs.length > this.maxLogs) this.logs.shift();
    }
  }

  async getLogsAsync(level?: LogEntry["level"], service?: string, accountId?: AccountId): Promise<LogEntry[]> {
    if (this.useDb) {
      return this.dbListLogs(level, service, accountId);
    }
    let result = [...this.logs];
    if (level) result = result.filter((l) => l.level === level);
    if (service) result = result.filter((l) => l.service === service);
    if (accountId) result = result.filter((l) => l.accountId && l.accountId === accountId);
    return Promise.resolve(result);
  }

  getLogs(level?: LogEntry["level"], service?: string, accountId?: AccountId): LogEntry[] {
    if (this.useDb) {
      throw new Error("getLogs not available synchronously in DB mode; use getLogsAsync");
    }
    let result = [...this.logs];
    if (level) result = result.filter((l) => l.level === level);
    if (service) result = result.filter((l) => l.service === service);
    if (accountId) result = result.filter((l) => l.accountId && l.accountId === accountId);
    return result;
  }

  private redact(text: string): string {
    return text.replace(/password|token|secret|api_key|credential/gi, "[REDACTED]");
  }

  private redactLabels(labels: Record<string, string>): Record<string, string> {
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(labels)) {
      out[k] = /password|token|secret|api_key|credential/i.test(k) ? "[REDACTED]" : v;
    }
    return out;
  }

  // Health check registration
  async setHealth(service: string, health: HealthCheck, accountId?: AccountId): Promise<void> {
    const entry: HealthCheck = { ...health, accountId };
    if (this.useDb) {
      // DB write must succeed; health entry is not valid until persisted.
      await this.dbSetHealth(entry);
    } else {
      this.health.set(service, entry);
    }
  }

  async getHealthAsync(service: string, accountId?: AccountId): Promise<HealthCheck | undefined> {
    if (this.useDb) {
      const all = await this.dbListHealth(accountId);
      return all.find((h) => h.service === service);
    }
    const h = this.health.get(service);
    if (!h) return undefined;
    if (accountId && (!h.accountId || h.accountId !== accountId)) return undefined;
    return h;
  }

  getHealth(service: string, accountId?: AccountId): HealthCheck | undefined {
    if (this.useDb) {
      return undefined;
    }
    const h = this.health.get(service);
    if (!h) return undefined;
    if (accountId && (!h.accountId || h.accountId !== accountId)) return undefined;
    return h;
  }

  async listHealthAsync(accountId?: AccountId): Promise<HealthCheck[]> {
    if (this.useDb) {
      return this.dbListHealth(accountId);
    }
    return Promise.resolve(Array.from(this.health.values()).filter((h) => {
      if (accountId && (!h.accountId || h.accountId !== accountId)) return false;
      return true;
    }));
  }

  listHealth(accountId?: AccountId): HealthCheck[] {
    if (this.useDb) {
      return [];
    }
    return Array.from(this.health.values()).filter((h) => {
      if (accountId && (!h.accountId || h.accountId !== accountId)) return false;
      return true;
    });
  }

  // Trigger an alert
  async triggerAlert(rule: string, severity: Alert["severity"], message: string, accountId?: AccountId): Promise<Alert> {
    const alert: Alert = {
      id: crypto.randomUUID(),
      rule,
      severity,
      message,
      triggeredAt: new Date().toISOString(),
      accountId,
    };
    if (this.useDb) {
      // DB write must succeed; alert is not valid until persisted.
      await this.dbTriggerAlert(alert);
    } else {
      this.alerts.set(alert.id, alert);
    }
    return alert;
  }

  async resolveAlert(id: string, accountId?: AccountId): Promise<Alert | undefined> {
    if (this.useDb) {
      const all = await this.dbListAlerts(undefined, accountId);
      const alert = all.find((a) => a.id === id);
      if (!alert) return undefined;
      if (this.database) {
        await this.database.query(
          `UPDATE observability_alerts SET resolved_at = $2
           WHERE id = $1 AND ($3::uuid IS NULL OR account_id = $3)`,
          [id, new Date().toISOString(), accountId ?? null],
        );
      }
      return { ...alert, resolvedAt: new Date().toISOString() };
    }
    const alert = this.alerts.get(id);
    if (!alert) return undefined;
    if (accountId && alert.accountId !== accountId) return undefined;
    alert.resolvedAt = new Date().toISOString();
    this.alerts.set(id, alert);
    return alert;
  }

  async listAlertsAsync(resolved?: boolean, accountId?: AccountId): Promise<Alert[]> {
    if (this.useDb) {
      return this.dbListAlerts(resolved, accountId);
    }
    let result = Array.from(this.alerts.values());
    if (resolved !== undefined) result = result.filter((a) => (a.resolvedAt ? true : false) === resolved);
    if (accountId) result = result.filter((a) => a.accountId && a.accountId === accountId);
    return Promise.resolve(result);
  }

  listAlerts(resolved?: boolean, accountId?: AccountId): Alert[] {
    if (this.useDb) {
      throw new Error("listAlerts not available synchronously in DB mode; use listAlertsAsync");
    }
    let result = Array.from(this.alerts.values());
    if (resolved !== undefined) result = result.filter((a) => (a.resolvedAt ? true : false) === resolved);
    if (accountId) result = result.filter((a) => a.accountId && a.accountId === accountId);
    return result;
  }

  // Derived: duplicate-action rate from idempotency (proxy via metric).
  duplicateActionRate(accountId?: AccountId): number {
    if (this.useDb) {
      return 0;
    }
    const dup = this.getMetrics("duplicate_action", accountId);
    const total = this.getMetrics("action_executed", accountId);
    if (total.length === 0) return 0;
    const d = dup.reduce((s, m) => s + m.value, 0);
    const t = total.reduce((s, m) => s + m.value, 0) || 1;
    return d / t;
  }

  async duplicateActionRateAsync(accountId?: AccountId): Promise<number> {
    if (this.useDb) {
      return 0;
    }
    const dup = await this.getMetricsAsync("duplicate_action", accountId);
    const total = await this.getMetricsAsync("action_executed", accountId);
    if (total.length === 0) return 0;
    const d = dup.reduce((s, m) => s + m.value, 0);
    const t = total.reduce((s, m) => s + m.value, 0) || 1;
    return d / t;
  }

  // Privacy incident counter
  async recordPrivacyIncident(accountId?: AccountId): Promise<void> {
    await this.recordMetric("privacy_incident", 1, {}, accountId);
    await this.triggerAlert("privacy_incident", "critical", "Privacy incident detected", accountId);
  }
}

/** Default singleton observability instance. */
export const defaultObservability = new ObservabilityService(
  process.env.DATABASE_URL || process.env.MARK_PG_HOST ? { database: defaultDatabase } : {},
);
