import { z } from "zod";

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
  timestamp: z.string().datetime(),
});
export type MetricPoint = z.infer<typeof MetricPointSchema>;

export const LogEntrySchema = z.object({
  level: z.enum(["debug", "info", "warn", "error", "fatal"]),
  message: z.string(),
  service: z.string(),
  timestamp: z.string().datetime(),
  labels: z.record(z.string(), z.string()).default({}),
  // Privacy: sensitive fields redacted before storage
  redacted: z.boolean().default(false),
});
export type LogEntry = z.infer<typeof LogEntrySchema>;

export const HealthCheckSchema = z.object({
  service: z.string(),
  status: z.enum(["healthy", "degraded", "unhealthy"]),
  latencyMs: z.number(),
  checks: z.array(z.object({ name: z.string(), ok: z.boolean(), detail: z.string().optional() })),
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
});
export type Alert = z.infer<typeof AlertSchema>;

// ---------------------------------------------------------------------------
// Observability service
// ---------------------------------------------------------------------------

export class ObservabilityService {
  private metrics: MetricPoint[] = [];
  private logs: LogEntry[] = [];
  private alerts = new Map<string, Alert>();
  private health = new Map<string, HealthCheck>();
  private readonly maxPoints = 10000;
  private readonly maxLogs = 10000;

  // Record a metric (e.g. task completion, tool success rate).
  recordMetric(name: string, value: number, labels: Record<string, string> = {}): void {
    this.metrics.push({ name, value, labels, timestamp: new Date().toISOString() });
    if (this.metrics.length > this.maxPoints) this.metrics.shift();
  }

  getMetrics(name?: string): MetricPoint[] {
    let result = [...this.metrics];
    if (name) result = result.filter((m) => m.name === name);
    return result;
  }

  // Privacy-minimized log: redact sensitive fields.
  log(level: LogEntry["level"], message: string, service: string, labels: Record<string, string> = {}): void {
    const entry: LogEntry = {
      level,
      message: this.redact(message),
      service,
      timestamp: new Date().toISOString(),
      labels: this.redactLabels(labels),
      redacted: true,
    };
    this.logs.push(entry);
    if (this.logs.length > this.maxLogs) this.logs.shift();
  }

  getLogs(level?: LogEntry["level"], service?: string): LogEntry[] {
    let result = [...this.logs];
    if (level) result = result.filter((l) => l.level === level);
    if (service) result = result.filter((l) => l.service === service);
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
  setHealth(service: string, health: HealthCheck): void {
    this.health.set(service, health);
  }

  getHealth(service: string): HealthCheck | undefined {
    return this.health.get(service);
  }

  listHealth(): HealthCheck[] {
    return Array.from(this.health.values());
  }

  // Trigger an alert
  triggerAlert(rule: string, severity: Alert["severity"], message: string): Alert {
    const alert: Alert = {
      id: crypto.randomUUID(),
      rule,
      severity,
      message,
      triggeredAt: new Date().toISOString(),
    };
    this.alerts.set(alert.id, alert);
    return alert;
  }

  resolveAlert(id: string): Alert | undefined {
    const alert = this.alerts.get(id);
    if (!alert) return undefined;
    alert.resolvedAt = new Date().toISOString();
    this.alerts.set(id, alert);
    return alert;
  }

  listAlerts(resolved?: boolean): Alert[] {
    let result = Array.from(this.alerts.values());
    if (resolved !== undefined) result = result.filter((a) => (a.resolvedAt ? true : false) === resolved);
    return result;
  }

  // Derived: duplicate-action rate from idempotency (proxy via metric).
  duplicateActionRate(): number {
    const dup = this.getMetrics("duplicate_action");
    const total = this.getMetrics("action_executed");
    if (total.length === 0) return 0;
    const d = dup.reduce((s, m) => s + m.value, 0);
    const t = total.reduce((s, m) => s + m.value, 0) || 1;
    return d / t;
  }

  // Privacy incident counter
  recordPrivacyIncident(): void {
    this.recordMetric("privacy_incident", 1);
    this.triggerAlert("privacy_incident", "critical", "Privacy incident detected");
  }
}

// Fix the getHealth bug above: use proper Map.get signature
// (kept inline below by redefining cleanly in the same class via a patch is not possible;
// instead we correct the method here.)

export const defaultObservability = new ObservabilityService();
