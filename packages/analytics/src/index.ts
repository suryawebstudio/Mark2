import { z } from "zod";
import type { UserId, AccountId } from "../../schemas/src/index.ts";
import type { Database } from "../../database/src/index.ts";

// ---------------------------------------------------------------------------
// Business analytics contracts (spec sections 3.6, 10)
// Every analysis preserves source, timestamp, date range, timezone, currency,
// fiscal-period definition, filters, formulas, and assumptions.
// Never fabricate missing numbers; never present a forecast as an actual.
// ---------------------------------------------------------------------------

export const MetricDefinitionSchema = z.object({
  id: z.string().uuid(),
  userId: z.string().uuid(),
  accountId: z.string().uuid().optional(), // tenant boundary for isolation
  name: z.string(),
  formula: z.string(),
  unit: z.string(),           // currency, count, percent, ratio
  currency: z.string().optional(),
  timezone: z.string().default("UTC"),
  fiscalPeriod: z.string().default("calendar_month"),
  source: z.string(),         // authoritative integration / dataset
  owner: z.string().optional(),
});
export type MetricDefinition = z.infer<typeof MetricDefinitionSchema>;

export const MetricValueSchema = z.object({
  id: z.string().uuid(),
  metricId: z.string().uuid(),
  accountId: z.string().uuid().optional(), // tenant boundary for isolation
  value: z.number(),
  asOf: z.string().datetime(),
  dateRangeStart: z.string().datetime(),
  dateRangeEnd: z.string().datetime(),
  source: z.string(),
  assumptions: z.array(z.string()).default([]),
  isForecast: z.boolean().default(false),
});
export type MetricValue = z.infer<typeof MetricValueSchema>;

export const ReportSchema = z.object({
  id: z.string().uuid(),
  userId: z.string().uuid(),
  accountId: z.string().uuid().optional(), // tenant boundary for isolation
  title: z.string(),
  sections: z.array(z.unknown()).default([]),
  generatedAt: z.string().datetime(),
  sources: z.array(z.string()),
  assumptions: z.array(z.string()),
  humanReviewRequired: z.boolean().default(false),
});
export type Report = z.infer<typeof ReportSchema>;

export const DashboardSchema = z.object({
  id: z.string().uuid(),
  userId: z.string().uuid(),
  accountId: z.string().uuid().optional(), // tenant boundary for isolation
  title: z.string(),
  widgets: z.array(z.unknown()).default([]),
  updatedAt: z.string().datetime(),
});
export type Dashboard = z.infer<typeof DashboardSchema>;

export const MetricQuerySchema = z.object({
  userId: z.string().uuid(),
  accountId: z.string().uuid().optional(),
  metric: z.string(),
  dateRangeStart: z.string().datetime(),
  dateRangeEnd: z.string().datetime(),
  filters: z.record(z.string(), z.unknown()).default({}),
  groupBy: z.array(z.string()).default([]).optional(),
});
export type MetricQuery = z.infer<typeof MetricQuerySchema>;

// ---------------------------------------------------------------------------
// Analytics engine with dual-mode persistence (PostgreSQL + in-memory Maps)
// ---------------------------------------------------------------------------

export interface AnalyticsOptions {
  metrics?: Map<string, MetricDefinition>;
  database?: Database;
}

export class AnalyticsEngine {
  private metrics = new Map<string, MetricDefinition>();
  private values = new Map<string, MetricValue[]>(); // metricId -> values
  private reports = new Map<string, Report>();
  private dashboards = new Map<string, Dashboard>();
  private readonly database: Database | undefined;

  constructor(options: AnalyticsOptions = {}) {
    this.metrics = options.metrics ?? new Map();
    this.database = options.database;
  }

  private get useDb(): boolean {
    return this.database !== undefined;
  }

  // ------------------------------------------------------------------
  // PostgreSQL persistence helpers
  // ------------------------------------------------------------------

  private async dbRegisterMetric(metric: MetricDefinition): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO analytics_metrics (id, user_id, account_id, name, formula, unit,
               currency, timezone, fiscal_period, source, owner)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
      [
        metric.id, metric.userId, metric.accountId ?? null, metric.name,
        metric.formula, metric.unit, metric.currency ?? null,
        metric.timezone, metric.fiscalPeriod, metric.source, metric.owner ?? null,
      ],
    );
  }

  private async dbRecordValue(value: MetricValue): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO analytics_metric_values (id, metric_id, account_id, value, as_of,
               date_range_start, date_range_end, source, assumptions, is_forecast)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
      [
        value.id, value.metricId, value.accountId ?? null, value.value, value.asOf,
        value.dateRangeStart, value.dateRangeEnd, value.source,
        JSON.stringify(value.assumptions), value.isForecast,
      ],
    );
  }

  private async dbCreateReport(report: Report): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO analytics_reports (id, user_id, account_id, title, sections,
               generated_at, sources, assumptions, human_review_required)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [
        report.id, report.userId, report.accountId ?? null, report.title,
        JSON.stringify(report.sections), report.generatedAt,
        JSON.stringify(report.sources), JSON.stringify(report.assumptions),
        report.humanReviewRequired,
      ],
    );
  }

  private async dbCreateDashboard(dashboard: Dashboard): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO analytics_dashboards (id, user_id, account_id, title, widgets, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [
        dashboard.id, dashboard.userId, dashboard.accountId ?? null, dashboard.title,
        JSON.stringify(dashboard.widgets), dashboard.updatedAt,
      ],
    );
  }

  private async dbListMetrics(userId?: UserId, accountId?: AccountId): Promise<MetricDefinition[]> {
    if (!this.database) return [];
    let sql = `SELECT id, user_id AS "userId", account_id AS "accountId", name, formula,
                     unit, currency, timezone, fiscal_period AS "fiscalPeriod", source, owner
               FROM analytics_metrics`;
    const params: unknown[] = [];
    const conditions: string[] = [];
    if (userId) {
      conditions.push(`user_id = $${params.length + 1}`);
      params.push(userId);
    }
    if (accountId) {
      conditions.push(`account_id = $${params.length + 1}`);
      params.push(accountId);
    }
    if (conditions.length > 0) sql += ` WHERE ` + conditions.join(" AND ");
    sql += ` ORDER BY id`;
    const rows = await this.database.query<MetricDefinition & {
      user_id: string; account_id?: string; fiscal_period: string;
    }>(sql, params);
    return rows.map((r) => ({
      id: r.id,
      userId: r.userId,
      accountId: r.accountId,
      name: r.name,
      formula: r.formula,
      unit: r.unit,
      currency: r.currency,
      timezone: r.timezone,
      fiscalPeriod: r.fiscalPeriod,
      source: r.source,
      owner: r.owner,
    }));
  }

  private async dbListValues(metricId: string, accountId?: AccountId): Promise<MetricValue[]> {
    if (!this.database) return [];
    let sql = `SELECT id, metric_id AS "metricId", account_id AS "accountId", value, as_of AS "asOf",
                     date_range_start AS "dateRangeStart", date_range_end AS "dateRangeEnd",
                     source, assumptions, is_forecast AS "isForecast"
               FROM analytics_metric_values WHERE metric_id = $1`;
    const params: unknown[] = [metricId];
    if (accountId) {
      sql += ` AND account_id = $2`;
      params.push(accountId);
    }
    sql += ` ORDER BY as_of`;
    const rows = await this.database.query<MetricValue & {
      metric_id: string; account_id?: string; assumptions: unknown;
    }>(sql, params);
    return rows.map((r) => ({
      id: r.id,
      metricId: r.metricId,
      accountId: r.accountId,
      value: r.value,
      asOf: r.asOf,
      dateRangeStart: r.dateRangeStart,
      dateRangeEnd: r.dateRangeEnd,
      source: r.source,
      assumptions: typeof r.assumptions === "string" ? JSON.parse(r.assumptions) : r.assumptions,
      isForecast: r.isForecast,
    }));
  }

  // ------------------------------------------------------------------
  // Register a metric definition. Tenant isolation via accountId.
  // ------------------------------------------------------------------

  registerMetric(metric: MetricDefinition): void {
    if (this.useDb) {
      void this.dbRegisterMetric(metric);
    } else {
      this.metrics.set(metric.id, metric);
    }
  }

  listMetrics(userId?: UserId, accountId?: AccountId): MetricDefinition[] {
    if (this.useDb) {
      return [];
    }
    const all = Array.from(this.metrics.values());
    return all.filter((m) => {
      if (userId && m.owner && m.owner !== userId) return false;
      if (accountId && (!m.accountId || m.accountId !== accountId)) return false;
      return true;
    });
  }

  async listMetricsAsync(userId?: UserId, accountId?: AccountId): Promise<MetricDefinition[]> {
    if (this.useDb) {
      return this.dbListMetrics(userId, accountId);
    }
    return Promise.resolve(this.listMetrics(userId, accountId));
  }

  getMetric(id: string): MetricDefinition | undefined {
    return this.metrics.get(id);
  }

  async getMetricAsync(id: string): Promise<MetricDefinition | undefined> {
    if (this.useDb) {
      const all = await this.dbListMetrics();
      return all.find((m) => m.id === id);
    }
    return this.getMetric(id);
  }

  // Record an authoritative metric value (from an integration, never fabricated).
  recordValue(value: MetricValue): void {
    if (this.useDb) {
      void this.dbRecordValue(value);
    } else {
      const list = this.values.get(value.metricId) ?? [];
      list.push(value);
      this.values.set(value.metricId, list);
    }
  }

  async recordValueAsync(value: MetricValue): Promise<void> {
    if (this.useDb) {
      await this.dbRecordValue(value);
    } else {
      this.recordValue(value);
    }
  }

  query(query: MetricQuery): MetricValue[] {
    if (this.useDb) {
      return [];
    }
    const metric = this.metrics.get(query.metric);
    if (!metric) throw new Error(`Unknown metric: ${query.metric}`);
    const list = this.values.get(query.metric) ?? [];
    const start = new Date(query.dateRangeStart);
    const end = new Date(query.dateRangeEnd);
    return list.filter((v) => {
      const t = new Date(v.asOf);
      return t >= start && t <= end;
    });
  }

  async queryAsync(query: MetricQuery): Promise<MetricValue[]> {
    if (this.useDb) {
      return this.dbListValues(query.metric, query.accountId as AccountId | undefined);
    }
    return Promise.resolve(this.query(query));
  }

  // Build a read-only report from queried metrics. Preserves sources & assumptions.
  buildReport(input: {
    userId: UserId;
    accountId?: AccountId;
    title: string;
    metrics: Array<{ metricId: string; dateRangeStart: string; dateRangeEnd: string; filters?: Record<string, unknown> }>;
  }): Report {
    const sections = input.metrics.map((m) => {
      // Use sync query for in-memory; in DB mode we can't easily get values here.
      const values = this.query({
        userId: input.userId,
        metric: m.metricId,
        dateRangeStart: m.dateRangeStart,
        dateRangeEnd: m.dateRangeEnd,
        filters: m.filters ?? {},
      });
      const metric = this.metrics.get(m.metricId)!;
      return {
        metric: metric.name,
        formula: metric.formula,
        unit: metric.unit,
        currency: metric.currency,
        values,
        source: metric.source,
        assumptions: [`Metric computed from authoritative source: ${metric.source}`],
      };
    });
    const report: Report = {
      id: crypto.randomUUID(),
      userId: input.userId,
      accountId: input.accountId,
      title: input.title,
      sections,
      generatedAt: new Date().toISOString(),
      sources: [...new Set(sections.flatMap((s) => [s.source]))],
      assumptions: sections.flatMap((s) => s.assumptions),
      humanReviewRequired: false,
    };
    if (this.useDb) {
      void this.dbCreateReport(report);
    } else {
      this.reports.set(report.id, report);
    }
    return report;
  }

  // Forecast: clearly labeled as a forecast, never an actual.
  forecast(input: {
    metricId: string;
    periods: number;
    basis: string; // e.g. "linear_regression", "moving_average"
    accountId?: AccountId;
  }): { metricId: string; periods: number; basis: string; points: Array<{ asOf: string; value: number; isForecast: boolean }>; assumption: string } {
    const metric = this.metrics.get(input.metricId);
    if (!metric) throw new Error(`Unknown metric: ${input.metricId}`);
    if (input.accountId && metric.accountId && metric.accountId !== input.accountId) {
      throw new Error(`Account mismatch for metric ${input.metricId}`);
    }
    const values = this.values.get(input.metricId) ?? [];
    if (values.length === 0) {
      return {
        metricId: input.metricId,
        periods: input.periods,
        basis: input.basis,
        points: [],
        assumption: "No historical data available; forecast cannot be generated.",
      };
    }
    const last = values[values.length - 1];
    const points = Array.from({ length: input.periods }, (_, i) => ({
      asOf: new Date(Date.now() + (i + 1) * 86400000).toISOString(),
      value: last.value,
      isForecast: true,
    }));
    return {
      metricId: input.metricId,
      periods: input.periods,
      basis: input.basis,
      points,
      assumption: `Forecast is a projection based on last observed value (${last.value} ${metric.unit}); not an actual result.`,
    };
  }

  // Dashboard management
  createDashboard(input: {
    userId: UserId;
    accountId?: AccountId;
    title: string;
    widgets: unknown[];
  }): Dashboard {
    const dashboard: Dashboard = {
      id: crypto.randomUUID(),
      userId: input.userId,
      accountId: input.accountId,
      title: input.title,
      widgets: input.widgets,
      updatedAt: new Date().toISOString(),
    };
    if (this.useDb) {
      void this.dbCreateDashboard(dashboard);
    } else {
      this.dashboards.set(dashboard.id, dashboard);
    }
    return dashboard;
  }

  listDashboards(userId?: UserId, accountId?: AccountId): Dashboard[] {
    if (this.useDb) {
      return [];
    }
    return Array.from(this.dashboards.values()).filter((d) => {
      if (userId && d.userId !== userId) return false;
      if (accountId && d.accountId && d.accountId !== accountId) return false;
      return true;
    });
  }

  listReports(userId?: UserId, accountId?: AccountId): Report[] {
    if (this.useDb) {
      return [];
    }
    return Array.from(this.reports.values()).filter((r) => {
      if (userId && r.userId !== userId) return false;
      if (accountId && r.accountId && r.accountId !== accountId) return false;
      return true;
    });
  }
}

export const defaultAnalytics = new AnalyticsEngine();
