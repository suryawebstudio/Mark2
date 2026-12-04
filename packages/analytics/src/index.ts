import { z } from "zod";
import type { UserId } from "../../schemas/src/index.ts";

// ---------------------------------------------------------------------------
// Business analytics contracts (spec sections 3.6, 10)
// Every analysis preserves source, timestamp, date range, timezone, currency,
// fiscal-period definition, filters, formulas, and assumptions.
// Never fabricate missing numbers; never present a forecast as an actual.
// ---------------------------------------------------------------------------

export const MetricDefinitionSchema = z.object({
  id: z.string().uuid(),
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
  metricId: z.string().uuid(),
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
  title: z.string(),
  sections: z.array(z.any()),
  generatedAt: z.string().datetime(),
  sources: z.array(z.string()),
  assumptions: z.array(z.string()),
  humanReviewRequired: z.boolean().default(false),
});
export type Report = z.infer<typeof ReportSchema>;

export const DashboardSchema = z.object({
  id: z.string().uuid(),
  userId: z.string().uuid(),
  title: z.string(),
  widgets: z.array(z.any()),
  updatedAt: z.string().datetime(),
});
export type Dashboard = z.infer<typeof DashboardSchema>;

export const MetricQuerySchema = z.object({
  userId: z.string().uuid(),
  metric: z.string(),
  dateRangeStart: z.string().datetime(),
  dateRangeEnd: z.string().datetime(),
  filters: z.record(z.string(), z.any()).default({}),
  groupBy: z.array(z.string()).default([]).optional(),
});
export type MetricQuery = z.infer<typeof MetricQuerySchema>;

// ---------------------------------------------------------------------------
// Analytics engine
// ---------------------------------------------------------------------------

export interface AnalyticsOptions {
  metrics?: Map<string, MetricDefinition>;
}

export class AnalyticsEngine {
  private metrics: Map<string, MetricDefinition>;
  private values = new Map<string, MetricValue[]>(); // metricId -> values

  constructor(options: AnalyticsOptions = {}) {
    this.metrics = options.metrics ?? new Map();
  }

  registerMetric(metric: MetricDefinition): void {
    this.metrics.set(metric.id, metric);
  }

  listMetrics(userId?: UserId): MetricDefinition[] {
    const all = Array.from(this.metrics.values());
    return userId ? all.filter((m) => m.owner === userId) : all;
  }

  getMetric(id: string): MetricDefinition | undefined {
    return this.metrics.get(id);
  }

  // Record an authoritative metric value (from an integration, never fabricated).
  recordValue(value: MetricValue): void {
    const list = this.values.get(value.metricId) ?? [];
    list.push(value);
    this.values.set(value.metricId, list);
  }

  query(query: MetricQuery): MetricValue[] {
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

  // Build a read-only report from queried metrics. Preserves sources & assumptions.
  buildReport(input: {
    userId: UserId;
    title: string;
    metrics: Array<{ metricId: string; dateRangeStart: string; dateRangeEnd: string; filters?: any }>;
  }): Report {
    const sections = input.metrics.map((m) => {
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
      title: input.title,
      sections,
      generatedAt: new Date().toISOString(),
      sources: [...new Set(sections.flatMap((s) => [s.source]))],
      assumptions: sections.flatMap((s) => s.assumptions),
      humanReviewRequired: false,
    };
    return report;
  }

  // Forecast: clearly labeled as a forecast, never an actual.
  forecast(input: {
    metricId: string;
    periods: number;
    basis: string; // e.g. "linear_regression", "moving_average"
  }): { metricId: string; periods: number; basis: string; points: Array<{ asOf: string; value: number; isForecast: boolean }>; assumption: string } {
    const metric = this.metrics.get(input.metricId);
    if (!metric) throw new Error(`Unknown metric: ${input.metricId}`);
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
}

export const defaultAnalytics = new AnalyticsEngine();
