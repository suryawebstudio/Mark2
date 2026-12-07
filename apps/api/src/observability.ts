import crypto from "crypto";
import type { Request, Response, NextFunction, RequestHandler } from "express";

export type LogLevel = "info" | "warn" | "error";

type CounterKey = string;

interface HttpMetric {
  count: number;
  errors: number;
  durationSeconds: number;
}

const httpMetrics = new Map<CounterKey, HttpMetric>();
const startedAt = process.hrtime.bigint();

function safeRequestId(value: unknown): string {
  if (typeof value === "string" && /^[A-Za-z0-9._:-]{1,128}$/.test(value)) return value;
  return crypto.randomUUID();
}

function routeLabel(req: Request): string {
  const route = req.route?.path;
  if (typeof route === "string") return route;
  if (Array.isArray(route)) return route.join("|");
  return req.path.replace(/[0-9a-f]{8}-[0-9a-f-]{27,}/gi, ":id");
}

function metricKey(method: string, route: string, statusClass: string): CounterKey {
  return `${method}\u0000${route}\u0000${statusClass}`;
}

function observeRequest(method: string, route: string, statusCode: number, durationSeconds: number): void {
  const statusClass = `${Math.floor(statusCode / 100)}xx`;
  const key = metricKey(method, route, statusClass);
  const current = httpMetrics.get(key) ?? { count: 0, errors: 0, durationSeconds: 0 };
  current.count += 1;
  current.errors += statusCode >= 500 ? 1 : 0;
  current.durationSeconds += durationSeconds;
  httpMetrics.set(key, current);
}

function writeLog(level: LogLevel, message: string, fields: Record<string, unknown> = {}): void {
  const entry = {
    timestamp: new Date().toISOString(),
    level,
    service: "mark-api",
    message,
    ...fields,
  };
  const serialized = JSON.stringify(entry);
  if (level === "error") console.error(serialized);
  else if (level === "warn") console.warn(serialized);
  else console.log(serialized);
}

export function logProduction(level: LogLevel, message: string, fields: Record<string, unknown> = {}): void {
  writeLog(level, message, fields);
}

export function requestObservabilityMiddleware(): RequestHandler {
  return (req: Request, res: Response, next: NextFunction) => {
    const requestId = safeRequestId(req.header("x-request-id"));
    const started = process.hrtime.bigint();
    res.setHeader("X-Request-ID", requestId);
    res.once("finish", () => {
      const durationSeconds = Number(process.hrtime.bigint() - started) / 1_000_000_000;
      const route = routeLabel(req);
      observeRequest(req.method, route, res.statusCode, durationSeconds);
      writeLog(res.statusCode >= 500 ? "error" : res.statusCode >= 400 ? "warn" : "info", "http_request", {
        requestId,
        method: req.method,
        route,
        statusCode: res.statusCode,
        durationMs: Math.round(durationSeconds * 1000 * 100) / 100,
      });
    });
    next();
  };
}

function escapeLabel(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n");
}

export function renderPrometheusMetrics(): string {
  const lines: string[] = [
    "# HELP mark_api_process_uptime_seconds API process uptime in seconds.",
    "# TYPE mark_api_process_uptime_seconds gauge",
    `mark_api_process_uptime_seconds ${(Number(process.hrtime.bigint() - startedAt) / 1_000_000_000).toFixed(3)}`,
    "# HELP mark_http_requests_total HTTP requests completed by method, route, and status class.",
    "# TYPE mark_http_requests_total counter",
    "# HELP mark_http_request_errors_total HTTP 5xx responses by method and route.",
    "# TYPE mark_http_request_errors_total counter",
    "# HELP mark_http_request_duration_seconds_sum Total HTTP request duration in seconds.",
    "# TYPE mark_http_request_duration_seconds_sum counter",
  ];

  for (const [key, metric] of httpMetrics) {
    const [method, route, statusClass] = key.split("\u0000");
    const labels = `method="${escapeLabel(method)}",route="${escapeLabel(route)}",status_class="${statusClass}"`;
    lines.push(`mark_http_requests_total{${labels}} ${metric.count}`);
    lines.push(`mark_http_request_errors_total{${labels}} ${metric.errors}`);
    lines.push(`mark_http_request_duration_seconds_sum{${labels}} ${metric.durationSeconds.toFixed(6)}`);
  }
  return `${lines.join("\n")}\n`;
}

export function resetMetricsForTests(): void {
  httpMetrics.clear();
}
