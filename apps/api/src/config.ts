import { z } from "zod";

const EnvironmentSchema = z.enum(["development", "test", "staging", "production"]);

const RuntimeConfigSchema = z.object({
  nodeEnv: EnvironmentSchema,
  port: z.number().int().min(1).max(65_535),
  corsOrigins: z.array(z.string().url()).default([]),
  sessionSecret: z.string().optional(),
  csrfSecret: z.string().optional(),
  databaseUrl: z.string().url().optional(),
  redisUrl: z.string().url().optional(),
  modelGatewayProvider: z.enum(["mock", "gemini", "openai", "anthropic", "local"]).default("mock"),
  modelGatewayApiKey: z.string().optional(),
  modelGatewayModel: z.string().min(1).default("gemini-3.5-flash-lite"),
  modelGatewayRateLimitPerMinute: z.number().int().min(1).max(10000).default(60),
  resendApiKey: z.string().optional(),
  authEmailFrom: z.string().min(1).optional(),
  webUrl: z.string().url(),
});

export type RuntimeConfig = z.infer<typeof RuntimeConfigSchema>;

function splitOrigins(value: string | undefined): string[] {
  return (value ?? "")
    .split(",")
    .map((origin) => origin.trim())
    .filter(Boolean);
}

function readConfig(env: NodeJS.ProcessEnv): RuntimeConfig {
  const nodeEnv = EnvironmentSchema.parse(env.NODE_ENV ?? "development");
  const port = Number(env.PORT ?? 4000);
  const corsOrigins = splitOrigins(env.MARK_CORS_ORIGINS);
  const sessionSecret = env.SESSION_SECRET?.trim() || undefined;
  const csrfSecret = env.CSRF_SECRET?.trim() || undefined;
  const databaseUrl = env.DATABASE_URL?.trim() || undefined;
  const redisUrl = env.REDIS_URL?.trim() || undefined;
  const modelGatewayProvider = env.MODEL_GATEWAY_PROVIDER?.trim() || "mock";
  const modelGatewayApiKey = env.MODEL_GATEWAY_API_KEY?.trim() || undefined;
  const modelGatewayModel = env.MODEL_GATEWAY_MODEL?.trim() || "gemini-3.5-flash-lite";
  const modelGatewayRateLimitPerMinute = Number(env.MODEL_GATEWAY_RATE_LIMIT_PER_MINUTE ?? 60);
  const resendApiKey = env.RESEND_API_KEY?.trim() || undefined;
  const authEmailFrom = env.AUTH_EMAIL_FROM?.trim() || undefined;
  const webUrl = (env.MARK_WEB_URL?.trim() || corsOrigins[0] || "http://localhost:5173").replace(/\/$/, "");

  const config = RuntimeConfigSchema.parse({
    nodeEnv,
    port,
    corsOrigins,
    sessionSecret,
    csrfSecret,
    databaseUrl,
    redisUrl,
    modelGatewayProvider,
    modelGatewayApiKey,
    modelGatewayModel,
    modelGatewayRateLimitPerMinute,
    resendApiKey,
    authEmailFrom,
    webUrl,
  });

  const errors: string[] = [];
  if (config.nodeEnv === "production") {
    if (config.corsOrigins.length === 0) {
      errors.push("MARK_CORS_ORIGINS must contain at least one HTTPS origin in production");
    }
    if (config.corsOrigins.some((origin) => !origin.startsWith("https://"))) {
      errors.push("MARK_CORS_ORIGINS must use HTTPS origins in production");
    }
    if (!config.sessionSecret || config.sessionSecret.length < 32) {
      errors.push("SESSION_SECRET must be at least 32 characters in production");
    }
    if (!config.csrfSecret || config.csrfSecret.length < 32) {
      errors.push("CSRF_SECRET must be at least 32 characters in production");
    }
    if (!config.databaseUrl) {
      errors.push("DATABASE_URL is required in production; the API must not use in-memory persistence");
    }
    if (!config.redisUrl) {
      errors.push("REDIS_URL is required in production; the API must not use in-memory cache/rate limits");
    }
  }
  if (config.modelGatewayProvider !== "mock" && !config.modelGatewayApiKey) {
    errors.push("MODEL_GATEWAY_API_KEY is required when MODEL_GATEWAY_PROVIDER is not mock");
  }
  if (Boolean(config.resendApiKey) !== Boolean(config.authEmailFrom)) {
    errors.push("RESEND_API_KEY and AUTH_EMAIL_FROM must be configured together");
  }
  if (config.nodeEnv === "production" && config.resendApiKey && !config.webUrl.startsWith("https://")) {
    errors.push("MARK_WEB_URL must use HTTPS when password reset email is enabled in production");
  }
  if (config.nodeEnv === "production" && config.resendApiKey && !env.MARK_WEB_URL?.trim()) {
    errors.push("MARK_WEB_URL must be explicitly set when password reset email is enabled in production");
  }
  if (config.corsOrigins.includes("*")) {
    errors.push("MARK_CORS_ORIGINS must not contain a wildcard origin when credentials are enabled");
  }

  if (errors.length > 0) {
    throw new Error(`Invalid MARK runtime configuration:\n- ${errors.join("\n- ")}`);
  }
  return config;
}

export const runtimeConfig = readConfig(process.env);

export function getRuntimeConfig(): RuntimeConfig {
  return runtimeConfig;
}

export function readRuntimeConfig(env: NodeJS.ProcessEnv = process.env): RuntimeConfig {
  return readConfig(env);
}
