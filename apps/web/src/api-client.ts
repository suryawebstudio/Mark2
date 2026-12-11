const viteEnv = (import.meta as ImportMeta & { env?: { DEV?: boolean; VITE_API_BASE_URL?: string } }).env;
const DEFAULT_API_BASE = viteEnv?.DEV ? "/api" : "https://api.suryawebstudio.in";
const API_BASE = (viteEnv?.VITE_API_BASE_URL || DEFAULT_API_BASE).replace(/\/$/, "");
const REFRESH_KEY = "mark2.refresh-token";

export type AuthTokens = { csrfToken?: string; refreshToken?: string };

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

class MarkApiClient {
  private csrfToken = "";
  private refreshToken = sessionStorage.getItem(REFRESH_KEY) || "";
  onUnauthorized?: () => void;

  acceptAuth(tokens: AuthTokens) {
    if (tokens.csrfToken) this.csrfToken = tokens.csrfToken;
    if (tokens.refreshToken) {
      this.refreshToken = tokens.refreshToken;
      sessionStorage.setItem(REFRESH_KEY, tokens.refreshToken);
    }
  }

  refreshForLogout() {
    return this.refreshToken;
  }

  clearAuth() {
    this.csrfToken = "";
    this.refreshToken = "";
    sessionStorage.removeItem(REFRESH_KEY);
  }

  private url(path: string) {
    return `${API_BASE}${path.startsWith("/") ? path : `/${path}`}`;
  }

  private async refresh(): Promise<boolean> {
    if (!this.refreshToken) return false;
    try {
      const response = await fetch(this.url("/v1/auth/refresh"), {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refreshToken: this.refreshToken }),
      });
      if (!response.ok) {
        this.clearAuth();
        return false;
      }
      const tokens = await response.json() as AuthTokens;
      this.acceptAuth(tokens);
      return true;
    } catch {
      return false;
    }
  }

  async request<T = any>(path: string, init: RequestInit = {}, retry = true): Promise<T> {
    const method = (init.method || "GET").toUpperCase();
    const headers = new Headers(init.headers);
    if (init.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
    if (! ["GET", "HEAD", "OPTIONS"].includes(method) && this.csrfToken) {
      headers.set("X-CSRF-Token", this.csrfToken);
    }

    let response: Response;
    try {
      response = await fetch(this.url(path), { ...init, method, headers, credentials: "include" });
    } catch (error) {
      throw new ApiError(error instanceof Error ? error.message : "Could not reach the Mark API", 0);
    }

    const noRefresh = [
      "/v1/auth/login",
      "/v1/auth/register",
      "/v1/auth/refresh",
      "/v1/auth/forgot-password",
      "/v1/auth/reset-password",
    ];
    if (response.status === 401 && retry && !noRefresh.includes(path)) {
      const refreshed = await this.refresh();
      if (refreshed) return this.request<T>(path, init, false);
      this.onUnauthorized?.();
    }

    const contentType = response.headers.get("content-type") || "";
    const payload = contentType.includes("application/json") ? await response.json().catch(() => ({})) : await response.text();
    if (
      response.status === 403 &&
      retry &&
      this.refreshToken &&
      typeof payload === "object" &&
      payload &&
      "error" in payload &&
      String(payload.error).toLowerCase().includes("csrf")
    ) {
      const refreshed = await this.refresh();
      if (refreshed) return this.request<T>(path, init, false);
    }
    if (!response.ok) {
      const message = typeof payload === "object" && payload && "error" in payload
        ? String(payload.error)
        : `Request failed (${response.status})`;
      throw new ApiError(message, response.status);
    }
    return payload as T;
  }
}

export const markApi = new MarkApiClient();
export const API_BASE_URL = API_BASE;
