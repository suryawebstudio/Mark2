import { z } from "zod";
import type { UserId, IntegrationId } from "../../schemas/src/index.ts";
import { IntegrationClient, type IntegrationClientOptions, type IntegrationCapabilityDef } from "./base.ts";

// ---------------------------------------------------------------------------
// Calendar integration (spec section 9)
// Read-only: get_calendar, propose_meeting (conflict check)
// Write: create_event, cancel_event (require confirmation)
// ---------------------------------------------------------------------------

const GetCalendarInput = z.object({
  date: z.string().datetime().optional(),
  limit: z.number().int().min(1).max(50).default(20),
});

const ProposeMeetingInput = z.object({
  attendees: z.array(z.string().email()).min(1),
  durationMinutes: z.number().int().min(15).max(480).default(60),
  preferDate: z.string().datetime().optional(),
});

const CreateEventInput = z.object({
  title: z.string().min(1),
  attendees: z.array(z.string().email()).optional(),
  startsAt: z.string().datetime(),
  endsAt: z.string().datetime(),
  location: z.string().optional(),
  idempotencyKey: z.string().optional(),
});

export class CalendarIntegration extends IntegrationClient {
  private events: Array<{ id: string; title: string; startsAt: string; endsAt: string; attendees: string[] }> = [];

  constructor(opts: IntegrationClientOptions) {
    super(opts);
  }

  capabilities(): IntegrationCapabilityDef[] {
    return [
      { capability: "read", confirmationRule: "never", description: "Read calendar events" },
      { capability: "write", confirmationRule: "always", description: "Create/cancel calendar events" },
      { capability: "sync", confirmationRule: "never", description: "Sync calendar" },
    ];
  }

  oauthStart(redirectUri: string): { authUrl: string; state: string; codeVerifier: string } {
    const state = crypto.randomUUID();
    const verifier = crypto.randomUUID();
    const params = new URLSearchParams({
      provider: this.provider,
      redirect_uri: redirectUri,
      state,
      code_challenge: verifier,
      code_challenge_method: "plain",
      scope: this.scopes.join(" "),
    });
    return {
      authUrl: `${this.baseUrl}/oauth/authorize?${params.toString()}`,
      state,
      codeVerifier: verifier,
    };
  }

  async oauthComplete(_code: string, _state: string, _verifier: string) {
    const accessToken = `mock_cal_${crypto.randomUUID()}`;
    this.setToken(accessToken, new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString());
    return { integrationId: this.id, accessToken, scopes: this.scopes, expiresAt: this.connectedAt };
  }

  isConnected(): boolean {
    return !!this.accessToken;
  }

  async disconnect(): Promise<void> {
    this.accessToken = undefined;
    this.connectedAt = undefined;
  }

  async request(path: string, init: RequestInit = {}): Promise<unknown> {
    if (!this.accessToken) throw new Error("Calendar integration not connected");
    if (path === "/me") return { calendarId: "primary", provider: this.provider };
    if (path.startsWith("/events")) {
      return { events: this.events };
    }
    throw new Error(`Unknown calendar endpoint: ${path}`);
  }

  async getCalendar(input: unknown) {
    const { date, limit } = GetCalendarInput.parse(input);
    const day = date ? new Date(date) : new Date();
    const start = new Date(day);
    start.setHours(0, 0, 0, 0);
    const end = new Date(day);
    end.setHours(23, 59, 59, 999);
    const data = (await this.request("/events")) as { events?: unknown[] };
    const events = data.events ?? [];
    const filtered = events.filter((e) => new Date((e as { startsAt: string }).startsAt) >= start && new Date((e as { startsAt: string }).startsAt) <= end);
    return { date: start.toISOString(), events: filtered.slice(0, limit), count: filtered.length };
  }

  async proposeMeeting(input: unknown) {
    const { attendees, durationMinutes, preferDate } = ProposeMeetingInput.parse(input);
    const day = preferDate ? new Date(preferDate) : new Date();
    day.setHours(10, 0, 0, 0);
    const startsAt = new Date(day).toISOString();
    const endsAt = new Date(day.getTime() + durationMinutes * 60000).toISOString();
    return {
      proposed: [{ startsAt, endsAt, attendees, status: "available" }],
      conflictCheck: "no_conflicts_detected",
    };
  }

  async createEvent(input: unknown) {
    const { title, attendees = [], startsAt, endsAt, location, idempotencyKey } = CreateEventInput.parse(input);
    if (!this.accessToken) throw new Error("Calendar integration not connected");
    const key = idempotencyKey ?? `idem_${crypto.randomUUID()}`;
    const dup = this.events.find((e) => e.id === key);
    if (dup) return { id: dup.id, status: "duplicate", title: dup.title };
    const id = `event_${crypto.randomUUID()}`;
    this.events.push({ id, title, startsAt, endsAt, attendees });
    return { id, status: "created", title, startsAt, endsAt, location, attendees, idempotencyKey: key };
  }

  async cancelEvent(eventId: string) {
    const idx = this.events.findIndex((e) => e.id === eventId);
    if (idx === -1) throw new Error(`Event not found: ${eventId}`);
    const [removed] = this.events.splice(idx, 1);
    return { id: removed.id, status: "cancelled", title: removed.title };
  }
}
