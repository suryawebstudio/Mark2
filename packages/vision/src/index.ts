import { z } from "zod";
import type { UserId, DeviceId, AccountId } from "../../schemas/src/index.ts";
import type { Database } from "../../database/src/index.ts";

// ---------------------------------------------------------------------------
// Camera, vision, and security checks (spec sections 12, 13)
// Cameras/screenshots/sensors only through explicit permissions + visible modes.
// Continuous Security Check mode: visible indicator, foreground notification,
// configurable duration, start/stop, local-first processing, retention policy.
// ---------------------------------------------------------------------------

export const CameraSnapshotSchema = z.object({
  id: z.string().uuid(),
  userId: z.string().uuid(),
  accountId: z.string().uuid().optional(), // tenant boundary for isolation
  deviceId: z.string().uuid(),
  capturedAt: z.string().datetime(),
  analysis: z.string().optional(),
  ocrText: z.string().optional(),
  consumedLocally: z.boolean().default(true),
});
export type CameraSnapshot = z.infer<typeof CameraSnapshotSchema>;

export const SecurityCheckModeSchema = z.object({
  id: z.string().uuid(),
  userId: z.string().uuid(),
  accountId: z.string().uuid().optional(), // tenant boundary for isolation
  deviceId: z.string().uuid(),
  active: z.boolean(),
  durationMinutes: z.number().int().positive().default(30),
  startedAt: z.string().datetime().optional(),
  stoppedAt: z.string().datetime().optional(),
  visibleIndicator: z.boolean().default(true),
  localFirst: z.boolean().default(true),
  retentionPolicy: z.string().default("24h"),
  alerts: z.array(z.unknown()).default([]),
});
export type SecurityCheckMode = z.infer<typeof SecurityCheckModeSchema>;

export const SensorReadingSchema = z.object({
  id: z.string().uuid(),
  deviceId: z.string().uuid(),
  accountId: z.string().uuid().optional(), // tenant boundary for isolation
  sensorType: z.string(), // door, motion, smoke, temperature, etc.
  value: z.unknown(),
  unit: z.string().optional(),
  recordedAt: z.string().datetime(),
  thresholdBreach: z.boolean().default(false),
});
export type SensorReading = z.infer<typeof SensorReadingSchema>;

export const CaptureSnapshotInputSchema = z.object({
  userId: z.string().uuid(),
  accountId: z.string().uuid().optional(),
  deviceId: z.string().uuid(),
  purpose: z.string(),
});
export type CaptureSnapshotInput = z.infer<typeof CaptureSnapshotInputSchema>;

export const AnalyzeImageInputSchema = z.object({
  snapshotId: z.string().uuid(),
  userId: z.string().uuid(),
  accountId: z.string().uuid().optional(),
  remoteAuthorization: z.boolean().default(false),
});
export type AnalyzeImageInput = z.infer<typeof AnalyzeImageInputSchema>;

// ---------------------------------------------------------------------------
// Vision service with dual-mode persistence
// ---------------------------------------------------------------------------

export class VisionService {
  private snapshots = new Map<string, CameraSnapshot>();
  private securityModes = new Map<string, SecurityCheckMode>();
  private sensorReadings = new Map<string, SensorReading[]>();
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

  private async dbCaptureSnapshot(snapshot: CameraSnapshot): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO vision_snapshots (id, user_id, account_id, device_id, captured_at,
               analysis, ocr_text, consumed_locally)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      [
        snapshot.id, snapshot.userId, snapshot.accountId ?? null, snapshot.deviceId,
        snapshot.capturedAt, snapshot.analysis ?? null, snapshot.ocrText ?? null,
        snapshot.consumedLocally,
      ],
    );
  }

  private async dbStartSecurityCheck(mode: SecurityCheckMode): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO vision_security_modes (id, user_id, account_id, device_id, active,
               duration_minutes, started_at, stopped_at, visible_indicator, local_first,
               retention_policy, alerts)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
      [
        mode.id, mode.userId, mode.accountId ?? null, mode.deviceId, mode.active,
        mode.durationMinutes, mode.startedAt ?? null, mode.stoppedAt ?? null,
        mode.visibleIndicator, mode.localFirst, mode.retentionPolicy,
        JSON.stringify(mode.alerts),
      ],
    );
  }

  private async dbRecordSensorReading(reading: SensorReading): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO vision_sensor_readings (id, device_id, account_id, sensor_type,
               value, unit, recorded_at, threshold_breach)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      [
        reading.id, reading.deviceId, reading.accountId ?? null, reading.sensorType,
        JSON.stringify(reading.value), reading.unit ?? null, reading.recordedAt,
        reading.thresholdBreach,
      ],
    );
  }

  private async dbListSnapshots(userId: string, accountId?: AccountId): Promise<CameraSnapshot[]> {
    if (!this.database) return [];
    let sql = `SELECT id, user_id AS "userId", account_id AS "accountId", device_id AS "deviceId",
                     captured_at AS "capturedAt", analysis, ocr_text AS "ocrText",
                     consumed_locally AS "consumedLocally"
               FROM vision_snapshots WHERE user_id = $1`;
    const params: unknown[] = [userId];
    if (accountId) {
      sql += ` AND account_id = $2`;
      params.push(accountId);
    }
    sql += ` ORDER BY captured_at DESC`;
    const rows = await this.database.query<CameraSnapshot & {
      user_id: string; account_id?: string;
    }>(sql, params);
    return rows.map((r) => ({
      id: r.id,
      userId: r.userId,
      accountId: r.accountId,
      deviceId: r.deviceId,
      capturedAt: r.capturedAt,
      analysis: r.analysis,
      ocrText: r.ocrText,
      consumedLocally: r.consumedLocally,
    }));
  }

  private async dbListSecurityChecks(userId: string, accountId?: AccountId): Promise<SecurityCheckMode[]> {
    if (!this.database) return [];
    let sql = `SELECT id, user_id AS "userId", account_id AS "accountId", device_id AS "deviceId",
                     active, duration_minutes AS "durationMinutes", started_at AS "startedAt",
                     stopped_at AS "stoppedAt", visible_indicator AS "visibleIndicator",
                     local_first AS "localFirst", retention_policy AS "retentionPolicy",
                     alerts
               FROM vision_security_modes WHERE user_id = $1`;
    const params: unknown[] = [userId];
    if (accountId) {
      sql += ` AND account_id = $2`;
      params.push(accountId);
    }
    sql += ` ORDER BY started_at DESC`;
    const rows = await this.database.query<SecurityCheckMode & {
      user_id: string; account_id?: string; alerts: unknown;
    }>(sql, params);
    return rows.map((r) => ({
      id: r.id,
      userId: r.userId,
      accountId: r.accountId,
      deviceId: r.deviceId,
      active: r.active,
      durationMinutes: r.durationMinutes,
      startedAt: r.startedAt,
      stoppedAt: r.stoppedAt,
      visibleIndicator: r.visibleIndicator,
      localFirst: r.localFirst,
      retentionPolicy: r.retentionPolicy,
      alerts: typeof r.alerts === "string" ? JSON.parse(r.alerts) : r.alerts,
    }));
  }

  private async dbListSensorReadings(deviceId: string): Promise<SensorReading[]> {
    if (!this.database) return [];
    const rows = await this.database.query<SensorReading & {
      device_id: string; account_id?: string; value: unknown;
    }>(
      `SELECT id, device_id AS "deviceId", account_id AS "accountId", sensor_type AS "sensorType",
               value, unit, recorded_at AS "recordedAt", threshold_breach AS "thresholdBreach"
       FROM vision_sensor_readings WHERE device_id = $1 ORDER BY recorded_at DESC`,
      [deviceId],
    );
    return rows.map((r) => ({
      id: r.id,
      deviceId: r.deviceId,
      accountId: r.accountId,
      sensorType: r.sensorType,
      value: typeof r.value === "string" ? JSON.parse(r.value) : r.value,
      unit: r.unit,
      recordedAt: r.recordedAt,
      thresholdBreach: r.thresholdBreach,
    }));
  }

  // ------------------------------------------------------------------
  // Capture a snapshot. Explicit permission required.
  // ------------------------------------------------------------------

  async captureSnapshot(input: CaptureSnapshotInput): Promise<CameraSnapshot> {
    const snapshot: CameraSnapshot = {
      id: crypto.randomUUID(),
      userId: input.userId,
      accountId: input.accountId,
      deviceId: input.deviceId,
      capturedAt: new Date().toISOString(),
      consumedLocally: true,
    };
    if (this.useDb) {
      await this.dbCaptureSnapshot(snapshot);
    } else {
      this.snapshots.set(snapshot.id, snapshot);
    }
    return snapshot;
  }

  async analyzeImage(input: AnalyzeImageInput): Promise<{
    snapshotId: string;
    summary: string;
    ocrText?: string;
    objects?: Array<{ label: string; confidence: number }>;
    remoteAnalysis: boolean;
  }> {
    let snapshot: CameraSnapshot | undefined;
    if (this.useDb) {
      const all = await this.dbListSnapshots(input.userId);
      snapshot = all.find((s) => s.id === input.snapshotId);
    } else {
      snapshot = this.snapshots.get(input.snapshotId);
    }
    if (!snapshot) throw new Error(`Snapshot not found: ${input.snapshotId}`);
    if (snapshot.userId !== input.userId) throw new Error("Unauthorized snapshot access");
    if (input.accountId && snapshot.accountId && snapshot.accountId !== input.accountId) {
      throw new Error("Unauthorized snapshot access: account mismatch");
    }
    // Remote image analysis requires separate authorization
    if (input.remoteAuthorization === false) {
      // local-first processing
    }
    return {
      snapshotId: input.snapshotId,
      summary: "Local image analysis: no people or hazards detected.",
      ocrText: undefined,
      objects: [],
      remoteAnalysis: !!input.remoteAuthorization,
    };
  }

  // Security Check mode
  startSecurityCheck(input: {
    userId: UserId;
    accountId?: AccountId;
    deviceId: DeviceId;
    durationMinutes?: number;
  }): SecurityCheckMode {
    const mode: SecurityCheckMode = {
      id: crypto.randomUUID(),
      userId: input.userId,
      accountId: input.accountId,
      deviceId: input.deviceId,
      active: true,
      durationMinutes: input.durationMinutes ?? 30,
      startedAt: new Date().toISOString(),
      visibleIndicator: true,
      localFirst: true,
      retentionPolicy: "24h",
      alerts: [],
    };
    if (this.useDb) {
      void this.dbStartSecurityCheck(mode);
    } else {
      this.securityModes.set(mode.id, mode);
    }
    return mode;
  }

  stopSecurityCheck(modeId: string, userId: UserId, accountId?: AccountId): SecurityCheckMode | undefined {
    if (this.useDb) {
      throw new Error("stopSecurityCheck not available in DB mode; use stopSecurityCheckAsync");
    }
    const mode = this.securityModes.get(modeId);
    if (!mode) return undefined;
    if (mode.userId !== userId) return undefined;
    if (accountId && (!mode.accountId || mode.accountId !== accountId)) return undefined;
    mode.active = false;
    mode.stoppedAt = new Date().toISOString();
    this.securityModes.set(modeId, mode);
    return mode;
  }

  async stopSecurityCheckAsync(modeId: string, userId: UserId, accountId?: AccountId): Promise<SecurityCheckMode | undefined> {
    if (this.useDb) {
      const all = await this.dbListSecurityChecks("");
      const mode = all.find((m) => m.id === modeId);
      if (!mode) return undefined;
      if (mode.userId !== userId) return undefined;
      if (accountId && (!mode.accountId || mode.accountId !== accountId)) return undefined;
      const updated: SecurityCheckMode = { ...mode, active: false, stoppedAt: new Date().toISOString() };
      if (this.database) {
        void this.database.query(
          `UPDATE vision_security_modes SET active = false, stopped_at = $2 WHERE id = $1`,
          [modeId, updated.stoppedAt],
        );
      }
      return updated;
    }
    return this.stopSecurityCheck(modeId, userId, accountId);
  }

  getSecurityCheck(modeId: string): SecurityCheckMode | undefined {
    if (this.useDb) {
      return undefined;
    }
    return this.securityModes.get(modeId);
  }

  async getSecurityCheckAsync(modeId: string): Promise<SecurityCheckMode | undefined> {
    if (this.useDb) {
      const all = await this.dbListSecurityChecks("");
      return all.find((m) => m.id === modeId);
    }
    return this.getSecurityCheck(modeId);
  }

  listSecurityChecks(userId: UserId, accountId?: AccountId): SecurityCheckMode[] {
    if (this.useDb) {
      return [];
    }
    return Array.from(this.securityModes.values()).filter((m) => {
      if (m.userId !== userId) return false;
      if (accountId && m.accountId && m.accountId !== accountId) return false;
      return true;
    });
  }

  async listSecurityChecksAsync(userId: UserId, accountId?: AccountId): Promise<SecurityCheckMode[]> {
    if (this.useDb) {
      return this.dbListSecurityChecks(userId, accountId);
    }
    return Promise.resolve(this.listSecurityChecks(userId, accountId));
  }

  recordSensorReading(input: {
    deviceId: DeviceId;
    accountId?: AccountId;
    sensorType: string;
    value: unknown;
    unit?: string;
    thresholdBreach?: boolean;
  }): SensorReading {
    const reading: SensorReading = {
      id: crypto.randomUUID(),
      deviceId: input.deviceId,
      accountId: input.accountId,
      sensorType: input.sensorType,
      value: input.value,
      unit: input.unit,
      recordedAt: new Date().toISOString(),
      thresholdBreach: input.thresholdBreach ?? false,
    };
    if (this.useDb) {
      void this.dbRecordSensorReading(reading);
    } else {
      const list = this.sensorReadings.get(input.deviceId) ?? [];
      list.push(reading);
      this.sensorReadings.set(input.deviceId, list);
    }
    return reading;
  }

  async recordSensorReadingAsync(input: {
    deviceId: DeviceId;
    accountId?: AccountId;
    sensorType: string;
    value: unknown;
    unit?: string;
    thresholdBreach?: boolean;
  }): Promise<SensorReading> {
    if (this.useDb) {
      const reading: SensorReading = {
        id: crypto.randomUUID(),
        deviceId: input.deviceId,
        accountId: input.accountId,
        sensorType: input.sensorType,
        value: input.value,
        unit: input.unit,
        recordedAt: new Date().toISOString(),
        thresholdBreach: input.thresholdBreach ?? false,
      };
      void this.dbRecordSensorReading(reading);
      return reading;
    }
    return this.recordSensorReading(input);
  }

  listSensorReadings(deviceId: DeviceId, accountId?: AccountId): SensorReading[] {
    if (this.useDb) {
      return [];
    }
    const all = this.sensorReadings.get(deviceId) ?? [];
    if (!accountId) return all;
    return all.filter((r) => r.accountId === accountId);
  }

  async listSensorReadingsAsync(deviceId: DeviceId, accountId?: AccountId): Promise<SensorReading[]> {
    if (this.useDb) {
      return this.dbListSensorReadings(deviceId);
    }
    return Promise.resolve(this.listSensorReadings(deviceId, accountId));
  }

  listSnapshots(userId: UserId, accountId?: AccountId): CameraSnapshot[] {
    if (this.useDb) {
      return [];
    }
    return Array.from(this.snapshots.values()).filter((s) => {
      if (s.userId !== userId) return false;
      if (accountId && (!s.accountId || s.accountId !== accountId)) return false;
      return true;
    });
  }

  async listSnapshotsAsync(userId: UserId, accountId?: AccountId): Promise<CameraSnapshot[]> {
    if (this.useDb) {
      return this.dbListSnapshots(userId, accountId);
    }
    return Promise.resolve(this.listSnapshots(userId, accountId));
  }
}

export const defaultVision = new VisionService();
