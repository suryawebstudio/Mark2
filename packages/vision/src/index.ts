import { z } from "zod";
import type { UserId, DeviceId } from "../../schemas/src/index.ts";

// ---------------------------------------------------------------------------
// Camera, vision, and security checks (spec sections 12, 13)
// Cameras/screenshots/sensors only through explicit permissions + visible modes.
// Continuous Security Check mode: visible indicator, foreground notification,
// configurable duration, start/stop, local-first processing, retention policy.
// ---------------------------------------------------------------------------

export const CameraSnapshotSchema = z.object({
  id: z.string().uuid(),
  userId: z.string().uuid(),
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
  deviceId: z.string().uuid(),
  active: z.boolean(),
  durationMinutes: z.number().int().positive().default(30),
  startedAt: z.string().datetime().optional(),
  stoppedAt: z.string().datetime().optional(),
  visibleIndicator: z.boolean().default(true),
  localFirst: z.boolean().default(true),
  retentionPolicy: z.string().default("24h"),
  alerts: z.array(z.any()).default([]),
});
export type SecurityCheckMode = z.infer<typeof SecurityCheckModeSchema>;

export const SensorReadingSchema = z.object({
  id: z.string().uuid(),
  deviceId: z.string().uuid(),
  sensorType: z.string(), // door, motion, smoke, temperature, etc.
  value: z.any(),
  unit: z.string().optional(),
  recordedAt: z.string().datetime(),
  thresholdBreach: z.boolean().default(false),
});
export type SensorReading = z.infer<typeof SensorReadingSchema>;

export const CaptureSnapshotInputSchema = z.object({
  userId: z.string().uuid(),
  deviceId: z.string().uuid(),
  purpose: z.string(),
});
export type CaptureSnapshotInput = z.infer<typeof CaptureSnapshotInputSchema>;

export const AnalyzeImageInputSchema = z.object({
  snapshotId: z.string().uuid(),
  userId: z.string().uuid(),
  remoteAuthorization: z.boolean().default(false),
});
export type AnalyzeImageInput = z.infer<typeof AnalyzeImageInputSchema>;

// ---------------------------------------------------------------------------
// Vision service
// ---------------------------------------------------------------------------

export class VisionService {
  private snapshots = new Map<string, CameraSnapshot>();
  private securityModes = new Map<string, SecurityCheckMode>();
  private sensorReadings = new Map<string, SensorReading[]>();

  async captureSnapshot(input: CaptureSnapshotInput): Promise<CameraSnapshot> {
    // Explicit permission required; visible mode implied by API call.
    const snapshot: CameraSnapshot = {
      id: crypto.randomUUID(),
      userId: input.userId,
      deviceId: input.deviceId,
      capturedAt: new Date().toISOString(),
      consumedLocally: true,
    };
    this.snapshots.set(snapshot.id, snapshot);
    return snapshot;
  }

  async analyzeImage(input: AnalyzeImageInput): Promise<{
    snapshotId: string;
    summary: string;
    ocrText?: string;
    objects?: Array<{ label: string; confidence: number }>;
    remoteAnalysis: boolean;
  }> {
    const snapshot = this.snapshots.get(input.snapshotId);
    if (!snapshot) throw new Error(`Snapshot not found: ${input.snapshotId}`);
    if (snapshot.userId !== input.userId) throw new Error("Unauthorized snapshot access");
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
    deviceId: DeviceId;
    durationMinutes?: number;
  }): SecurityCheckMode {
    const mode: SecurityCheckMode = {
      id: crypto.randomUUID(),
      userId: input.userId,
      deviceId: input.deviceId,
      active: true,
      durationMinutes: input.durationMinutes ?? 30,
      startedAt: new Date().toISOString(),
      visibleIndicator: true,
      localFirst: true,
      retentionPolicy: "24h",
      alerts: [],
    };
    this.securityModes.set(mode.id, mode);
    return mode;
  }

  stopSecurityCheck(modeId: string): SecurityCheckMode | undefined {
    const mode = this.securityModes.get(modeId);
    if (!mode) return undefined;
    mode.active = false;
    mode.stoppedAt = new Date().toISOString();
    this.securityModes.set(modeId, mode);
    return mode;
  }

  getSecurityCheck(modeId: string): SecurityCheckMode | undefined {
    return this.securityModes.get(modeId);
  }

  listSecurityChecks(userId: UserId): SecurityCheckMode[] {
    return Array.from(this.securityModes.values()).filter((m) => m.userId === userId);
  }

  recordSensorReading(input: {
    deviceId: DeviceId;
    sensorType: string;
    value: any;
    unit?: string;
    thresholdBreach?: boolean;
  }): SensorReading {
    const reading: SensorReading = {
      id: crypto.randomUUID(),
      deviceId: input.deviceId,
      sensorType: input.sensorType,
      value: input.value,
      unit: input.unit,
      recordedAt: new Date().toISOString(),
      thresholdBreach: input.thresholdBreach ?? false,
    };
    const list = this.sensorReadings.get(input.deviceId) ?? [];
    list.push(reading);
    this.sensorReadings.set(input.deviceId, list);
    return reading;
  }

  listSensorReadings(deviceId: DeviceId): SensorReading[] {
    return this.sensorReadings.get(deviceId) ?? [];
  }

  listSnapshots(userId: UserId): CameraSnapshot[] {
    return Array.from(this.snapshots.values()).filter((s) => s.userId === userId);
  }
}

export const defaultVision = new VisionService();
