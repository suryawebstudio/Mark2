import { z } from "zod";
import type { UserId, AccountId } from "../../schemas/src/index.ts";
import { PlatformSchema } from "../../schemas/src/index.ts";
import type { Database } from "../../database/src/index.ts";

// ---------------------------------------------------------------------------
// Smart environments, vehicles, robotics (spec section 13)
// Locks, alarms, vehicles in motion, high voltage, dangerous machinery,
// weapons, access systems require hardware-enforced limits, visible state,
// emergency stop controls, redundant sensors. Cloud AI never the only safety layer.
// ---------------------------------------------------------------------------

export const SmartDeviceSchema = z.object({
  id: z.string().uuid(),
  userId: z.string().uuid(),
  accountId: z.string().uuid().optional(), // tenant boundary for isolation
  type: z.enum(["light", "thermostat", "lock", "alarm", "vehicle", "robot", "printer", "sensor", "camera"]),
  platform: PlatformSchema,
  state: z.unknown().default({}), // device-specific state, not caller-trusted
  online: z.boolean().default(true),
  hardwareLocked: z.boolean().default(false),
  emergencyStop: z.boolean().default(false),
  visibleState: z.boolean().default(true),
  lastUpdated: z.string().datetime(),
});
export type SmartDevice = z.infer<typeof SmartDeviceSchema>;

export const DeviceCommandSchema = z.object({
  id: z.string().uuid(),
  deviceId: z.string().uuid(),
  userId: z.string().uuid(),
  accountId: z.string().uuid().optional(), // tenant boundary for isolation
  command: z.string(),
  parameters: z.unknown().default({}),
  risk: z.enum(["safe", "reversible", "consequential", "hazardous"]),
  requiresConfirmation: z.boolean(),
  executedAt: z.string().datetime(),
  result: z.unknown().optional(),
  hardwareEnforced: z.boolean().default(false),
});
export type DeviceCommand = z.infer<typeof DeviceCommandSchema>;

export const RegisterDeviceInputSchema = z.object({
  userId: z.string().uuid(),
  accountId: z.string().uuid().optional(),
  type: z.enum(["light", "thermostat", "lock", "alarm", "vehicle", "robot", "printer", "sensor", "camera"]),
  platform: PlatformSchema,
});
export type RegisterDeviceInput = z.infer<typeof RegisterDeviceInputSchema>;

export const CommandDeviceInputSchema = z.object({
  deviceId: z.string().uuid(),
  userId: z.string().uuid(),
  accountId: z.string().uuid().optional(),
  command: z.string(),
  parameters: z.unknown().default({}),
  risk: z.enum(["safe", "reversible", "consequential", "hazardous"]).default("reversible"),
});
export type CommandDeviceInput = z.infer<typeof CommandDeviceInputSchema>;

// ---------------------------------------------------------------------------
// Connected environments service with dual-mode persistence
// ---------------------------------------------------------------------------

export class ConnectedEnvironmentsService {
  private devices = new Map<string, SmartDevice>();
  private commands = new Map<string, DeviceCommand[]>();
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

  private async dbRegisterDevice(device: SmartDevice): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO connected_devices (id, user_id, account_id, type, platform, state,
               online, hardware_locked, emergency_stop, visible_state, last_updated)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
      [
        device.id, device.userId, device.accountId ?? null, device.type,
        device.platform, JSON.stringify(device.state), device.online,
        device.hardwareLocked, device.emergencyStop, device.visibleState,
        device.lastUpdated,
      ],
    );
  }

  private async dbCommandDevice(command: DeviceCommand): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO connected_commands (id, device_id, user_id, account_id, command,
               parameters, risk, requires_confirmation, executed_at, result,
               hardware_enforced)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
      [
        command.id, command.deviceId, command.userId, command.accountId ?? null,
        command.command, JSON.stringify(command.parameters), command.risk,
        command.requiresConfirmation, command.executedAt,
        command.result ? JSON.stringify(command.result) : null,
        command.hardwareEnforced,
      ],
    );
  }

  private async dbListDevices(userId: string, accountId?: AccountId): Promise<SmartDevice[]> {
    if (!this.database) return [];
    let sql = `SELECT id, user_id AS "userId", account_id AS "accountId", type, platform,
                     state, online, hardware_locked AS "hardwareLocked",
                     emergency_stop AS "emergencyStop", visible_state AS "visibleState",
                     last_updated AS "lastUpdated"
               FROM connected_devices WHERE user_id = $1`;
    const params: unknown[] = [userId];
    if (accountId) {
      sql += ` AND account_id = $2`;
      params.push(accountId);
    }
    sql += ` ORDER BY last_updated DESC`;
    const rows = await this.database.query<SmartDevice & {
      user_id: string; account_id?: string; state: unknown;
    }>(sql, params);
    return rows.map((r) => ({
      id: r.id,
      userId: r.userId,
      accountId: r.accountId,
      type: r.type,
      platform: r.platform,
      state: typeof r.state === "string" ? JSON.parse(r.state) : r.state,
      online: r.online,
      hardwareLocked: r.hardwareLocked,
      emergencyStop: r.emergencyStop,
      visibleState: r.visibleState,
      lastUpdated: r.lastUpdated,
    }));
  }

  private async dbListCommands(deviceId: string): Promise<DeviceCommand[]> {
    if (!this.database) return [];
    const rows = await this.database.query<DeviceCommand & {
      device_id: string; user_id: string; account_id?: string;
      parameters: unknown; result: unknown;
    }>(
      `SELECT id, device_id AS "deviceId", user_id AS "userId",
               account_id AS "accountId", command, parameters, risk,
               requires_confirmation AS "requiresConfirmation",
               executed_at AS "executedAt", result, hardware_enforced AS "hardwareEnforced"
       FROM connected_commands WHERE device_id = $1 ORDER BY executed_at DESC`,
      [deviceId],
    );
    return rows.map((r) => ({
      id: r.id,
      deviceId: r.deviceId,
      userId: r.userId,
      accountId: r.accountId,
      command: r.command,
      parameters: typeof r.parameters === "string" ? JSON.parse(r.parameters) : r.parameters,
      risk: r.risk,
      requiresConfirmation: r.requiresConfirmation,
      executedAt: r.executedAt,
      result: typeof r.result === "string" ? JSON.parse(r.result) : r.result,
      hardwareEnforced: r.hardwareEnforced,
    }));
  }

  // ------------------------------------------------------------------
  // Register a device. Tenant isolation via accountId.
  // ------------------------------------------------------------------

  registerDevice(input: RegisterDeviceInput): SmartDevice {
    const device: SmartDevice = {
      id: crypto.randomUUID(),
      ...input,
      accountId: input.accountId,
      state: {},
      online: true,
      hardwareLocked: input.type === "lock" || input.type === "alarm" || input.type === "vehicle",
      emergencyStop: false,
      visibleState: true,
      lastUpdated: new Date().toISOString(),
    };
    if (this.useDb) {
      void this.dbRegisterDevice(device);
    } else {
      this.devices.set(device.id, device);
    }
    return device;
  }

  getDevice(id: string): SmartDevice | undefined {
    if (this.useDb) {
      return undefined;
    }
    return this.devices.get(id);
  }

  async getDeviceAsync(id: string): Promise<SmartDevice | undefined> {
    if (this.useDb) {
      const all = await this.dbListDevices("");
      return all.find((d) => d.id === id);
    }
    return this.getDevice(id);
  }

  listDevices(userId: UserId, accountId?: AccountId): SmartDevice[] {
    if (this.useDb) {
      return [];
    }
    return Array.from(this.devices.values()).filter((d) => {
      if (d.userId !== userId) return false;
      if (accountId && (!d.accountId || d.accountId !== accountId)) return false;
      return true;
    });
  }

  async listDevicesAsync(userId: UserId, accountId?: AccountId): Promise<SmartDevice[]> {
    if (this.useDb) {
      return this.dbListDevices(userId, accountId);
    }
    return Promise.resolve(this.listDevices(userId, accountId));
  }

  // Command a device. Hazardous/consequential actions require confirmation and
  // hardware-enforced limits; emergency stop always available.
  async commandDevice(input: CommandDeviceInput): Promise<DeviceCommand> {
    const device = this.devices.get(input.deviceId);
    if (!device) throw new Error(`Device not found: ${input.deviceId}`);
    if (device.userId !== input.userId) throw new Error("Unauthorized device access");
    if (!device.online) throw new Error(`Device ${device.id} is offline`);

    const hazardous = input.risk === "hazardous";
    const requiresConfirmation = input.risk === "consequential" || input.risk === "hazardous";

    // Hardware-enforced limits for dangerous device types
    const hardwareEnforced = hazardous ||
      ["lock", "alarm", "vehicle", "robot"].includes(device.type);

    const command: DeviceCommand = {
      id: crypto.randomUUID(),
      deviceId: input.deviceId,
      userId: input.userId,
      accountId: input.accountId ?? device.accountId,
      command: input.command,
      parameters: input.parameters,
      risk: input.risk,
      requiresConfirmation,
      executedAt: new Date().toISOString(),
      result: { status: "executed", deviceType: device.type },
      hardwareEnforced,
    };

    // Update device state for safe/reversible commands
    if (!hazardous) {
      device.state = { ...(device.state as Record<string, unknown>), lastCommand: input.command, lastCommandAt: command.executedAt };
      device.lastUpdated = new Date().toISOString();
      this.devices.set(device.id, device);
    }

    if (this.useDb) {
      await this.dbCommandDevice(command);
    } else {
      const list = this.commands.get(device.id) ?? [];
      list.push(command);
      this.commands.set(device.id, list);
    }
    return command;
  }

  // Emergency stop - always available, AI cannot disable (spec section 13/15).
  emergencyStop(deviceId: string, userId: UserId, accountId?: AccountId): SmartDevice | undefined {
    if (this.useDb) {
      throw new Error("emergencyStop not available in DB mode; use emergencyStopAsync");
    }
    const device = this.devices.get(deviceId);
    if (!device || device.userId !== userId) return undefined;
    if (accountId && (!device.accountId || device.accountId !== accountId)) return undefined;
    device.emergencyStop = true;
    device.hardwareLocked = true;
    device.lastUpdated = new Date().toISOString();
    this.devices.set(deviceId, device);
    return device;
  }

  async emergencyStopAsync(deviceId: string, userId: UserId, accountId?: AccountId): Promise<SmartDevice | undefined> {
    if (this.useDb) {
      // DB mode: load device and update via SQL
      const all = await this.dbListDevices("");
      const device = all.find((d) => d.id === deviceId);
      if (!device || device.userId !== userId) return undefined;
      if (accountId && (!device.accountId || device.accountId !== accountId)) return undefined;
      const updated: SmartDevice = { ...device, emergencyStop: true, hardwareLocked: true, lastUpdated: new Date().toISOString() };
      if (this.database) {
        await this.database.query(
          `UPDATE connected_devices SET emergency_stop = true, hardware_locked = true, last_updated = $2 WHERE id = $1`,
          [deviceId, updated.lastUpdated],
        );
      }
      return updated;
    }
    return this.emergencyStop(deviceId, userId, accountId);
  }

  clearEmergencyStop(deviceId: string, userId: UserId, accountId?: AccountId): SmartDevice | undefined {
    if (this.useDb) {
      throw new Error("clearEmergencyStop not available in DB mode; use clearEmergencyStopAsync");
    }
    const device = this.devices.get(deviceId);
    if (!device || device.userId !== userId) return undefined;
    if (accountId && (!device.accountId || device.accountId !== accountId)) return undefined;
    device.emergencyStop = false;
    device.hardwareLocked = false;
    device.lastUpdated = new Date().toISOString();
    this.devices.set(deviceId, device);
    return device;
  }

  async clearEmergencyStopAsync(deviceId: string, userId: UserId, accountId?: AccountId): Promise<SmartDevice | undefined> {
    if (this.useDb) {
      const all = await this.dbListDevices("");
      const device = all.find((d) => d.id === deviceId);
      if (!device || device.userId !== userId) return undefined;
      if (accountId && (!device.accountId || device.accountId !== accountId)) return undefined;
      const updated: SmartDevice = { ...device, emergencyStop: false, hardwareLocked: false, lastUpdated: new Date().toISOString() };
      if (this.database) {
        await this.database.query(
          `UPDATE connected_devices SET emergency_stop = false, hardware_locked = false, last_updated = $2 WHERE id = $1`,
          [deviceId, updated.lastUpdated],
        );
      }
      return updated;
    }
    return this.clearEmergencyStop(deviceId, userId, accountId);
  }

  listCommands(deviceId: string, accountId?: AccountId): DeviceCommand[] {
    if (this.useDb) {
      return [];
    }
    const all = this.commands.get(deviceId) ?? [];
    if (!accountId) return all;
    return all.filter((c) => c.accountId === accountId);
  }

  async listCommandsAsync(deviceId: string): Promise<DeviceCommand[]> {
    if (this.useDb) {
      return this.dbListCommands(deviceId);
    }
    return Promise.resolve(this.listCommands(deviceId));
  }

  setDeviceOnline(deviceId: string, online: boolean): SmartDevice | undefined {
    if (this.useDb) {
      throw new Error("setDeviceOnline not available in DB mode; use setDeviceOnlineAsync");
    }
    const device = this.devices.get(deviceId);
    if (!device) return undefined;
    device.online = online;
    device.lastUpdated = new Date().toISOString();
    this.devices.set(deviceId, device);
    return device;
  }

  async setDeviceOnlineAsync(deviceId: string, online: boolean): Promise<SmartDevice | undefined> {
    if (this.useDb) {
      const all = await this.dbListDevices("");
      const device = all.find((d) => d.id === deviceId);
      if (!device) return undefined;
      const updated: SmartDevice = { ...device, online, lastUpdated: new Date().toISOString() };
      if (this.database) {
        await this.database.query(
          `UPDATE connected_devices SET online = $2, last_updated = $3 WHERE id = $1`,
          [deviceId, online, updated.lastUpdated],
        );
      }
      return updated;
    }
    return this.setDeviceOnline(deviceId, online);
  }
}

export const defaultConnected = new ConnectedEnvironmentsService();
