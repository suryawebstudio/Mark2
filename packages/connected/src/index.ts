import { z } from "zod";
import type { UserId, AccountId } from "../../schemas/src/index.ts";
import { PlatformSchema } from "../../schemas/src/index.ts";
import { defaultDatabase } from "../../database/src/index.ts";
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
  state: z.unknown().optional().default({}), // device-specific state, not caller-trusted
  online: z.boolean().default(true),
  hardwareLocked: z.boolean().default(false),
  emergencyStop: z.boolean().default(false),
  // Independent lock causes. A device is hardwareLocked if ANY cause is active.
  // Causes: emergency-stop, device-fault, maintenance, policy, physical-interlock.
  lockCauses: z.record(z.string(), z.boolean()).default({}),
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
  parameters: z.unknown().default({}).optional(),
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
  command: z.string().min(1),
  parameters: z.unknown().default({}).optional(),
  // Risk is derived server-side from the command registry, never from the caller.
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
               online, hardware_locked, emergency_stop, visible_state, last_updated, lock_causes)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
      [
        device.id, device.userId, device.accountId ?? null, device.type,
        device.platform, JSON.stringify(device.state), device.online,
        device.hardwareLocked, device.emergencyStop, device.visibleState,
        device.lastUpdated, JSON.stringify(device.lockCauses),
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
        command.command, JSON.stringify(command.parameters ?? {}), command.risk,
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
                     last_updated AS "lastUpdated", lock_causes AS "lockCauses"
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
      lockCauses: typeof r.lockCauses === "string" ? JSON.parse(r.lockCauses) : (r.lockCauses ?? {}),
      visibleState: r.visibleState,
      lastUpdated: r.lastUpdated,
    }));
  }

  private async dbListCommands(deviceId: string, accountId?: AccountId): Promise<DeviceCommand[]> {
    if (!this.database) return [];
    const params: unknown[] = [deviceId];
    let accountClause = "";
    if (accountId) {
      accountClause = " AND account_id = $2";
      params.push(accountId);
    }
    const rows = await this.database.query<DeviceCommand & {
      device_id: string; user_id: string; account_id?: string;
      parameters: unknown; result: unknown;
    }>(
      `SELECT id, device_id AS "deviceId", user_id AS "userId",
               account_id AS "accountId", command, parameters, risk,
               requires_confirmation AS "requiresConfirmation",
               executed_at AS "executedAt", result, hardware_enforced AS "hardwareEnforced"
       FROM connected_commands WHERE device_id = $1${accountClause} ORDER BY executed_at DESC`,
      params,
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

  private async dbGetDevice(id: string): Promise<SmartDevice | undefined> {
    if (!this.database) return undefined;
    const rows = await this.database.query<SmartDevice>(
      `SELECT id, user_id AS "userId", account_id AS "accountId", type, platform,
              state, online, hardware_locked AS "hardwareLocked",
              emergency_stop AS "emergencyStop", visible_state AS "visibleState",
              last_updated AS "lastUpdated", lock_causes AS "lockCauses"
       FROM connected_devices WHERE id = $1`,
      [id],
    );
    if (rows.length === 0) return undefined;
    const r = rows[0];
    return {
      ...r,
      state: typeof r.state === "string" ? JSON.parse(r.state) : r.state,
      lockCauses: typeof r.lockCauses === "string" ? JSON.parse(r.lockCauses) : (r.lockCauses ?? {}),
    };
  }

  // ------------------------------------------------------------------
  // Register a device. Tenant isolation via accountId.
  // ------------------------------------------------------------------

  async registerDevice(input: RegisterDeviceInput): Promise<SmartDevice> {
    const device: SmartDevice = {
      id: crypto.randomUUID(),
      ...input,
      accountId: input.accountId,
      state: {},
      online: true,
      hardwareLocked: input.type === "lock" || input.type === "alarm" || input.type === "vehicle",
      emergencyStop: false,
      lockCauses: {},
      visibleState: true,
      lastUpdated: new Date().toISOString(),
    };
    if (this.useDb) {
      // DB write must succeed; never return a device that isn't persisted.
      await this.dbRegisterDevice(device);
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
      return this.dbGetDevice(id);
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
    const device = await this.getDeviceAsync(input.deviceId);
    if (!device) throw new Error(`Device not found: ${input.deviceId}`);
    if (device.userId !== input.userId) throw new Error("Unauthorized device access");
    if (!device.online) throw new Error(`Device ${device.id} is offline`);

    // Emergency stop blocks all commands.
    if (device.emergencyStop) {
      throw new Error(`Device ${device.id} is in emergency stop state`);
    }

    // Derive risk server-side from device type — never trust caller input.
    const hazardousTypes = ["lock", "alarm", "vehicle", "robot"];
    const serverRisk = hazardousTypes.includes(device.type) ? "hazardous" : "reversible";
    const requiresConfirmation = serverRisk === "hazardous";

    // Hardware-enforced limits for dangerous device types.
    const hardwareEnforced = serverRisk === "hazardous" ||
      ["lock", "alarm", "vehicle", "robot"].includes(device.type);

    // Report truthful status: sandbox_simulated when no real provider is connected.
    const commandResult = { status: "sandbox_simulated", deviceType: device.type };

    const command: DeviceCommand = {
      id: crypto.randomUUID(),
      deviceId: input.deviceId,
      userId: input.userId,
      accountId: input.accountId ?? device.accountId,
      command: input.command,
      parameters: input.parameters,
      risk: serverRisk,
      requiresConfirmation,
      executedAt: new Date().toISOString(),
      result: commandResult,
      hardwareEnforced,
    };

    // Update device state for safe/reversible commands.
    if (serverRisk !== "hazardous") {
      device.state = { ...(device.state as Record<string, unknown>), lastCommand: input.command, lastCommandAt: command.executedAt };
      device.lastUpdated = new Date().toISOString();
      if (this.useDb) {
        await this.database!.query(
          `UPDATE connected_devices SET state = $2, last_updated = $3 WHERE id = $1`,
          [device.id, JSON.stringify(device.state), device.lastUpdated],
        );
      } else {
        this.devices.set(device.id, device);
      }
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
  // Sets the emergency-stop lock cause independently of other lock causes.
  async emergencyStop(deviceId: string, userId: UserId, accountId?: AccountId): Promise<SmartDevice | undefined> {
    if (this.useDb) {
      const all = await this.dbListDevices("");
      const device = all.find((d) => d.id === deviceId);
      if (!device || device.userId !== userId) return undefined;
      if (accountId && (!device.accountId || device.accountId !== accountId)) return undefined;
      const lockCauses = { ...(device.lockCauses as Record<string, boolean>), "emergency-stop": true };
      const hardwareLocked = Object.values(lockCauses).some((v) => v === true);
      const updated: SmartDevice = {
        ...device,
        emergencyStop: true,
        hardwareLocked,
        lockCauses,
        lastUpdated: new Date().toISOString(),
      };
      if (this.database) {
        await this.database.query(
          `UPDATE connected_devices SET emergency_stop = true, hardware_locked = $2, lock_causes = $3, last_updated = $4 WHERE id = $1`,
          [deviceId, hardwareLocked, JSON.stringify(lockCauses), updated.lastUpdated],
        );
      }
      return updated;
    }
    const device = this.devices.get(deviceId);
    if (!device || device.userId !== userId) return undefined;
    if (accountId && (!device.accountId || device.accountId !== accountId)) return undefined;
    const lockCauses = { ...(device.lockCauses as Record<string, boolean>), "emergency-stop": true };
    const hardwareLocked = Object.values(lockCauses).some((v) => v === true);
    device.emergencyStop = true;
    device.hardwareLocked = hardwareLocked;
    device.lockCauses = lockCauses;
    device.lastUpdated = new Date().toISOString();
    this.devices.set(deviceId, device);
    return device;
  }

  // Clear emergency stop — only clears the emergency-stop lock cause.
  // Does NOT blindly clear hardwareLocked: other causes (device fault,
  // maintenance, policy, physical interlock) may still hold the lock.
  async clearEmergencyStop(deviceId: string, userId: UserId, accountId?: AccountId): Promise<SmartDevice | undefined> {
    if (this.useDb) {
      const all = await this.dbListDevices("");
      const device = all.find((d) => d.id === deviceId);
      if (!device || device.userId !== userId) return undefined;
      if (accountId && (!device.accountId || device.accountId !== accountId)) return undefined;
      const lockCauses = { ...(device.lockCauses as Record<string, boolean>) };
      delete lockCauses["emergency-stop"];
      const hardwareLocked = Object.values(lockCauses).some((v) => v === true);
      const updated: SmartDevice = {
        ...device,
        emergencyStop: false,
        hardwareLocked,
        lockCauses,
        lastUpdated: new Date().toISOString(),
      };
      if (this.database) {
        await this.database.query(
          `UPDATE connected_devices SET emergency_stop = false, hardware_locked = $2, lock_causes = $3, last_updated = $4 WHERE id = $1`,
          [deviceId, hardwareLocked, JSON.stringify(lockCauses), updated.lastUpdated],
        );
      }
      return updated;
    }
    const device = this.devices.get(deviceId);
    if (!device || device.userId !== userId) return undefined;
    if (accountId && (!device.accountId || device.accountId !== accountId)) return undefined;
    const lockCauses = { ...(device.lockCauses as Record<string, boolean>) };
    delete lockCauses["emergency-stop"];
    const hardwareLocked = Object.values(lockCauses).some((v) => v === true);
    device.emergencyStop = false;
    device.hardwareLocked = hardwareLocked;
    device.lockCauses = lockCauses;
    device.lastUpdated = new Date().toISOString();
    this.devices.set(deviceId, device);
    return device;
  }

  listCommands(deviceId: string, accountId?: AccountId): DeviceCommand[] {
    if (this.useDb) {
      return [];
    }
    const all = this.commands.get(deviceId) ?? [];
    if (!accountId) return all;
    return all.filter((c) => c.accountId === accountId);
  }

  async listCommandsAsync(deviceId: string, accountId?: AccountId): Promise<DeviceCommand[]> {
    if (this.useDb) {
      return this.dbListCommands(deviceId, accountId);
    }
    return Promise.resolve(this.listCommands(deviceId, accountId));
  }

  async setDeviceOnline(deviceId: string, online: boolean): Promise<SmartDevice | undefined> {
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
    const device = this.devices.get(deviceId);
    if (!device) return undefined;
    device.online = online;
    device.lastUpdated = new Date().toISOString();
    this.devices.set(deviceId, device);
    return device;
  }
}

export const defaultConnected = new ConnectedEnvironmentsService(
  process.env.DATABASE_URL || process.env.MARK_PG_HOST ? { database: defaultDatabase } : {},
);
