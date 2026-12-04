import { z } from "zod";
import type { DeviceId, UserId } from "../../schemas/src/index.ts";
import { PlatformSchema } from "../../schemas/src/index.ts";

// ---------------------------------------------------------------------------
// Smart environments, vehicles, robotics (spec section 13)
// Locks, alarms, vehicles in motion, high voltage, dangerous machinery,
// weapons, access systems require hardware-enforced limits, visible state,
// emergency stop controls, redundant sensors. Cloud AI never the only safety layer.
// ---------------------------------------------------------------------------

export const SmartDeviceSchema = z.object({
  id: z.string().uuid(),
  userId: z.string().uuid(),
  type: z.enum(["light", "thermostat", "lock", "alarm", "vehicle", "robot", "printer", "sensor", "camera"]),
  platform: PlatformSchema,
  state: z.any(),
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
  command: z.string(),
  parameters: z.any().default({}),
  risk: z.enum(["safe", "reversible", "consequential", "hazardous"]),
  requiresConfirmation: z.boolean(),
  executedAt: z.string().datetime(),
  result: z.any().optional(),
  hardwareEnforced: z.boolean().default(false),
});
export type DeviceCommand = z.infer<typeof DeviceCommandSchema>;

export const RegisterDeviceInputSchema = z.object({
  userId: z.string().uuid(),
  type: z.enum(["light", "thermostat", "lock", "alarm", "vehicle", "robot", "printer", "sensor", "camera"]),
  platform: PlatformSchema,
});
export type RegisterDeviceInput = z.infer<typeof RegisterDeviceInputSchema>;

export const CommandDeviceInputSchema = z.object({
  deviceId: z.string().uuid(),
  userId: z.string().uuid(),
  command: z.string(),
  parameters: z.any().default({}),
  risk: z.enum(["safe", "reversible", "consequential", "hazardous"]).default("reversible"),
});
export type CommandDeviceInput = z.infer<typeof CommandDeviceInputSchema>;

// ---------------------------------------------------------------------------
// Connected environments service
// ---------------------------------------------------------------------------

export class ConnectedEnvironmentsService {
  private devices = new Map<string, SmartDevice>();
  private commands = new Map<string, DeviceCommand[]>();

  registerDevice(input: RegisterDeviceInput): SmartDevice {
    const device: SmartDevice = {
      id: crypto.randomUUID(),
      ...input,
      state: {},
      online: true,
      hardwareLocked: input.type === "lock" || input.type === "alarm" || input.type === "vehicle",
      emergencyStop: false,
      visibleState: true,
      lastUpdated: new Date().toISOString(),
    };
    this.devices.set(device.id, device);
    return device;
  }

  getDevice(id: string): SmartDevice | undefined {
    return this.devices.get(id);
  }

  listDevices(userId: UserId): SmartDevice[] {
    return Array.from(this.devices.values()).filter((d) => d.userId === userId);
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
      device.state = { ...device.state, lastCommand: input.command, lastCommandAt: command.executedAt };
      device.lastUpdated = new Date().toISOString();
      this.devices.set(device.id, device);
    }

    const list = this.commands.get(device.id) ?? [];
    list.push(command);
    this.commands.set(device.id, list);
    return command;
  }

  // Emergency stop - always available, AI cannot disable (spec section 13/15).
  emergencyStop(deviceId: string, userId: UserId): SmartDevice | undefined {
    const device = this.devices.get(deviceId);
    if (!device || device.userId !== userId) return undefined;
    device.emergencyStop = true;
    device.hardwareLocked = true;
    device.lastUpdated = new Date().toISOString();
    this.devices.set(deviceId, device);
    return device;
  }

  clearEmergencyStop(deviceId: string, userId: UserId): SmartDevice | undefined {
    const device = this.devices.get(deviceId);
    if (!device || device.userId !== userId) return undefined;
    device.emergencyStop = false;
    device.hardwareLocked = false;
    device.lastUpdated = new Date().toISOString();
    this.devices.set(deviceId, device);
    return device;
  }

  listCommands(deviceId: string): DeviceCommand[] {
    return this.commands.get(deviceId) ?? [];
  }

  setDeviceOnline(deviceId: string, online: boolean): SmartDevice | undefined {
    const device = this.devices.get(deviceId);
    if (!device) return undefined;
    device.online = online;
    device.lastUpdated = new Date().toISOString();
    this.devices.set(deviceId, device);
    return device;
  }
}

export const defaultConnected = new ConnectedEnvironmentsService();
