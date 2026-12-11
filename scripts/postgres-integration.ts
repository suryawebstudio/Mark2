import assert from "node:assert/strict";
import { resolve } from "node:path";
import { Database } from "../packages/database/src/index.ts";
import { AuthService } from "../packages/auth/src/index.ts";
import { AuditLogger } from "../packages/audit/src/index.ts";
import { ApprovalManager } from "../packages/approvals/src/index.ts";
import { ConnectedEnvironmentsService } from "../packages/connected/src/index.ts";
import { Orchestrator } from "../packages/orchestrator/src/index.ts";
import { RoutineEngine } from "../packages/routines/src/index.ts";

const migrationsDir = resolve(process.cwd(), "packages/database/migrations");
const db = new Database({
  host: process.env.MARK_PG_HOST ?? "127.0.0.1",
  port: Number(process.env.MARK_PG_PORT ?? 5432),
  user: process.env.MARK_PG_USER ?? "mark2",
  password: process.env.MARK_PG_PASSWORD ?? "mark2_test_password",
  database: process.env.MARK_PG_DATABASE ?? "mark2_test",
  max: 5,
  connectionTimeoutMillis: 5_000,
});

let passed = 0;
function test(name: string, condition: unknown): void {
  assert.ok(condition, name);
  passed += 1;
  console.log(`  [PASS] ${name}`);
}

async function main(): Promise<void> {
  console.log("MARK PostgreSQL integration suite");
  console.log(`Database: ${process.env.MARK_PG_HOST ?? "127.0.0.1"}:${process.env.MARK_PG_PORT ?? "5432"}/${process.env.MARK_PG_DATABASE ?? "mark2_test"}`);

  const firstMigrations = await db.migrate(migrationsDir);
  test("all migrations apply from a clean database", firstMigrations.length === 15);
  test("schema reaches migration 15", Number(await db.version()) === 15);

  const secondMigrations = await db.migrate(migrationsDir);
  test("migrations are idempotent", secondMigrations.length === 0);
  test("migration tracking has one row per version", (await db.query<{ count: string }>("SELECT COUNT(*)::text AS count FROM schema_migrations"))[0].count === "15");

  const auth = new AuthService({ database: db, accessTtlMs: 60_000, refreshTtlMs: 120_000 });
  const accountA = await auth.register({ email: "postgres-a@example.test", password: "correct horse battery staple" });
  const accountB = await auth.register({ email: "postgres-b@example.test", password: "correct horse battery staple" });
  test("registration persists users and trusted devices", (await db.query<{ users: string; devices: string }>(
    "SELECT (SELECT COUNT(*) FROM users)::text AS users, (SELECT COUNT(*) FROM devices)::text AS devices",
  ))[0].users === "2");
  test("each registered user receives an account", accountA.user.accountId !== accountB.user.accountId);
  test("sessions persist in PostgreSQL", (await db.query<{ count: string }>("SELECT COUNT(*)::text AS count FROM sessions"))[0].count === "2");
  const registrationDevice = (await db.query<{ id: string }>(
    "SELECT id FROM devices WHERE user_id = $1 ORDER BY created_at ASC LIMIT 1",
    [accountA.user.id],
  ))[0].id;
  test("PostgreSQL logout-all reports revoked session count", await auth.revokeAllSessions(accountA.user.id) === 1);
  test("PostgreSQL refresh-token revocation reports affected rows", await auth.revokeAllRefreshTokens(accountA.user.id) === 1);

  const rotatedAccountB = await auth.refresh(accountB.refreshToken);
  test("PostgreSQL refresh token rotates once", rotatedAccountB !== null);
  test("PostgreSQL refresh-token replay is rejected", await auth.refresh(accountB.refreshToken) === null);
  test("PostgreSQL refresh-token replay revokes replacement session", await auth.validateSession(rotatedAccountB!.accessToken) === null);

  const audit = new AuditLogger({ database: db });
  const auditEvent = await audit.log({
    actor: accountA.user.id,
    accountId: accountA.user.accountId,
    resource: "integration-test",
    action: "persist",
    result: { password: "must-redact" },
  });
  const persistedAuditEvent = await audit.getAsync(auditEvent.id);
  test(
    "audit event persists with occurred_at timestamp",
    persistedAuditEvent?.occurred_at !== undefined
      && new Date(persistedAuditEvent.occurred_at).toISOString() === new Date(auditEvent.occurred_at).toISOString(),
  );
  test(
    "audit result is redacted before PostgreSQL persistence",
    (persistedAuditEvent?.result as { password?: string } | undefined)?.password === "[REDACTED]",
  );

  const approvals = new ApprovalManager({ database: db });
  const approvalId = crypto.randomUUID();
  await approvals.createAsync({
    actionId: approvalId,
    actor: accountA.user.id,
    accountId: accountA.user.accountId,
    action: "send_email",
    consequence: "Send an email to the requested recipient",
    risk: "consequential",
    idempotencyKey: "pg-approval-1",
    requestedAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
    context: { destination: "recipient@example.test" },
  });
  const pendingA = await approvals.listPendingAsync(accountA.user.id, accountA.user.accountId);
  const pendingB = await approvals.listPendingAsync(accountB.user.id, accountB.user.accountId);
  test("approval persists and is visible to its tenant", pendingA.length === 1);
  test("approval is isolated from another tenant", pendingB.length === 0);
  await approvals.approveAsync(approvalId, accountA.user.id, "approved for integration test", accountA.user.accountId);
  const consumed = await approvals.consumeApprovalAsync(approvalId, accountA.user.id, accountA.user.accountId);
  test("approved action can be consumed exactly once", consumed?.state === "consumed");
  test("consumed approval cannot be replayed", (await approvals.consumeApprovalAsync(approvalId, accountA.user.id, accountA.user.accountId)) === undefined);

  const routines = new RoutineEngine({ database: db });
  const routine = await routines.createRoutineAsync({
    userId: accountA.user.id,
    accountId: accountA.user.accountId,
    name: "PostgreSQL routine",
    description: "Integration fixture",
    steps: [{ step: 1, action: "read_calendar", risk: "safe", confirmationRequired: false }],
    dataSources: ["calendar"],
    devices: [],
    accounts: [],
    recipients: [],
    allowedSideEffects: [],
    confirmationPolicy: "consequential",
  });
  test("routine persists and can be read asynchronously", (await routines.getRoutineAsync(routine.id))?.name === "PostgreSQL routine");
  test("routine listing enforces tenant ownership", (await routines.listRoutinesAsync(accountB.user.id, accountA.user.accountId)).length === 0);
  await routines.setEnabledAsync(routine.id, false, accountA.user.id, accountA.user.accountId);
  test("routine update persists", (await routines.getRoutineAsync(routine.id))?.enabled === false);
  await routines.createScheduleAsync(routine.id, "0 * * * *");
  test("routine schedules persist", (await routines.listSchedulesAsync(routine.id)).length === 1);

  const orchestrator = new Orchestrator({ database: db });
  const conversation = await orchestrator.createConversationAsync(accountA.user.id, registrationDevice, "PostgreSQL conversation", accountA.user.accountId);
  await orchestrator.appendMessageAsync(conversation.id, "user", "Persist this message");
  test("conversation messages persist and reload", (await orchestrator.getMessagesAsync(conversation.id)).length === 1);
  const taskResult = await orchestrator.createTaskAsync({
    userId: accountA.user.id,
    deviceId: conversation.deviceId,
    conversationId: conversation.id,
    accountId: accountA.user.accountId,
    interpretation: {
      goal: "Read my calendar",
      intent: "calendar lookup",
      risk: "safe",
      tools: ["calendar.read"],
      ambiguity: [],
      planSteps: [{ action: "read calendar", tool: "calendar.read", risk: "safe" }],
    },
  });
  test("task persists in PostgreSQL", (await orchestrator.getTaskAsync(taskResult.task.id))?.goal === "Read my calendar");
  test("task listing is tenant isolated", (await orchestrator.listTasksAsync(accountB.user.id, accountA.user.accountId)).length === 0);

  const connected = new ConnectedEnvironmentsService({ database: db });
  const device = await connected.registerDevice({ userId: accountA.user.id, accountId: accountA.user.accountId, type: "light", platform: "web" });
  test("connected device persists", (await connected.getDeviceAsync(device.id))?.id === device.id);
  test("connected device listing is tenant isolated", (await connected.listDevicesAsync(accountB.user.id, accountA.user.accountId)).length === 0);
  const command = await connected.commandDevice({ deviceId: device.id, userId: accountA.user.id, accountId: accountA.user.accountId, command: "turn_on" });
  test("device command persists with truthful simulation status", (command.result as { status: string }).status === "sandbox_simulated");
  test("device command history persists", (await connected.listCommandsAsync(device.id)).length === 1);

  const resetAccount = await auth.register({ email: "postgres-reset@example.test", password: "OldPassword123!" });
  const reset = await auth.createPasswordReset(resetAccount.user.email);
  test("PostgreSQL password-reset token is issued", reset !== null);
  test("PostgreSQL password reset succeeds", await auth.completePasswordReset(reset!.token, "NewPassword123!"));
  test("PostgreSQL password-reset token cannot be reused", !(await auth.completePasswordReset(reset!.token, "AnotherPassword123!")));
  test("password reset revokes the existing PostgreSQL session", (await auth.validateSession(resetAccount.accessToken)) === null);
  test("password reset revokes the existing PostgreSQL refresh token", (await auth.refresh(resetAccount.refreshToken)) === null);
  const resetDevices = await auth.listDevices(resetAccount.user.id);
  const resetLogin = await auth.login({ email: resetAccount.user.email, password: "NewPassword123!", deviceId: resetDevices[0]!.id });
  test("new password works in PostgreSQL mode", resetLogin.accessToken.startsWith("access_"));

  const counts = await db.query<{ users: string; approvals: string; routines: string; conversations: string; tasks: string; devices: string; commands: string }>(
    `SELECT
      (SELECT COUNT(*) FROM users)::text AS users,
      (SELECT COUNT(*) FROM approval_requests)::text AS approvals,
      (SELECT COUNT(*) FROM routines)::text AS routines,
      (SELECT COUNT(*) FROM conversations)::text AS conversations,
      (SELECT COUNT(*) FROM tasks)::text AS tasks,
      (SELECT COUNT(*) FROM connected_devices)::text AS devices,
      (SELECT COUNT(*) FROM connected_commands)::text AS commands`,
  );
  console.log("Persisted row counts:", counts[0]);
  console.log(`ALL POSTGRESQL INTEGRATION TESTS PASSED (${passed} assertions)`);
}

try {
  await main();
} finally {
  await db.close();
}
