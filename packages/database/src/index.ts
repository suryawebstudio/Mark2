import { Pool, type PoolClient, type QueryResult } from "pg";
import { readFileSync } from "fs";
import { readdirSync } from "fs";
import { join } from "path";

// ---------------------------------------------------------------------------
// Phase 2: PostgreSQL connection pool and versioned migration runner.
//
// Connection parameters come from environment variables (never hard-coded):
//   MARK_PG_HOST, MARK_PG_PORT, MARK_PG_USER, MARK_PG_PASSWORD, MARK_PG_DATABASE
// Defaults target a local development database; tests override via options.
// ---------------------------------------------------------------------------

export interface DatabaseOptions {
  connectionString?: string;
  host?: string;
  port?: number;
  user?: string;
  password?: string;
  database?: string;
  max?: number;
  idleTimeoutMillis?: number;
  connectionTimeoutMillis?: number;
}

export interface Migration {
  version: number;
  name: string;
  sql: string;
  up: () => Promise<void>;
  down: () => Promise<void>;
}

export class Database {
  private pool: Pool;
  private readonly database: string;

  constructor(options: DatabaseOptions = {}) {
    const connectionString = options.connectionString ?? process.env.DATABASE_URL;
    const poolOptions = {
      max: options.max ?? 10,
      idleTimeoutMillis: options.idleTimeoutMillis ?? 30000,
      connectionTimeoutMillis: options.connectionTimeoutMillis ?? 5000,
    };
    this.pool = new Pool(connectionString ? {
      connectionString,
      ...poolOptions,
    } : {
      host: options.host ?? process.env.MARK_PG_HOST ?? "localhost",
      port: options.port ?? Number(process.env.MARK_PG_PORT) ?? 5432,
      user: options.user ?? process.env.MARK_PG_USER ?? "postgres",
      password: options.password ?? process.env.MARK_PG_PASSWORD ?? "postgres",
      database: options.database ?? process.env.MARK_PG_DATABASE ?? "mark2",
      ...poolOptions,
    });
    this.database = options.database ?? process.env.MARK_PG_DATABASE ?? "mark2";

    // Surface pool errors so they are not swallowed silently.
    this.pool.on("error", (err: Error) => {
      console.error("[database] unexpected pool error:", err.message);
    });
  }

  // ------------------------------------------------------------------
  // Connection / query
  // ------------------------------------------------------------------

  /** Get a raw client from the pool (for transactions). Caller must release. */
  async client(): Promise<PoolClient> {
    return this.pool.connect();
  }

  /** Verify that PostgreSQL accepts a connection and can answer a trivial query. */
  async ping(): Promise<boolean> {
    try {
      await this.query("SELECT 1");
      return true;
    } catch {
      return false;
    }
  }

  /** Run a parameterized query. Returns QueryResult rows. */
  async query<T = unknown>(text: string, params?: unknown[]): Promise<T[]> {
    const result: QueryResult = await this.pool.query(text, params);
    return result.rows as unknown as T[];
  }

  /** Run a parameterized query returning a single row (or null). */
  async queryOne<T = unknown>(
    text: string,
    params?: unknown[],
  ): Promise<T | null> {
    const rows = await this.query<T>(text, params);
    return rows.length > 0 ? rows[0] : null;
  }

  /** Execute within a transaction. Rolls back automatically on error. */
  async transaction<T>(fn: (client: PoolClient) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      const result = await fn(client);
      await client.query("COMMIT");
      return result;
    } catch (err) {
      await client.query("ROLLBACK").catch(() => {
        /* ignore rollback errors during error handling */
      });
      throw err;
    } finally {
      client.release();
    }
  }

  /** Close the pool. Call on shutdown. */
  async close(): Promise<void> {
    await this.pool.end();
  }

  // ------------------------------------------------------------------
  // Migrations
  // ------------------------------------------------------------------

  /** Ensure the schema_migrations tracking table exists. */
  private async ensureMigrationsTable(): Promise<void> {
    await this.query(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version BIGINT PRIMARY KEY,
        name TEXT NOT NULL,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
    `);
  }

  /** Get the set of already-applied migration versions. */
  private async appliedVersions(): Promise<Set<number>> {
    await this.ensureMigrationsTable();
    const rows = await this.query<{ version: unknown }>(
      "SELECT version FROM schema_migrations ORDER BY version",
    );
    return new Set(rows.map((r) => Number(r.version)));
  }

  /** Load migration files from a directory. Files named `NNNN_name.sql`. */
  loadMigrations(migrationsDir: string): Migration[] {
    const files = readdirSync(migrationsDir).filter((f) => f.endsWith(".sql"));
    const migrations: Migration[] = [];
    for (const file of files) {
      const match = file.match(/^(\d+)_(.+)\.sql$/);
      if (!match) continue;
      const version = parseInt(match[1], 10);
      const name = match[2];
      const sql = readFileSync(join(migrationsDir, file), "utf8");
      migrations.push({
        version,
        name,
        sql,
        up: async () => {
          await this.query(sql);
        },
        down: async () => {
          // Down migrations are opt-in; throw if not implemented.
          throw new Error(`No down migration for v${version}_${name}`);
        },
      });
    }
    migrations.sort((a, b) => a.version - b.version);
    return migrations;
  }

  /** Apply all pending migrations up to (and including) the target version. */
  async migrate(migrationsDir: string, targetVersion?: number): Promise<Migration[]> {
    await this.ensureMigrationsTable();
    const applied = await this.appliedVersions();
    const all = this.loadMigrations(migrationsDir);
    const pending = all.filter((m) => !applied.has(m.version));

    const toApply = targetVersion !== undefined
      ? pending.filter((m) => m.version <= targetVersion)
      : pending;

    const appliedNow: Migration[] = [];
    for (const migration of toApply) {
      await this.transaction(async (client) => {
        await client.query(migration.sql);
        await client.query(
          "INSERT INTO schema_migrations (version, name) VALUES ($1, $2)",
          [migration.version, migration.name],
        );
      });
      appliedNow.push(migration);
    }
    return appliedNow;
  }

  /** Roll back the most recent migration (uses its down function). */
  async rollback(migrationsDir: string): Promise<Migration | null> {
    await this.ensureMigrationsTable();
    const rows = await this.query<{ version: number; name: string }>(
      "SELECT version, name FROM schema_migrations ORDER BY version DESC LIMIT 1",
    );
    if (rows.length === 0) return null;
    const last = rows[0];
    const all = this.loadMigrations(migrationsDir);
    const migration = all.find((m) => m.version === last.version);
    if (!migration) return null;
    await this.transaction(async (client) => {
      await migration.down();
      await client.query("DELETE FROM schema_migrations WHERE version = $1", [
        last.version,
      ]);
    });
    return migration;
  }

  /** Current schema version (highest applied migration version, or 0). */
  async version(): Promise<number> {
    await this.ensureMigrationsTable();
    const rows = await this.query<{ version: unknown }>(
      "SELECT MAX(version) AS version FROM schema_migrations",
    );
    return rows[0]?.version !== undefined ? Number(rows[0].version) : 0;
  }
}

/** Default singleton database instance. */
export const defaultDatabase = new Database();
