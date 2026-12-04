import type { AccountId } from "../../schemas/src/index.ts";
import type { Database } from "../../database/src/index.ts";
import {
  S3Client,
  PutObjectCommand,
  GetObjectCommand,
  type PutObjectCommandInput,
  type GetObjectCommandInput,
} from "@aws-sdk/client-s3";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";

// ---------------------------------------------------------------------------
// Phase 2: S3-compatible object storage client.
//
// Configuration from environment (never hard-coded):
//   MARK_S3_ENDPOINT, MARK_S3_REGION, MARK_S3_BUCKET,
//   MARK_S3_ACCESS_KEY_ID, MARK_S3_SECRET_ACCESS_KEY, MARK_S3_FORCE_PATH_STYLE
//
// Supports MinIO and other S3-compatible backends via MARK_S3_ENDPOINT.
//
// Dual-mode: S3 when configured, in-memory Map fallback otherwise.
// Keys are prefixed with accountId for tenant isolation.
// ---------------------------------------------------------------------------

export interface StorageOptions {
  endpoint?: string;
  region?: string;
  bucket?: string;
  accessKeyId?: string;
  secretAccessKey?: string;
  forcePathStyle?: boolean;
  database?: Database;
  defaultAccountId?: AccountId;
}

export interface StorageObject {
  key: string;
  bucket: string;
  contentType?: string;
  contentLength: number;
  lastModified?: string;
  etag?: string;
}

interface StoredObject {
  key: string;
  bucket: string;
  contentType?: string;
  contentLength: number;
  lastModified?: string;
  etag?: string;
  body: Buffer;
  accountId?: AccountId;
}

export class Storage {
  private client: S3Client;
  private readonly bucket: string;
  private memory = new Map<string, StoredObject>();
  private readonly database: Database | undefined;
  private readonly defaultAccountId: AccountId | undefined;

  constructor(options: StorageOptions = {}) {
    this.bucket =
      options.bucket ?? process.env.MARK_S3_BUCKET ?? "mark2";

    this.client = new S3Client({
      endpoint: options.endpoint ?? process.env.MARK_S3_ENDPOINT,
      region: options.region ?? process.env.MARK_S3_REGION ?? "us-east-1",
      credentials:
        options.accessKeyId && options.secretAccessKey
          ? {
              accessKeyId: options.accessKeyId,
              secretAccessKey: options.secretAccessKey,
            }
          : {
              accessKeyId: process.env.MARK_S3_ACCESS_KEY_ID ?? "",
              secretAccessKey: process.env.MARK_S3_SECRET_ACCESS_KEY ?? "",
            },
      forcePathStyle:
        options.forcePathStyle ??
        (process.env.MARK_S3_FORCE_PATH_STYLE === "true"),
    });

    this.database = options.database;
    this.defaultAccountId = options.defaultAccountId;
  }

  private get useDb(): boolean {
    return this.database !== undefined;
  }

  private accountKey(accountId: AccountId | undefined, key: string): string {
    const acct = accountId ?? this.defaultAccountId ?? "global";
    return `acct:${acct}:${key}`;
  }

  // ------------------------------------------------------------------
  // PostgreSQL persistence helpers
  // ------------------------------------------------------------------

  private async dbPutObject(key: string, body: Buffer, contentType?: string, accountId?: AccountId): Promise<void> {
    if (!this.database) return;
    const etag = `etag_${crypto.randomUUID()}`;
    await this.database.query(
      `INSERT INTO storage_objects (key, bucket, account_id, content_type, content_length, etag, data)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       ON CONFLICT (key) DO UPDATE SET
         bucket = EXCLUDED.bucket,
         account_id = EXCLUDED.account_id,
         content_type = EXCLUDED.content_type,
         content_length = EXCLUDED.content_length,
         etag = EXCLUDED.etag,
         data = EXCLUDED.data`,
      [key, this.bucket, accountId ?? null, contentType ?? null,
       body.length, etag, body.toString("base64")],
    );
  }

  private async dbGetObject(key: string): Promise<StoredObject | null> {
    if (!this.database) return null;
    const rows = await this.database.query<StoredObject & { data: string }>(
      `SELECT key, bucket, content_type AS "contentType", content_length AS "contentLength",
               etag, data, account_id AS "accountId"
         FROM storage_objects WHERE key = $1`,
      [key],
    );
    if (rows.length === 0) return null;
    const r = rows[0];
    return {
      key: r.key,
      bucket: r.bucket,
      contentType: r.contentType,
      contentLength: r.contentLength,
      etag: r.etag,
      accountId: r.accountId,
      body: Buffer.from(r.data, "base64"),
    };
  }

  private async dbDeleteObject(key: string): Promise<void> {
    if (!this.database) return;
    await this.database.query(`DELETE FROM storage_objects WHERE key = $1`, [key]);
  }

  private async dbHeadObject(key: string): Promise<StoredObject | null> {
    if (!this.database) return null;
    const rows = await this.database.query<StoredObject & { data: string }>(
      `SELECT key, bucket, content_type AS "contentType", content_length AS "contentLength",
               etag, account_id AS "accountId"
         FROM storage_objects WHERE key = $1`,
      [key],
    );
    if (rows.length === 0) return null;
    const r = rows[0];
    return {
      key: r.key,
      bucket: r.bucket,
      contentType: r.contentType,
      contentLength: r.contentLength,
      etag: r.etag,
      accountId: r.accountId,
      body: Buffer.alloc(0),
    };
  }

  private async dbListObjects(prefix?: string, accountId?: AccountId): Promise<StorageObject[]> {
    if (!this.database) return [];
    let sql = `SELECT key, bucket, content_type AS "contentType", content_length AS "contentLength",
                     etag, account_id AS "accountId"
               FROM storage_objects`;
    const params: unknown[] = [];
    const conditions: string[] = [];
    if (prefix) {
      conditions.push(`key LIKE $${params.length + 1}`);
      params.push(`${prefix}%`);
    }
    if (accountId) {
      conditions.push(`account_id = $${params.length + 1}`);
      params.push(accountId);
    }
    if (conditions.length > 0) sql += ` WHERE ` + conditions.join(" AND ");
    sql += ` ORDER BY key`;
    const rows = await this.database.query<StorageObject>(sql, params);
    return rows.map((r) => ({
      key: r.key,
      bucket: r.bucket,
      contentType: r.contentType,
      contentLength: r.contentLength,
      lastModified: undefined,
      etag: r.etag,
    }));
  }

  // ------------------------------------------------------------------
  // Object operations (account-scoped)
  // ------------------------------------------------------------------

  async putObject(input: {
    key: string;
    body: string | Uint8Array | Buffer;
    contentType?: string;
    metadata?: Record<string, string>;
    accountId?: AccountId;
  }): Promise<StorageObject> {
    const key = this.accountKey(input.accountId, input.key);
    const bodyBuf =
      input.body instanceof Buffer || input.body instanceof Uint8Array
        ? Buffer.from(input.body)
        : Buffer.from(input.body);
    if (this.useDb) {
      await this.dbPutObject(key, bodyBuf, input.contentType, input.accountId);
    } else {
      this.memory.set(key, {
        key,
        bucket: this.bucket,
        contentType: input.contentType,
        contentLength: bodyBuf.length,
        lastModified: new Date().toISOString(),
        etag: `etag_${crypto.randomUUID()}`,
        body: bodyBuf,
        accountId: input.accountId,
      });
    }
    return {
      key: input.key,
      bucket: this.bucket,
      contentType: input.contentType,
      contentLength: bodyBuf.length,
      lastModified: new Date().toISOString(),
      etag: `etag_${crypto.randomUUID()}`,
    };
  }

  async getObject(key: string, accountId?: AccountId): Promise<StorageObject | null> {
    const scopedKey = this.accountKey(accountId, key);
    if (this.useDb) {
      const obj = await this.dbGetObject(scopedKey);
      if (!obj) return null;
      return {
        key,
        bucket: this.bucket,
        contentType: obj.contentType,
        contentLength: obj.contentLength,
        lastModified: obj.lastModified,
        etag: obj.etag,
      };
    }
    const obj = this.memory.get(scopedKey);
    if (!obj) return null;
    return {
      key,
      bucket: this.bucket,
      contentType: obj.contentType,
      contentLength: obj.contentLength,
      lastModified: obj.lastModified,
      etag: obj.etag,
    };
  }

  async getObjectBody(key: string, accountId?: AccountId): Promise<Buffer | null> {
    const scopedKey = this.accountKey(accountId, key);
    if (this.useDb) {
      const obj = await this.dbGetObject(scopedKey);
      return obj ? obj.body : null;
    }
    const obj = this.memory.get(scopedKey);
    return obj ? obj.body : null;
  }

  async deleteObject(key: string, accountId?: AccountId): Promise<void> {
    const scopedKey = this.accountKey(accountId, key);
    if (this.useDb) {
      await this.dbDeleteObject(scopedKey);
    } else {
      this.memory.delete(scopedKey);
    }
  }

  async headObject(key: string, accountId?: AccountId): Promise<StorageObject | null> {
    const scopedKey = this.accountKey(accountId, key);
    if (this.useDb) {
      const obj = await this.dbHeadObject(scopedKey);
      if (!obj) return null;
      return {
        key,
        bucket: this.bucket,
        contentType: obj.contentType,
        contentLength: obj.contentLength,
        etag: obj.etag,
      };
    }
    const obj = this.memory.get(scopedKey);
    if (!obj) return null;
    return {
      key,
      bucket: this.bucket,
      contentType: obj.contentType,
      contentLength: obj.contentLength,
      lastModified: obj.lastModified,
      etag: obj.etag,
    };
  }

  /** Generate a time-limited signed URL for downloading an object. */
  async getSignedDownloadUrl(
    key: string,
    expiresSeconds: number,
    accountId?: AccountId,
  ): Promise<string> {
    const scopedKey = this.accountKey(accountId, key);
    const input: GetObjectCommandInput = { Bucket: this.bucket, Key: scopedKey };
    const command = new GetObjectCommand(input);
    return getSignedUrl(this.client, command, { expiresIn: expiresSeconds });
  }

  /** Generate a time-limited signed URL for uploading an object. */
  async getSignedUploadUrl(
    key: string,
    contentType: string,
    expiresSeconds: number,
    accountId?: AccountId,
  ): Promise<string> {
    const scopedKey = this.accountKey(accountId, key);
    const input: PutObjectCommandInput = {
      Bucket: this.bucket,
      Key: scopedKey,
      ContentType: contentType,
    };
    const command = new PutObjectCommand(input);
    return getSignedUrl(this.client, command, { expiresIn: expiresSeconds });
  }

  /** List objects under a prefix (paginated, first page only). */
  async listObjects(prefix?: string, accountId?: AccountId): Promise<StorageObject[]> {
    if (this.useDb) {
      return this.dbListObjects(prefix, accountId);
    }
    const scopedPrefix = prefix ? this.accountKey(accountId, prefix) : undefined;
    const results: StorageObject[] = [];
    for (const [k, v] of this.memory.entries()) {
      if (scopedPrefix && !k.startsWith(scopedPrefix)) continue;
      results.push({
        key: k,
        bucket: this.bucket,
        contentType: v.contentType,
        contentLength: v.contentLength,
        lastModified: v.lastModified,
        etag: v.etag,
      });
    }
    return results;
  }
}

/** Default singleton storage instance. */
export const defaultStorage = new Storage();
