import {
  S3Client,
  PutObjectCommand,
  GetObjectCommand,
  DeleteObjectCommand,
  HeadObjectCommand,
  type PutObjectCommandInput,
  type GetObjectCommandInput,
  type DeleteObjectCommandInput,
  type HeadObjectCommandInput,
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
// ---------------------------------------------------------------------------

export interface StorageOptions {
  endpoint?: string;
  region?: string;
  bucket?: string;
  accessKeyId?: string;
  secretAccessKey?: string;
  forcePathStyle?: boolean;
}

export interface StorageObject {
  key: string;
  bucket: string;
  contentType?: string;
  contentLength: number;
  lastModified?: string;
  etag?: string;
}

export class Storage {
  private client: S3Client;
  private readonly bucket: string;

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
  }

  // ------------------------------------------------------------------
  // Object operations
  // ------------------------------------------------------------------

  async putObject(input: {
    key: string;
    body: string | Uint8Array | Buffer;
    contentType?: string;
    metadata?: Record<string, string>;
  }): Promise<StorageObject> {
    const cmdInput: PutObjectCommandInput = {
      Bucket: this.bucket,
      Key: input.key,
      Body: input.body,
      ContentType: input.contentType,
      Metadata: input.metadata,
    };
    await this.client.send(new PutObjectCommand(cmdInput));
    const head = await this.headObject(input.key);
    return head ?? {
      key: input.key,
      bucket: this.bucket,
      contentLength:
        input.body instanceof Buffer || input.body instanceof Uint8Array
          ? input.body.length
          : Buffer.byteLength(input.body),
    };
  }

  async getObject(key: string): Promise<StorageObject | null> {
    const input: GetObjectCommandInput = { Bucket: this.bucket, Key: key };
    const response = await this.client.send(new GetObjectCommand(input));
    const chunks: Buffer[] = [];
    const stream = response.Body as unknown as AsyncIterable<Buffer>;
    for await (const chunk of stream) {
      chunks.push(Buffer.from(chunk));
    }
    const body = Buffer.concat(chunks);
    return {
      key,
      bucket: this.bucket,
      contentType: response.ContentType ?? undefined,
      contentLength: body.length,
      lastModified: response.LastModified?.toISOString(),
      etag: response.ETag ?? undefined,
      ...(response as unknown as Record<string, unknown>),
    } as unknown as StorageObject & { body: Buffer };
  }

  async getObjectBody(key: string): Promise<Buffer | null> {
    const obj = (await this.getObject(key)) as StorageObject & {
      body: Buffer;
    };
    return obj ? obj.body : null;
  }

  async deleteObject(key: string): Promise<void> {
    const input: DeleteObjectCommandInput = { Bucket: this.bucket, Key: key };
    await this.client.send(new DeleteObjectCommand(input));
  }

  async headObject(key: string): Promise<StorageObject | null> {
    const input: HeadObjectCommandInput = { Bucket: this.bucket, Key: key };
    try {
      const response = await this.client.send(new HeadObjectCommand(input));
      return {
        key,
        bucket: this.bucket,
        contentType: response.ContentType ?? undefined,
        contentLength: Number(response.ContentLength ?? 0),
        lastModified: response.LastModified?.toISOString(),
        etag: response.ETag ?? undefined,
      };
    } catch (err: any) {
      if (err.name === "NotFound" || err.$metadata?.httpStatusCode === 404) {
        return null;
      }
      throw err;
    }
  }

  /** Generate a time-limited signed URL for downloading an object. */
  async getSignedDownloadUrl(
    key: string,
    expiresSeconds: number,
  ): Promise<string> {
    const input: GetObjectCommandInput = { Bucket: this.bucket, Key: key };
    const command = new GetObjectCommand(input);
    return getSignedUrl(this.client, command, { expiresIn: expiresSeconds });
  }

  /** Generate a time-limited signed URL for uploading an object. */
  async getSignedUploadUrl(
    key: string,
    contentType: string,
    expiresSeconds: number,
  ): Promise<string> {
    const input: PutObjectCommandInput = {
      Bucket: this.bucket,
      Key: key,
      ContentType: contentType,
    };
    const command = new PutObjectCommand(input);
    return getSignedUrl(this.client, command, { expiresIn: expiresSeconds });
  }

  /** List objects under a prefix (paginated, first page only). */
  async listObjects(prefix?: string): Promise<StorageObject[]> {
    const { ListObjectsV2Command } = await import("@aws-sdk/client-s3");
    const response = await this.client.send(
      new ListObjectsV2Command({
        Bucket: this.bucket,
        Prefix: prefix,
      }),
    );
    const items = response.Contents ?? [];
    return items.map((item) => ({
      key: item.Key ?? "",
      bucket: this.bucket,
      contentLength: Number(item.Size ?? 0),
      lastModified: item.LastModified?.toISOString(),
      etag: item.ETag ?? undefined,
    }));
  }
}

/** Default singleton storage instance. */
export const defaultStorage = new Storage();
