import { z } from "zod";
import type {
  UserId,
  AccountId,
} from "../../schemas/src/index.ts";
import { defaultDatabase } from "../../database/src/index.ts";
import type { Database } from "../../database/src/index.ts";

// ---------------------------------------------------------------------------
// RAG document / chunk contracts (spec sections 3.5, 4.4)
// ---------------------------------------------------------------------------

export const DocumentSchema = z.object({
  id: z.string().uuid(),
  userId: z.string().uuid(),
  accountId: z.string().uuid().optional(), // tenant boundary for isolation
  source: z.string(),           // URL, file path, or integration reference
  title: z.string().optional(),
  contentType: z.string(),      // pdf, text, html, markdown, spreadsheet
  effectiveDate: z.string().datetime().optional(),
  accessScope: z.string().default("private"),
  version: z.string().default("1"),
  owner: z.string().optional(),
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime().optional(),
});
export type Document = z.infer<typeof DocumentSchema>;

export const ChunkSchema = z.object({
  id: z.string().uuid(),
  documentId: z.string().uuid(),
  accountId: z.string().uuid().optional(), // tenant boundary for isolation
  heading: z.string().optional(),
  text: z.string(),
  sourceLink: z.string().optional(),
  embedding: z.array(z.number()).optional(), // pgvector
  metadata: z.unknown().default({}),
});
export type Chunk = z.infer<typeof ChunkSchema>;

export const IngestRequestSchema = z.object({
  userId: z.string().uuid(),
  source: z.string(),
  title: z.string().optional(),
  content: z.string(),
  contentType: z.string().default("text"),
  accountId: z.string().uuid().optional(),
});
export type IngestRequest = z.infer<typeof IngestRequestSchema>;

export const RetrieveRequestSchema = z.object({
  userId: z.string().uuid(),
  accountId: z.string().uuid().optional(),
  query: z.string(),
  limit: z.number().int().min(1).max(20).default(5),
  accessScope: z.string().optional(),
});
export type RetrieveRequest = z.infer<typeof RetrieveRequestSchema>;

export const RetrievalResultSchema = z.object({
  chunkId: z.string().uuid(),
  documentId: z.string().uuid(),
  title: z.string().optional(),
  heading: z.string().optional(),
  text: z.string(),
  sourceLink: z.string().optional(),
  score: z.number(),
  metadata: z.unknown().default({}),
});
export type RetrievalResult = z.infer<typeof RetrievalResultSchema>;

// ---------------------------------------------------------------------------
// Embedding provider interface (swapable: local or cloud)
// ---------------------------------------------------------------------------

export interface EmbeddingProvider {
  embed(text: string): Promise<number[]>;
  dimension(): number;
}

// Deterministic local embedding (hash-based) so RAG works without a cloud model.
// Replace with a real embedding model (OpenAI/Cohere/local) in production.
export class LocalEmbeddingProvider implements EmbeddingProvider {
  private readonly dim: number;
  constructor(dimension = 384) {
    this.dim = dimension;
  }
  dimension(): number {
    return this.dim;
  }
  async embed(text: string): Promise<number[]> {
    const vec = new Array(this.dim).fill(0);
    const tokens = text.toLowerCase().split(/\s+/);
    for (let i = 0; i < tokens.length; i++) {
      const h = hashString(tokens[i]);
      for (let j = 0; j < this.dim; j++) {
        vec[j] += Math.sin((h + i * 7 + j * 13) / this.dim) * 0.5;
      }
    }
    // L2 normalize
    let norm = 0;
    for (let j = 0; j < this.dim; j++) norm += vec[j] * vec[j];
    norm = Math.sqrt(norm) || 1;
    for (let j = 0; j < this.dim; j++) vec[j] /= norm;
    return vec;
  }
}

function hashString(s: string): number {
  let h = 0;
  for (let i = 0; i < s.length; i++) {
    h = ((h << 5) - h + s.charCodeAt(i)) | 0;
  }
  return h;
}

function cosineSimilarity(a: number[], b: number[]): number {
  let dot = 0, na = 0, nb = 0;
  for (let i = 0; i < a.length; i++) {
    dot += a[i] * b[i];
    na += a[i] * a[i];
    nb += b[i] * b[i];
  }
  const denom = Math.sqrt(na) * Math.sqrt(nb) || 1;
  return dot / denom;
}

// ---------------------------------------------------------------------------
// Knowledge base (RAG) - spec section 3.5
// Dual-mode: PostgreSQL when a Database is provided, in-memory Maps otherwise.
// Phase 4: tenant isolation via accountId, document CRUD, access control.
// ---------------------------------------------------------------------------

export interface KnowledgeOptions {
  embedding?: EmbeddingProvider;
  database?: Database;
}

export class KnowledgeBase {
  private documents = new Map<string, Document>();
  private chunks = new Map<string, Chunk[]>();
  private provider: EmbeddingProvider;
  private readonly database: Database | undefined;

  constructor(options: KnowledgeOptions = {}) {
    this.provider = options.embedding ?? new LocalEmbeddingProvider();
    this.database = options.database;
  }

  private get useDb(): boolean {
    return this.database !== undefined;
  }

  // ------------------------------------------------------------------
  // PostgreSQL persistence helpers
  // ------------------------------------------------------------------

  private async dbIngestDocument(doc: Document): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO knowledge_documents (id, user_id, account_id, source, title, content_type,
               effective_date, access_scope, version, owner, created_at, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
      [
        doc.id, doc.userId, doc.accountId ?? null, doc.source, doc.title ?? null,
        doc.contentType, doc.effectiveDate ?? null, doc.accessScope, doc.version,
        doc.owner ?? null, doc.createdAt, doc.updatedAt ?? doc.createdAt,
      ],
    );
  }

  private async dbUpdateDocument(doc: Document): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `UPDATE knowledge_documents SET user_id=$2, account_id=$3, source=$4, title=$5,
               content_type=$6, effective_date=$7, access_scope=$8, version=$9,
               owner=$10, updated_at=$11
       WHERE id = $1`,
      [
        doc.id, doc.userId, doc.accountId ?? null, doc.source, doc.title ?? null,
        doc.contentType, doc.effectiveDate ?? null, doc.accessScope, doc.version,
        doc.owner ?? null, doc.updatedAt ?? doc.createdAt,
      ],
    );
  }

  private async dbDeleteDocument(id: string): Promise<void> {
    if (!this.database) return;
    await this.database.query("DELETE FROM knowledge_chunks WHERE document_id = $1", [id]);
    await this.database.query("DELETE FROM knowledge_documents WHERE id = $1", [id]);
  }

  private async dbGetDocument(id: string): Promise<Document | null> {
    if (!this.database) return null;
    const rows = await this.database.query<Document & {
      user_id: string; account_id?: string; content_type: string;
      effective_date?: string; access_scope: string; created_at: string;
      updated_at?: string;
    }>(
      `SELECT id, user_id AS "userId", account_id AS "accountId", source, title,
               content_type AS "contentType", effective_date AS "effectiveDate",
               access_scope AS "accessScope", version, owner, created_at AS "createdAt",
               updated_at AS "updatedAt"
       FROM knowledge_documents WHERE id = $1`,
      [id],
    );
    if (rows.length === 0) return null;
    return rows[0] as unknown as Document;
  }

  private async dbListDocuments(userId: UserId, accountId?: AccountId): Promise<Document[]> {
    if (!this.database) return [];
    let sql = `SELECT id, user_id AS "userId", account_id AS "accountId", source, title,
                     content_type AS "contentType", effective_date AS "effectiveDate",
                     access_scope AS "accessScope", version, owner, created_at AS "createdAt",
                     updated_at AS "updatedAt"
               FROM knowledge_documents WHERE user_id = $1`;
    const params: unknown[] = [userId];
    if (accountId) {
      sql += ` AND account_id = $2`;
      params.push(accountId);
    }
    sql += ` ORDER BY created_at DESC`;
    const rows = await this.database.query<Document & {
      user_id: string; account_id?: string; content_type: string;
      effective_date?: string; access_scope: string; created_at: string;
      updated_at?: string;
    }>(sql, params);
    return rows.map((r) => r as unknown as Document);
  }

  private async dbStoreChunks(documentId: string, chunks: Chunk[]): Promise<void> {
    if (!this.database) return;
    for (const chunk of chunks) {
      await this.database.query(
        `INSERT INTO knowledge_chunks (id, document_id, account_id, heading, text,
                 source_link, embedding, metadata)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
        [
          chunk.id, documentId, chunk.accountId ?? null, chunk.heading ?? null,
          chunk.text, chunk.sourceLink ?? null,
          chunk.embedding ? JSON.stringify(chunk.embedding) : null,
          chunk.metadata ? JSON.stringify(chunk.metadata) : "{}",
        ],
      );
    }
  }

  private async dbLoadChunks(documentId: string): Promise<Chunk[]> {
    if (!this.database) return [];
    type ChunkRow = {
      id: string;
      documentId: string;
      accountId?: string;
      heading: string | null;
      text: string;
      sourceLink?: string;
      embedding: string | null;
      metadata: unknown;
    };
    const rows = await this.database.query<ChunkRow>(
      `SELECT id, document_id AS "documentId", account_id AS "accountId", heading, text,
               source_link AS "sourceLink", embedding, metadata
       FROM knowledge_chunks WHERE document_id = $1`,
      [documentId],
    );
    return rows.map((r) => ({
      id: r.id,
      documentId: r.documentId,
      accountId: r.accountId as AccountId | undefined,
      heading: r.heading ?? undefined,
      text: r.text,
      sourceLink: r.sourceLink ?? undefined,
      embedding: r.embedding ? (JSON.parse(r.embedding) as number[]) : undefined,
      metadata: r.metadata ? (typeof r.metadata === "string" ? JSON.parse(r.metadata) : r.metadata) : {},
    }));
  }

  // ------------------------------------------------------------------
  // Ingest a document: chunk it, embed each chunk, store for retrieval.
  // ------------------------------------------------------------------

  async ingest(request: IngestRequest): Promise<Document> {
    const now = new Date().toISOString();
    const document: Document = {
      id: crypto.randomUUID(),
      userId: request.userId,
      accountId: request.accountId,
      source: request.source,
      title: request.title,
      contentType: request.contentType,
      effectiveDate: now,
      accessScope: "private",
      version: "1",
      createdAt: now,
      updatedAt: now,
    };

    if (this.useDb) {
      await this.dbIngestDocument(document);
    } else {
      this.documents.set(document.id, document);
    }

    const chunks = this.chunkText(request.content, document.id, request.accountId as AccountId | undefined);
    const stored: Chunk[] = [];
    for (const chunk of chunks) {
      const embedding = await this.provider.embed(chunk.text);
      stored.push({
        ...chunk,
        id: crypto.randomUUID(),
        documentId: document.id,
        embedding,
      });
    }

    if (this.useDb) {
      await this.dbStoreChunks(document.id, stored);
    } else {
      this.chunks.set(document.id, stored);
    }
    return document;
  }

  private chunkText(text: string, documentId: string, accountId?: AccountId): Omit<Chunk, "id" | "documentId" | "embedding">[] {
    const chunks: Omit<Chunk, "id" | "documentId" | "embedding">[] = [];
    const sentences = text.split(/[.!?]+/).filter((s) => s.trim().length > 0);
    let current = "";
    let heading: string | undefined;
    for (const sentence of sentences) {
      const trimmed = sentence.trim();
      if (!trimmed) continue;
      // Capture the first short non-terminal line as a heading, but never drop content.
      if (!heading && trimmed.length < 60 && !trimmed.endsWith(".")) heading = trimmed;
      if ((current + " " + trimmed).length > 500) {
        if (current) chunks.push({ heading, text: current.trim(), sourceLink: undefined, metadata: {}, accountId });
        current = trimmed;
        heading = undefined;
      } else {
        current = current ? current + " " + trimmed : trimmed;
      }
    }
    if (current.trim()) chunks.push({ heading, text: current.trim(), sourceLink: undefined, metadata: {}, accountId });
    return chunks;
  }

  // ------------------------------------------------------------------
  // Semantic retrieval (spec section 3.5: preserve source links, versions, citations).
  // Tenant isolation: only return chunks from documents the user/account can access.
  // ------------------------------------------------------------------

  async retrieve(request: RetrieveRequest): Promise<RetrievalResult[]> {
    const queryEmbedding = await this.provider.embed(request.query);
    const candidates: RetrievalResult[] = [];

    if (this.useDb) {
      // Load all documents matching user/account, then their chunks.
      const docs = await this.dbListDocuments(request.userId as UserId, request.accountId as AccountId | undefined);
      const docMap = new Map<string, Document>();
      for (const doc of docs) docMap.set(doc.id, doc);

      for (const doc of docs) {
        const dbChunks = await this.dbLoadChunks(doc.id);
        for (const chunk of dbChunks) {
          if (!chunk.embedding) continue;
          if (request.accessScope && doc.accessScope !== request.accessScope) continue;
          const score = cosineSimilarity(queryEmbedding, chunk.embedding);
          candidates.push({
            chunkId: chunk.id,
            documentId: doc.id,
            title: doc.title,
            heading: chunk.heading,
            text: chunk.text,
            sourceLink: chunk.sourceLink ?? doc.source,
            score,
            metadata: { version: doc.version, effectiveDate: doc.effectiveDate, owner: doc.owner, ...(chunk.metadata as Record<string, unknown>) },
          });
        }
      }
    } else {
      for (const [documentId, docChunks] of this.chunks) {
        const doc = this.documents.get(documentId);
        if (!doc) continue;
        // Tenant isolation: user must own the document (or match accountId).
        if (doc.userId !== request.userId) continue;
        if (request.accountId && doc.accountId && doc.accountId !== request.accountId) continue;
        if (request.accessScope && doc.accessScope !== request.accessScope) continue;
        for (const chunk of docChunks) {
          if (!chunk.embedding) continue;
          const score = cosineSimilarity(queryEmbedding, chunk.embedding);
          candidates.push({
            chunkId: chunk.id,
            documentId,
            title: doc.title,
            heading: chunk.heading,
            text: chunk.text,
            sourceLink: chunk.sourceLink ?? doc.source,
            score,
            metadata: { version: doc.version, effectiveDate: doc.effectiveDate, owner: doc.owner, ...(chunk.metadata as Record<string, unknown>) },
          });
        }
      }
    }

    candidates.sort((a, b) => b.score - a.score);
    return candidates.slice(0, request.limit);
  }

  // ------------------------------------------------------------------
  // Document CRUD
  // ------------------------------------------------------------------

  listDocuments(userId: UserId, accountId?: AccountId): Document[] {
    if (this.useDb) {
      // Synchronous wrapper not possible for DB; return in-memory copy if any.
      // Callers should use listDocumentsAsync for DB mode.
      return [];
    }
    return Array.from(this.documents.values()).filter((d) => {
      if (d.userId !== userId) return false;
      if (accountId) {
        // When filtering by account, only return docs with that exact accountId.
        if (d.accountId !== accountId) return false;
      }
      return true;
    });
  }

  /** Asynchronously list documents (works in both in-memory and DB modes). */
  async listDocumentsAsync(userId: UserId, accountId?: AccountId): Promise<Document[]> {
    if (this.useDb) {
      return this.dbListDocuments(userId, accountId);
    }
    return Promise.resolve(this.listDocuments(userId, accountId));
  }

  getDocument(id: string): Document | undefined {
    return this.documents.get(id);
  }

  /** Asynchronously get a document (works in both in-memory and DB modes). */
  async getDocumentAsync(id: string): Promise<Document | undefined> {
    if (this.useDb) {
      const doc = await this.dbGetDocument(id);
      return doc ?? undefined;
    }
    return this.getDocument(id);
  }

  /** Update a document's metadata. Tenant isolation enforced. */
  async updateDocument(id: string, updates: Partial<Pick<Document, "title" | "accessScope" | "version" | "owner" | "contentType">>, userId: UserId, accountId?: AccountId): Promise<Document | null> {
    let doc: Document | undefined;
    if (this.useDb) {
      const existing = await this.dbGetDocument(id);
      if (!existing) return null;
      if (existing.userId !== userId) return null;
      if (accountId && existing.accountId && existing.accountId !== accountId) return null;
      doc = { ...existing, ...updates, updatedAt: new Date().toISOString() };
      await this.dbUpdateDocument(doc);
    } else {
      const existing = this.documents.get(id);
      if (!existing) return null;
      if (existing.userId !== userId) return null;
      if (accountId && existing.accountId && existing.accountId !== accountId) return null;
      doc = { ...existing, ...updates, updatedAt: new Date().toISOString() };
      this.documents.set(id, doc);
    }
    return doc ?? null;
  }

  /** Delete a document and all its chunks. Tenant isolation enforced. */
  async deleteDocument(id: string, userId: UserId, accountId?: AccountId): Promise<boolean> {
    if (this.useDb) {
      const existing = await this.dbGetDocument(id);
      if (!existing) return false;
      if (existing.userId !== userId) return false;
      if (accountId && existing.accountId && existing.accountId !== accountId) return false;
      await this.dbDeleteDocument(id);
      return true;
    } else {
      const existing = this.documents.get(id);
      if (!existing) return false;
      if (existing.userId !== userId) return false;
      if (accountId && existing.accountId && existing.accountId !== accountId) return false;
      this.documents.delete(id);
      this.chunks.delete(id);
      return true;
    }
  }
}

export const defaultKnowledge = new KnowledgeBase(
  process.env.DATABASE_URL || process.env.MARK_PG_HOST ? { database: defaultDatabase } : {},
);
