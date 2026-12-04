import { z } from "zod";
import type { UserId, MemoryId, MemoryCategory } from "../../schemas/src/index.ts";

// ---------------------------------------------------------------------------
// RAG document / chunk contracts (spec sections 3.5, 4.4)
// ---------------------------------------------------------------------------

export const DocumentSchema = z.object({
  id: z.string().uuid(),
  userId: z.string().uuid(),
  source: z.string(),           // URL, file path, or integration reference
  title: z.string().optional(),
  contentType: z.string(),      // pdf, text, html, markdown, spreadsheet
  effectiveDate: z.string().datetime().optional(),
  accessScope: z.string().default("private"),
  version: z.string().default("1"),
  owner: z.string().optional(),
  createdAt: z.string().datetime(),
});
export type Document = z.infer<typeof DocumentSchema>;

export const ChunkSchema = z.object({
  id: z.string().uuid(),
  documentId: z.string().uuid(),
  heading: z.string().optional(),
  text: z.string(),
  sourceLink: z.string().optional(),
  embedding: z.array(z.number()).optional(), // pgvector
  metadata: z.any().default({}),
});
export type Chunk = z.infer<typeof ChunkSchema>;

export const IngestRequestSchema = z.object({
  userId: z.string().uuid(),
  source: z.string(),
  title: z.string().optional(),
  content: z.string(),
  contentType: z.string().default("text"),
});
export type IngestRequest = z.infer<typeof IngestRequestSchema>;

export const RetrieveRequestSchema = z.object({
  userId: z.string().uuid(),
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
  metadata: z.any().default({}),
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
// ---------------------------------------------------------------------------

export interface KnowledgeOptions {
  embedding?: EmbeddingProvider;
}

export class KnowledgeBase {
  private documents = new Map<string, Document>();
  private chunks = new Map<string, Chunk[]>();
  private provider: EmbeddingProvider;

  constructor(options: KnowledgeOptions = {}) {
    this.provider = options.embedding ?? new LocalEmbeddingProvider();
  }

  // Ingest a document: chunk it, embed each chunk, store for retrieval.
  async ingest(request: IngestRequest): Promise<Document> {
    const now = new Date().toISOString();
    const document: Document = {
      id: crypto.randomUUID(),
      userId: request.userId,
      source: request.source,
      title: request.title,
      contentType: request.contentType,
      effectiveDate: now,
      accessScope: "private",
      version: "1",
      createdAt: now,
    };
    this.documents.set(document.id, document);

    const chunks = this.chunkText(request.content, document.id);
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
    this.chunks.set(document.id, stored);
    return document;
  }

  private chunkText(text: string, documentId: string): Omit<Chunk, "id" | "documentId" | "embedding">[] {
    const chunks: Omit<Chunk, "id" | "documentId" | "embedding">[] = [];
    const sentences = text.split(/[.!?]+/).filter((s) => s.trim().length > 0);
    let current = "";
    let heading: string | undefined;
    for (const sentence of sentences) {
      const trimmed = sentence.trim();
      if (!trimmed) continue;
      // Heuristic: detect headings (short lines ending without period)
      if (trimmed.length < 60 && !trimmed.endsWith(".") && !current) {
        heading = trimmed;
        continue;
      }
      if ((current + " " + trimmed).length > 500) {
        if (current) chunks.push({ heading, text: current.trim(), sourceLink: undefined, metadata: {} });
        current = trimmed;
        heading = undefined;
      } else {
        current = current ? current + " " + trimmed : trimmed;
      }
    }
    if (current.trim()) chunks.push({ heading, text: current.trim(), sourceLink: undefined, metadata: {} });
    return chunks;
  }

  // Semantic retrieval (spec section 3.5: preserve source links, versions, citations).
  async retrieve(request: RetrieveRequest): Promise<RetrievalResult[]> {
    const queryEmbedding = await this.provider.embed(request.query);
    const candidates: RetrievalResult[] = [];
    for (const [documentId, chunks] of this.chunks) {
      const doc = this.documents.get(documentId);
      if (!doc) continue;
      if (request.accessScope && doc.accessScope !== request.accessScope) continue;
      for (const chunk of chunks) {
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
          metadata: { version: doc.version, effectiveDate: doc.effectiveDate, owner: doc.owner, ...chunk.metadata },
        });
      }
    }
    candidates.sort((a, b) => b.score - a.score);
    return candidates.slice(0, request.limit);
  }

  listDocuments(userId: UserId): Document[] {
    return Array.from(this.documents.values()).filter((d) => d.userId === userId);
  }

  getDocument(id: string): Document | undefined {
    return this.documents.get(id);
  }
}

export const defaultKnowledge = new KnowledgeBase();
