-- Phase 4: Knowledge / RAG tables (v002)
-- Document storage, chunk storage with embeddings, tenant isolation via account_id.

-- ======================================================================
-- Knowledge documents
-- ======================================================================
CREATE TABLE IF NOT EXISTS knowledge_documents (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  account_id UUID REFERENCES accounts(id) ON DELETE CASCADE,
  source TEXT NOT NULL,
  title TEXT,
  content_type TEXT NOT NULL DEFAULT 'text',
  effective_date TIMESTAMPTZ,
  access_scope TEXT NOT NULL DEFAULT 'private',
  version TEXT NOT NULL DEFAULT '1',
  owner TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_knowledge_documents_user_id ON knowledge_documents(user_id);
CREATE INDEX IF NOT EXISTS idx_knowledge_documents_account_id ON knowledge_documents(account_id);
CREATE INDEX IF NOT EXISTS idx_knowledge_documents_access_scope ON knowledge_documents(access_scope);

-- ======================================================================
-- Knowledge chunks (with embeddings for pgvector similarity search)
-- ======================================================================
CREATE TABLE IF NOT EXISTS knowledge_chunks (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  document_id UUID NOT NULL REFERENCES knowledge_documents(id) ON DELETE CASCADE,
  account_id UUID REFERENCES accounts(id) ON DELETE CASCADE,
  heading TEXT,
  text TEXT NOT NULL,
  source_link TEXT,
  embedding JSONB, -- pgvector-compatible embedding stored as JSONB
  metadata JSONB NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_knowledge_chunks_document_id ON knowledge_chunks(document_id);
CREATE INDEX IF NOT EXISTS idx_knowledge_chunks_account_id ON knowledge_chunks(account_id);

-- ======================================================================
-- Record migration
-- ======================================================================
INSERT INTO schema_migrations (version, name)
VALUES (2, 'knowledge_rag_tables')
ON CONFLICT (version) DO NOTHING;
