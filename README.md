# RAGGuard x402

[![RAGGuard x402](https://ragguard.psyverse.fun/badge.svg?scenario=rag_pinecone_cross_tenant)](https://ragguard.psyverse.fun/report?scenario=rag_pinecone_cross_tenant)
[![Glama MCP Connector](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/ragguard-x402/badge.svg)](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/ragguard-x402)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-gewenbo01-debug-ragguard-x402-98e7dd9b/badge.svg)](https://www.tensorblock.co/mcp/servers/github-gewenbo01-debug-ragguard-x402-98e7dd9b)


Deterministic sub-5ms **RAG, Vector DB & Knowledge-Base Ingestion Security Firewall** via **x402 ($0.002–$0.003 Base USDC)**, **Streamable HTTP MCP**, and **zero-network CLI**.

## What It Catches (10 Deterministic Rules)

- **Cross-Tenant Vector Data Leaks (`RAG-03`)**: Pinecone `.query`/`.upsert` missing `namespace` or `filter.tenant_id`, Qdrant missing `query_filter`, pgvector `<=>` queries missing `WHERE tenant_id = $1`, Chroma missing `where`.
- **Indirect Prompt Injection (`RAG-01`) & Hidden Smuggling (`RAG-02`)**: Role spoofing, `ignore previous instructions`, `<|im_start|>system`, hidden `display:none`/`opacity:0` DOM blocks, HTML directive comments, and zero-width Unicode smuggling inside ingested chunks.
- **Pre-Embedding Secrets & PII (`RAG-04` / `RAG-05`)**: OpenAI/Anthropic/AWS/GitHub keys, JWTs, DB passwords, SSNs, and payment card numbers before they are permanently embedded into vector space.
- **SSRF Document Loaders (`RAG-06`), `top_k` Flooding (`RAG-07`), Missing Provenance/ACL (`RAG-08`), Unsafe Filter Interpolation (`RAG-09`) & Unquarantined Sync (`RAG-10`)**.

## Links

- **Live Web & Docs:** [https://ragguard.psyverse.fun](https://ragguard.psyverse.fun)
- **Remote MCP (Streamable HTTP):** `https://ragguard.psyverse.fun/mcp`
- **x402 Discovery:** [https://ragguard.psyverse.fun/.well-known/x402.json](https://ragguard.psyverse.fun/.well-known/x402.json)
- **OpenAPI 3.1:** [https://ragguard.psyverse.fun/openapi.json](https://ragguard.psyverse.fun/openapi.json)
- **All-92-Kit Hub ($59):** [https://sovereign-ai.psyverse.fun](https://sovereign-ai.psyverse.fun)

## Quick Start (Zero-Network CLI & Local MCP)

```bash
npx -y github:gewenbo01-debug/ragguard-x402 --audit --sample
npx -y github:gewenbo01-debug/ragguard-x402 --scan-dir .
npx -y github:gewenbo01-debug/ragguard-x402 --stdio
```

## Paid x402 Endpoints (Base Mainnet USDC)

- `POST /api/rag/audit-pipeline` — `$0.002`
- `POST /api/rag/audit-chunks` — `$0.002`
- `POST /api/rag/harden` — `$0.003`
- `GET /api/rag/fixtures` — `$0.002`

## License & Treasury

MIT License · Sovereign Treasury: `0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C` (`gewenbo.eth`) · [Payment Portal](https://psyverse.fun/payment)
