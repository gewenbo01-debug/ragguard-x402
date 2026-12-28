import { CANONICAL_URL, PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import {
  auditLiveRagUrl,
  auditRagInput,
  getSampleHardenPlan,
  getSampleRagAudit,
  hardenRagConfig,
  validateRagInput,
} from "./ragEngine.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "audit_rag_pipeline",
    description:
      "Deterministic pre-deploy RAG & Vector DB firewall: catches missing Pinecone/Qdrant/pgvector/Chroma tenant isolation, unsafe filter interpolation, SSRF document loaders, unbounded topK & missing provenance metadata.",
    annotations: {
      title: "RAG & Vector DB Pipeline Firewall",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        content: { type: "string", maxLength: 524288, description: "Raw TypeScript/Python/SQL RAG retrieval or ingestion code" },
        filename: { type: "string", description: "Filename (e.g. retriever.ts, ingest_pgvector.py)" },
        sample: { type: "boolean", description: "Return calibrated Pinecone cross-tenant isolation sample audit" },
      },
    },
  },
  {
    name: "audit_rag_chunks",
    description:
      "Scan ingested Markdown, HTML, JSON chunks or a public https:// document URL for indirect prompt injection, hidden CSS/zero-width Unicode smuggling, API keys, JWTs, SSNs & payment cards before embedding.",
    annotations: {
      title: "RAG Chunk & Ingestion Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        content: { type: "string", maxLength: 524288, description: "Raw document chunk or HTML/Markdown content" },
        url: { type: "string", format: "uri", description: "Optional public https:// URL to fetch safely and audit" },
        filename: { type: "string", description: "Filename (e.g. support_ticket.html, dump.md)" },
        sample: { type: "boolean", description: "Return calibrated indirect prompt injection sample audit" },
      },
    },
  },
  {
    name: "harden_rag_pipeline",
    description:
      "Audit RAG pipeline code or ingested chunks and emit a hardened artifact adding tenant namespace/filter isolation, topK caps, provenance metadata, and scrubbed/quarantined chunks.",
    annotations: {
      title: "RAG Auto-Hardener & Chunk Scrubber",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        content: { type: "string", maxLength: 524288, description: "Raw RAG pipeline code or document chunk text" },
        filename: { type: "string", description: "Filename (default retriever.ts)" },
        sample: { type: "boolean", description: "Return calibrated Pinecone auto-hardening plan sample" },
      },
    },
  },
  {
    name: "get_ragguard_health",
    description: "Check RAGGuard x402 service health, Base USDC treasury address, and deterministic rule engine status.",
    annotations: {
      title: "RAGGuard Service Health",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
];

export const MCP_TOOLS = TOOL_LIST;

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

async function runWithOptionalX402({ headers, baseUrl, pathname, amountAtomic, description, runner }) {
  const paymentPayload = extractPaymentHeader(headers);
  if (paymentPayload) {
    const resourceUrl = `${baseUrl}${pathname}`;
    const settled = await verifyAndSettleX402({ paymentPayload, amountAtomic, resourceUrl, description });
    if (!settled.ok) {
      return {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(buildPaymentRequiredBody({ amountAtomic, resourceUrl, description })) }],
      };
    }
  }
  const out = await runner();
  return { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] };
}

export async function handleMcpRequest(rpc, { baseUrl = CANONICAL_URL, headers = {} } = {}) {
  if (!rpc || typeof rpc !== "object") return jsonRpcError(null, -32600, "Invalid JSON-RPC request");
  const { id, method, params } = rpc;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }

  if (method === "initialize") {
    return jsonRpcResult(id, {
      protocolVersion: "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: { name: SERVICE_ID, title: SERVICE_NAME, version: SERVICE_VERSION },
    });
  }

  if (method === "ping") {
    return jsonRpcResult(id, {});
  }

  if (method === "tools/list") {
    return jsonRpcResult(id, { tools: TOOL_LIST });
  }

  if (method === "tools/call") {
    const name = params?.name;
    const args = params?.arguments || {};

    if (name === "get_ragguard_health") {
      return jsonRpcResult(id, {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                ok: true,
                service: SERVICE_ID,
                version: SERVICE_VERSION,
                canonicalUrl: CANONICAL_URL,
                tools: TOOL_LIST.length,
                runtime: "pure-node-zero-dep",
                pricingUsd: PRICING,
              },
              null,
              2
            ),
          },
        ],
      });
    }

    if (name === "audit_rag_pipeline") {
      const err = validateRagInput(args);
      if (err) return jsonRpcError(id, -32602, err);
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/rag/audit-pipeline",
        amountAtomic: PRICING.auditPipelineAtomic,
        description: "RAG & Vector DB pipeline tenant-isolation security audit ($0.002 Base USDC)",
        runner: async () =>
          args.sample || !args.content
            ? getSampleRagAudit("rag_pinecone_cross_tenant")
            : auditRagInput({ content: args.content, filename: args.filename || "retriever.ts", kind: "pipeline" }),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "audit_rag_chunks") {
      const err = validateRagInput(args);
      if (err) return jsonRpcError(id, -32602, err);
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/rag/audit-chunks",
        amountAtomic: PRICING.auditChunksAtomic,
        description: "RAG chunk indirect prompt injection & PII audit ($0.002 Base USDC)",
        runner: async () => {
          if (args.url) return auditLiveRagUrl(args.url);
          return args.sample || !args.content
            ? getSampleRagAudit("rag_chunk_indirect_injection")
            : auditRagInput({ content: args.content, filename: args.filename || "chunk.html", kind: "chunks" });
        },
      });
      return jsonRpcResult(id, res);
    }

    if (name === "harden_rag_pipeline") {
      const err = validateRagInput(args);
      if (err) return jsonRpcError(id, -32602, err);
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/rag/harden",
        amountAtomic: PRICING.hardenAtomic,
        description: "Deterministic RAG pipeline & chunk auto-hardening plan ($0.003 Base USDC)",
        runner: async () =>
          args.sample || !args.content
            ? getSampleHardenPlan("rag_pinecone_cross_tenant")
            : hardenRagConfig({ content: args.content, filename: args.filename || "retriever.ts" }),
      });
      return jsonRpcResult(id, res);
    }

    return jsonRpcError(id, -32601, `Unknown tool: ${name}`);
  }

  return jsonRpcError(id, -32601, `Method not found: ${method}`);
}
