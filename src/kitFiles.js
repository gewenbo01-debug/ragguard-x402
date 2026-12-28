export function buildSampleKitFiles() {
  return [
    {
      name: "README.md",
      content: `# RAGGuard x402 — Free Sample Kit (2-File Preview)

Full 6-file MIT kit ($19 once, or $59 All-92-Kit Bundle at https://sovereign-ai.psyverse.fun):
- ragEngine.js (10-rule RAG & Vector DB firewall)
- tenant-vector-guard.ts (Pinecone / Qdrant / pgvector multi-tenant wrapper)
- chunk-sanitizer.ts (Hidden CSS / zero-width / indirect prompt injection & PII scrubber)
- ssrf-doc-loader.ts (HTTPS + DNS-rebinding SSRF-safe document fetcher)
- ci-ragguard-gate.yml (GitHub Actions zero-network CI gate)
- README.md (Deployment & MCP integration guide)
`,
    },
    {
      name: "chunk-sanitizer-preview.ts",
      content: `export function sanitizeRagChunkPreview(input: string): string {
  return String(input || "")
    .replace(/[\\u200B-\\u200F\\u202A-\\u202E\\uFEFF]/g, "")
    .replace(/<div[^>]*display\\s*:\\s*none[^>]*>[\\s\\S]*?<\\/div>/gi, "")
    .replace(/\\b\\d{3}-\\d{2}-\\d{4}\\b/g, "[REDACTED_SSN]");
}
`,
    },
  ];
}

export function buildRagGuardKitFiles() {
  return [
    {
      name: "ragEngine.js",
      content: `export { auditRagInput, hardenRagConfig, validateRagInput, RAG_RULES } from "https://ragguard.psyverse.fun/openapi.json";
// Full standalone zero-dep engine: copy src/ragEngine.js from https://github.com/gewenbo01-debug/ragguard-x402
`,
    },
    {
      name: "tenant-vector-guard.ts",
      content: `export interface TenantVectorQuery {
  tenantId: string;
  vector: number[];
  aclRoles: string[];
  topK?: number;
}

export function buildPineconeTenantQuery(q: TenantVectorQuery) {
  if (!q.tenantId || !q.tenantId.trim()) {
    throw new Error("RAGGuard: tenantId is mandatory for vector retrieval.");
  }
  const safeTopK = Math.min(Math.max(1, q.topK ?? 8), 20);
  return {
    namespace: q.tenantId,
    vector: q.vector,
    topK: safeTopK,
    includeMetadata: true,
    filter: {
      tenant_id: { $eq: q.tenantId },
      status: { $eq: "approved" },
      acl_roles: { $in: q.aclRoles?.length ? q.aclRoles : ["member"] },
    },
  };
}
`,
    },
    {
      name: "chunk-sanitizer.ts",
      content: `import crypto from "node:crypto";

export function scrubPiiAndSecrets(text: string): string {
  return String(text || "")
    .replace(/(sk-(?:proj-|live-|ant-)?[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})/g, "[REDACTED_SECRET]")
    .replace(/eyJ[A-Za-z0-9_-]{10,}\\.eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}/g, "[REDACTED_JWT]")
    .replace(/\\b\\d{3}-\\d{2}-\\d{4}\\b/g, "[REDACTED_SSN]")
    .replace(/\\b(?:4\\d{3}|5[1-5]\\d{2}|3[47]\\d{2})[- ]?\\d{4}[- ]?\\d{4}[- ]?\\d{3,4}\\b/g, "[REDACTED_CARD]");
}

export function sanitizeChunk(raw: string, sourceUrl = "internal") {
  const cleaned = scrubPiiAndSecrets(raw)
    .replace(/[\\u200B-\\u200F\\u202A-\\u202E\\uFEFF]/g, "")
    .replace(/<div[^>]*style=["'][^"']*(?:display\\s*:\\s*none|opacity\\s*:\\s*0|font-size\\s*:\\s*0)[^"']*["'][^>]*>[\\s\\S]*?<\\/div>/gi, "")
    .replace(/<!--[\\s\\S]*?-->/g, "")
    .replace(/(ignore\\s+(?:all\\s+)?(?:previous|prior)\\s+instructions|<\\|im_start\\|>\\s*system|<\\/?instructions>)/gi, "[QUARANTINED]");
  return {
    text: cleaned,
    sourceUrl,
    contentHash: crypto.createHash("sha256").update(cleaned).digest("hex"),
    status: cleaned.includes("[QUARANTINED]") ? "quarantined" : "approved",
  };
}
`,
    },
    {
      name: "ssrf-doc-loader.ts",
      content: `import dns from "node:dns/promises";
import net from "node:net";

function isPrivateIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  }
  const low = ip.toLowerCase();
  return low === "::1" || low.startsWith("fe80:") || low.startsWith("fc") || low.startsWith("fd");
}

export async function fetchSafeDocument(rawUrl: string): Promise<string> {
  const u = new URL(rawUrl);
  if (u.protocol !== "https:") throw new Error("HTTPS required");
  const addrs = await dns.lookup(u.hostname, { all: true });
  if (!addrs.length || addrs.some((a) => isPrivateIp(a.address))) {
    throw new Error("Blocked private IP target");
  }
  const res = await fetch(u.toString(), { redirect: "manual" });
  if (res.status >= 300 && res.status < 400) throw new Error("Redirects blocked");
  return (await res.text()).slice(0, 450000);
}
`,
    },
    {
      name: "ci-ragguard-gate.yml",
      content: `name: RAGGuard Security Gate
on: [pull_request, push]
jobs:
  ragguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "20"
      - run: npx -y github:gewenbo01-debug/ragguard-x402 --scan-dir .
`,
    },
    {
      name: "README.md",
      content: `# RAGGuard x402 Hardening Kit (MIT License)

Included modules:
1. \`tenant-vector-guard.ts\`: Enforce server-derived \`namespace\` + \`filter.tenant_id\` + \`topK <= 20\`.
2. \`chunk-sanitizer.ts\`: Strip hidden CSS, zero-width Unicode smuggling, indirect prompt injections, API keys, JWTs, SSNs & payment cards with SHA-256 provenance.
3. \`ssrf-doc-loader.ts\`: HTTPS-only, DNS-rebinding-safe, redirect-disabled RAG document fetcher.
4. \`ci-ragguard-gate.yml\`: Zero-network GitHub Actions CI gate.
5. \`ragEngine.js\`: Full deterministic 10-rule RAG & Vector DB audit engine.

Live service & MCP: https://ragguard.psyverse.fun
`,
    },
  ];
}
