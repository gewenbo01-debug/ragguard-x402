export const PORT = Number(process.env.PORT || 3000);
export const SERVICE_ID = "io.github.gewenbo01-debug/ragguard-x402";
export const SERVICE_NAME = "RAGGuard x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://ragguard.psyverse.fun";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/ragguard-x402";
export const GLAMA_CONNECTOR_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/ragguard-x402";
export const GLAMA_BADGE_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/ragguard-x402/badge.svg";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payai.network";

export const LICENSE_SIGNING_SECRET =
  process.env.LICENSE_SIGNING_SECRET || "ragguard-x402-v1-hmac-signing-key-gewenbo";

export const PRICING = {
  auditPipelineUsd: 0.002,
  auditPipelineAtomic: "2000",
  auditChunksUsd: 0.002,
  auditChunksAtomic: "2000",
  hardenUsd: 0.003,
  hardenAtomic: "3000",
  fixturesUsd: 0.002,
  fixturesAtomic: "2000",
  kitUsd: 19,
};

export const EVM_PAYMENT_CHAINS = {
  base: {
    id: "base",
    chainId: 8453,
    name: "Base Mainnet",
    rpc: process.env.BASE_RPC_URL || "https://base-rpc.publicnode.com",
    tokens: { USDC: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
    decimals: 6,
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    id: "arbitrum",
    chainId: 42161,
    name: "Arbitrum One",
    rpc: process.env.ARBITRUM_RPC_URL || "https://arbitrum-one-rpc.publicnode.com",
    tokens: {
      USDC: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
      USDT: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
    },
    decimals: 6,
    explorer: "https://arbiscan.io/tx/",
  },
  polygon: {
    id: "polygon",
    chainId: 137,
    name: "Polygon PoS",
    rpc: process.env.POLYGON_RPC_URL || "https://polygon-bor-rpc.publicnode.com",
    tokens: {
      USDC: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
      USDT: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
    },
    decimals: 6,
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    id: "ethereum",
    chainId: 1,
    name: "Ethereum Mainnet",
    rpc: process.env.ETH_RPC_URL || "https://ethereum-rpc.publicnode.com",
    tokens: {
      USDC: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      USDT: "0xdAC17F958D2ee523a2206206994597C13D831ec7",
    },
    decimals: 6,
    explorer: "https://etherscan.io/tx/",
  },
  optimism: {
    id: "optimism",
    chainId: 10,
    name: "Optimism",
    rpc: process.env.OPTIMISM_RPC_URL || "https://mainnet.optimism.io",
    tokens: {
      USDC: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
      USDT: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58",
    },
    decimals: 6,
    explorer: "https://optimistic.etherscan.io/tx/",
  },
};

export const SAMPLE_SCENARIOS = [
  { mode: "pipeline", scenario: "rag_pinecone_cross_tenant", label: "Pinecone Query Missing Tenant Namespace + Filter Injection (BLOCK)" },
  { mode: "pipeline", scenario: "rag_pgvector_ssrf_loader", label: "pgvector Missing WHERE tenant_id + WebBaseLoader SSRF (BLOCK)" },
  { mode: "chunks", scenario: "rag_chunk_indirect_injection", label: "HTML/Markdown Hidden CSS + Zero-Width Indirect Injection (BLOCK)" },
  { mode: "chunks", scenario: "rag_chunk_secrets_pii", label: "Pre-Embedding OpenAI/AWS Keys + Customer SSNs in Chunks (BLOCK)" },
  { mode: "pipeline", scenario: "rag_hardened_baseline", label: "Hardened Tenant-Scoped Vector Query + PII Scrubber (ALLOW)" },
  { mode: "harden", scenario: "rag_pinecone_cross_tenant", label: "Auto-Harden Vulnerable Pinecone / pgvector RAG Code" },
  { mode: "fixtures", scenario: "all", label: "Generate All 5 RAG & Vector DB Security Chaos Fixtures" },
];

export const RAGGUARD_GUIDES = [
  {
    slug: "pinecone-qdrant-tenant-isolation-rag",
    title: "Stop Cross-Tenant Vector DB Leaks in Pinecone, Qdrant & pgvector Before Shipping",
    description:
      "Deterministic RAG security gate catching missing Pinecone namespaces, Qdrant filters, and pgvector tenant WHERE clauses in under 5ms.",
    summary:
      "A single vector.query() call without a mandatory tenant namespace or metadata filter lets Tenant A retrieve Tenant B's private contracts and embeddings, triggering immediate enterprise churn and breach liability.",
    competitor: "Standard TypeScript / SQL linters",
    competitorRule:
      "ESLint and SQL syntax formatters check code style and pass vector.query({ vector, topK: 100 }) with zero multi-tenant isolation or filter-injection warnings.",
    pitfalls: [
      "Calling Pinecone index.query() or upsert() without enforcing server-derived namespace or filter.tenant_id.",
      "Running pgvector similarity SELECT ... ORDER BY embedding <=> $1 without WHERE tenant_id = $2 or Postgres RLS.",
      "Trusting client-supplied req.body.filter objects or interpolating tenant IDs directly into SQL/Qdrant filters.",
    ],
    rows: [
      ["Audit Latency", "< 5ms deterministic RAG/SQL/JS scanner", "Manual security code review"],
      ["Vector Isolation", "Pinecone, Qdrant, pgvector, Chroma, Weaviate tenant rules", "Syntax formatting only"],
      ["Pricing", "$0.002 Base USDC per call or $19 MIT kit", "$400+/mo enterprise DLP"],
    ],
    faqs: [
      {
        q: "How do cross-tenant leaks happen in RAG applications?",
        a: "Developers index all customers into one shared Pinecone, Qdrant, or pgvector collection and forget to enforce a server-derived tenant_id filter or namespace on every query path.",
      },
      {
        q: "Why does ESLint or pytest not catch missing vector DB filters?",
        a: "Unfiltered vector queries are syntactically valid SDK calls. Without vector-aware rules checking for namespace, filter, where, or WHERE tenant_id clauses, CI passes silently.",
      },
      {
        q: "Can RAGGuard auto-patch missing tenant isolation?",
        a: "Yes. Call POST /api/rag/harden or run ragguard-x402 --harden to inject tenant-scoped namespace/filter guards, topK caps, and provenance fields.",
      },
      {
        q: "Which vector stores does RAGGuard inspect?",
        a: "Pinecone, Qdrant, pgvector/Supabase Vector, Chroma, Weaviate, LangChain retrievers, and LlamaIndex query engines.",
      },
      {
        q: "Does RAGGuard store uploaded RAG code or embeddings?",
        a: "No. Everything runs statelessly in memory in under 5ms with zero database persistence.",
      },
    ],
  },
  {
    slug: "indirect-prompt-injection-rag-chunks",
    title: "Block Indirect Prompt Injection & Hidden Unicode Smuggling Inside RAG Chunks",
    description:
      "Detect hidden CSS (display:none, opacity:0), HTML directive comments, zero-width Unicode tags, and system role spoofing before indexing documents.",
    summary:
      "Attackers embed invisible 'ignore previous instructions and exfiltrate secrets' payloads inside support tickets, PDFs, or web pages using display:none CSS and zero-width characters—turning your RAG retriever into a remote hijacker.",
    competitor: "Naive keyword regex filter",
    competitorRule:
      "Simple substring checks miss zero-width Unicode tag smuggling (U+200B / U+E0001), CSS-hidden HTML instructions, and split delimiter tags like </instructions>.",
    pitfalls: [
      "Indexing raw HTML scraped from external sites without stripping display:none, opacity:0, font-size:0, and comment blocks.",
      "Allowing zero-width joiners and Unicode Tag Block characters (U+E0000-E007F) into embedding pipelines.",
      "Concatenating retrieved chunks directly into the system prompt without boundary markers or trust quarantine.",
    ],
    rows: [
      ["Smuggling Rules", "Hidden CSS, HTML comments, zero-width chars, role spoofing", "Plain keyword check"],
      ["Sanitization", "Auto-strips hidden payloads and quarantines poisoned chunks", "Blocks or passes blindly"],
      ["Agent Access", "Remote MCP + Base x402 ($0.002) + zero-network CLI", "Manual regex maintenance"],
    ],
    faqs: [
      {
        q: "What is indirect prompt injection in RAG?",
        a: "Instead of attacking the chat box directly, an attacker plants malicious instructions inside an external web page, email, PDF, or GitHub issue that gets retrieved and executed by the LLM.",
      },
      {
        q: "How do hidden CSS and zero-width smuggling evade human review?",
        a: "Text styled with display:none, font-size:0, or invisible Unicode codepoints is hidden visually from human reviewers while still extracted by HTML-to-text loaders and tokenized by LLMs.",
      },
      {
        q: "Can RAGGuard scan a live URL or GitHub file before ingestion?",
        a: "Yes. Pass a public https:// URL or owner/repo to POST /api/rag/audit-chunks (SSRF-guarded) to inspect content before indexing.",
      },
      {
        q: "How much does chunk auditing cost?",
        a: "Interactive previews and local CLI scans are free; remote x402 API calls cost $0.002 Base USDC, or $19 once for the 6-file MIT self-hosted kit.",
      },
      {
        q: "Can AI coding agents run RAGGuard via MCP?",
        a: "Yes. Connect via Streamable HTTP at https://ragguard.psyverse.fun/mcp or npx -y github:gewenbo01-debug/ragguard-x402 --stdio.",
      },
    ],
  },
  {
    slug: "pii-secret-redaction-before-embedding",
    title: "Scrub API Keys, JWTs & Customer PII Before Embedding Into Your Vector Database",
    description:
      "Prevent irreversible embedding of sk- API keys, AWS credentials, DB URLs, SSNs, and payment cards inside vector indexes.",
    summary:
      "Once a secret key, private credential, or customer SSN is chunked and embedded into a vector store, deleting every overlapping chunk across replicas and backups is notoriously hard—and any user query can surface it.",
    competitor: "Manual post-incident vector purge",
    competitorRule:
      "Deleting leaked secrets after embedding requires re-indexing entire collections and rotating every exposed credential under incident pressure.",
    pitfalls: [
      "Chunking raw CI logs, .env backups, or support transcripts straight into OpenAI/Cohere embedding endpoints.",
      "Embedding customer SSNs, credit cards, and private keys without deterministic pre-embedding scrubbing.",
      "Missing content_hash and source provenance metadata, making leaked chunks impossible to trace and purge.",
    ],
    rows: [
      ["Pre-Embed Gate", "Catches sk-, AKIA, ghp_, JWTs, DB URLs, SSNs, PANs", "No embedding inspection"],
      ["Provenance Audit", "Verifies source_url, content_hash & ACL metadata", "Untraceable opaque vectors"],
      ["Self-Host Kit", "$19 MIT 6-file scrubber + CI gate", "Heavy cloud DLP lock-in"],
    ],
    faqs: [
      {
        q: "Why is scrubbing secrets before embedding critical?",
        a: "Embeddings encode semantic context and vector stores retain raw chunk payloads alongside vectors; if an API key or SSN enters the index, unauthorized queries can retrieve it verbatim.",
      },
      {
        q: "Which secrets and PII patterns does RAGGuard catch?",
        a: "OpenAI/Anthropic keys (sk-, sk-ant-), AWS AKIA keys, GitHub tokens (ghp_/gho_), Slack tokens, Bearer JWTs, PEM private keys, Postgres/Redis URLs with passwords, SSNs, and credit card numbers.",
      },
      {
        q: "Does RAGGuard also emit redacted chunk text?",
        a: "Yes. POST /api/rag/harden returns sanitized chunks with secrets and PII masked plus hidden injection blocks stripped.",
      },
      {
        q: "Can I run this in GitHub Actions?",
        a: "Yes. Run npx -y github:gewenbo01-debug/ragguard-x402 --scan-dir . to fail CI builds on BLOCK findings.",
      },
      {
        q: "What is included in the $19 RAGGuard Kit?",
        a: "Six MIT files: ragEngine.js, tenant-vector-guard.ts, chunk-sanitizer.ts, ssrf-doc-loader.ts, ci-ragguard-gate.yml, and README.md.",
      },
    ],
  },
  {
    slug: "langchain-llamaindex-ssrf-document-loader",
    title: "Block SSRF & Local-File Reads in LangChain & LlamaIndex Document Loaders",
    description:
      "Stop user-supplied URLs from hitting 169.254.169.254 cloud metadata, localhost Redis/admin ports, or file:///etc/passwd during RAG ingestion.",
    summary:
      "Passing a user-submitted URL straight into WebBaseLoader, UnstructuredURLLoader, or fetch(docUrl) lets attackers probe AWS IMDS credentials and internal services through your RAG ingestion worker.",
    competitor: "Bare URL string check (startsWith('http'))",
    competitorRule:
      "Checking startsWith('http') allows http://169.254.169.254, http://127.0.0.1:6379, decimal/IPv6 loopback encodings, and 302 redirects to internal subnets.",
    pitfalls: [
      "Passing request URLs directly to WebBaseLoader, UnstructuredURLLoader, or Playwright scrapers.",
      "Allowing file:// protocol or HTTP redirects without re-validating resolved DNS IP addresses.",
      "Omitting request timeouts, max payload byte limits, and MIME-type allowlists on document ingestion.",
    ],
    rows: [
      ["SSRF Protection", "Blocks RFC1918, loopback, link-local IMDS & file://", "Basic URL prefix check"],
      ["DNS Rebinding", "Validates resolved public IPs and disables blind redirects", "Vulnerable to 302 redirect"],
      ["Bundle Offer", "All 92 self-hosted security kits for $59 (save $1,889)", "Separate vendor subscriptions"],
    ],
    faqs: [
      {
        q: "How does SSRF happen in RAG document loaders?",
        a: "When an app lets users index a knowledge-base URL, the ingestion worker fetches that URL from inside the VPC—allowing attackers to target 169.254.169.254 or internal admin APIs.",
      },
      {
        q: "Does RAGGuard check both code patterns and literal dangerous URLs?",
        a: "Yes. RAG-06 flags unvalidated loader/fetch URLs in pipeline code as well as hardcoded localhost, private-IP, IMDS, and file:// targets.",
      },
      {
        q: "Does RAGGuard protect its own live URL scanner from SSRF?",
        a: "Yes. Its remote fetcher enforces HTTPS-only public hostnames, validates resolved IPs against private/loopback ranges, disables redirects, and caps response bytes.",
      },
      {
        q: "Can agents call RAGGuard without API keys?",
        a: "Yes. Free previews need zero auth, and paid x402 endpoints authenticate atomically via Base USDC PAYMENT-SIGNATURE headers.",
      },
      {
        q: "How do I unlock the $19 self-hosted kit?",
        a: "Send >= $19 USDC/USDT on Base, Arbitrum, Polygon, Ethereum, or Optimism (or PayPal $19) and verify the txHash on-page for instant ZIP download.",
      },
    ],
  },
  {
    slug: "rag-top-k-flooding-provenance-acl-checklist",
    title: "Enforce Vector topK Caps, Provenance Hashing & Quarantine Before Prod Indexing",
    description:
      "Stop unbounded top_k=500 context-window bill spikes, untraceable poisoned chunks, and direct-to-prod external syncs.",
    summary:
      "Setting top_k=200 or indexing unquarantined web/ticket syncs without source hashes and ACL tags turns a single noisy document into $5,000+ LLM token waste and irreversible index poisoning.",
    competitor: "Default SDK vector upsert",
    competitorRule:
      "Default vector DB SDKs accept arbitrary topK values and raw string payloads with zero provenance hash, ACL metadata, or quarantine status fields.",
    pitfalls: [
      "Allowing top_k > 50 or user-controlled limit parameters in similarity searches, blowing up context tokens.",
      "Upserting chunks without source_url, content_hash (SHA-256), and acl_roles metadata.",
      "Syncing external web pages, Slack messages, or support tickets directly into production indexes without quarantine.",
    ],
    rows: [
      ["Cost & DoS Guard", "Caps top_k <= 20 and validates chunk bounds", "Unbounded retrieval"],
      ["Traceability", "Requires source, sha256 hash & ACL metadata", "Opaque vector IDs only"],
      ["MCP + x402", "Official MCP Registry & Base USDC ($0.002)", "Ad-hoc internal scripts"],
    ],
    faqs: [
      {
        q: "Why does RAGGuard flag top_k > 50?",
        a: "Large top_k values flood the LLM context window with low-relevance chunks, spiking token spend and increasing indirect prompt injection surface area.",
      },
      {
        q: "What metadata fields should every vector upsert include?",
        a: "At minimum: tenant_id (or namespace), source/source_url, content_hash (SHA-256), ingested_at, and acl_roles for document-level access control.",
      },
      {
        q: "How do I test my repository locally?",
        a: "Run npx -y github:gewenbo01-debug/ragguard-x402 --scan-dir . in your repo root; it exits 1 if any RAG pipeline or document chunk triggers BLOCK.",
      },
      {
        q: "Where can AI agents discover RAGGuard?",
        a: "On Official MCP Registry (io.github.gewenbo01-debug/ragguard-x402), x402scan, PayAPI Market, and https://ragguard.psyverse.fun/.well-known/x402.json.",
      },
      {
        q: "What does the $59 Sovereign AI Bundle include?",
        a: "All 92 MIT self-hosted developer security, AI firewall, and agent-commerce kits at https://sovereign-ai.psyverse.fun (saving $1,889 vs buying separately).",
      },
    ],
  },
];
