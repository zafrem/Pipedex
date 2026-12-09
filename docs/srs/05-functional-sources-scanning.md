> Pipedex SRS v0.1 (Draft) · [↑ SRS index](../SRS.md) · [← previous](04-functional-definitions-patterns.md) · [next →](06-functional-inventory-lineage.md)

### 3.3 Data source registration
| ID | Requirement | Pri |
|---|---|---|
| FR-SRC-01 | Users shall register sources with: type, connection parameters, credential reference, scan scope (include/exclude lists), sampling policy, and schedule override. | M |
| FR-SRC-02 | Credentials shall be stored only as references to a secret manager (Vault or identity-based) or encrypted at rest; never in plain text or logs (see §3.3.1). | M |
| FR-SRC-03 | Pipedex shall provide a "test connection" operation reporting reachability, authentication success and privilege adequacy. | M |

#### 3.3.1 Storage system authentication

Every storage system connector shall support **three authentication methods**, selectable per source:

| Method | Description |
|---|---|
| **ID/PW** | Username and password (or equivalent static credential such as an API key or token) |
| **HashiCorp Vault** | Credentials are fetched from Vault at scan time: static secrets (KV v1/v2) or **dynamic secrets** (Vault database/cloud secrets engines, with leases) |
| **IAM-based** | Identity of the Pipedex worker or agent (cloud IAM role, service account, managed identity or workload identity) is used to authenticate, with no stored password |

Typical IAM mechanisms by platform (informative; the connector uses whatever the platform offers):

| Platform family | IAM-based mechanism |
|---|---|
| AWS (RDS/Aurora, Redshift, DynamoDB, S3, Neptune, OpenSearch, ElastiCache, MSK) | IAM database authentication, IAM roles / STS AssumeRole, IRSA / instance profile |
| GCP (BigQuery, Cloud SQL, Spanner, GCS) | Service account, Workload Identity, IAM database authentication |
| Azure (Azure SQL, Cosmos DB, Synapse, Blob/ADLS) | Managed Identity, Microsoft Entra ID tokens |
| Snowflake, Databricks, MongoDB Atlas, Pinecone, Qdrant Cloud and similar | Platform-native federated/OAuth/key-pair/token mechanisms, including workload-identity federation where offered |
| On-premises and self-hosted (PostgreSQL, MySQL, Oracle, SQL Server, MongoDB, Neo4j, Kafka, etc.) | Kerberos/GSSAPI, LDAP/AD, certificates (mTLS), or IAM-style tokens where the product provides them |

| ID | Requirement | Pri |
|---|---|---|
| FR-AUTH-01 | Each connector shall implement ID/PW, HashiCorp Vault and IAM-based authentication, and shall declare in its Platform Capability Profile (FR-PAT-09) which concrete mechanisms each method uses for that platform. | M |
| FR-AUTH-02 | Where a platform offers no IAM-style or federated identity (e.g., a local SQLite or file source, or a product without token-based login), the connector shall document that this method is not available, shall use the closest equivalent where one exists (certificate, Kerberos, OS identity), and shall show the method as `unavailable for this platform` in the UI. This shall not block the other two methods. | M |
| FR-AUTH-03 | The authentication method and its parameters shall be part of the source registration (FR-SRC-01), shall be changeable without recreating the source, and shall be recorded in the audit log (never the secret itself). | M |
| FR-AUTH-04 | **ID/PW:** the password or token shall be stored only encrypted (envelope encryption with a key from a KMS or Vault Transit), shall be write-only (never displayed or returned by the API), and may be replaced at any time. Where an agent is used, it is stored on the agent (FR-AGT-07). | M |
| FR-AUTH-05 | **Vault:** Pipedex shall authenticate to Vault using AppRole, Kubernetes auth, JWT/OIDC, cloud IAM auth methods, or a token, and shall support Vault Enterprise namespaces, TLS (including custom CA), and configurable secret paths, keys and engine mounts. | M |
| FR-AUTH-06 | **Vault dynamic secrets:** Pipedex shall request a short-lived credential per scan (Vault, not Pipedex, creates and removes the account in the source; the Vault role used shall grant read-only rights, FR-AUTH-14), renew its lease while the scan is running, and **revoke it when the scan ends** or fails. Credentials shall be held in memory only. | M |
| FR-AUTH-07 | **Vault static secrets:** Pipedex shall re-read the secret on each run (or when authentication fails), so that rotated secrets are picked up without restart or reconfiguration. Only a reference (path and key) is stored in Pipedex. | M |
| FR-AUTH-08 | **IAM:** the worker or agent shall obtain and refresh temporary credentials or tokens automatically (e.g., STS, token refresh, IAM auth tokens with a short lifetime), supporting role assumption across accounts/projects/tenants with an external ID where applicable. No long-lived keys shall be needed. | M |
| FR-AUTH-09 | For central workers and for agents alike, the IAM identity is that of the process that runs the scan (worker/agent identity). Different sources may use different identities, and the identity used shall be visible in source settings and run logs. | M |
| FR-AUTH-10 | Secrets, tokens and resolved credentials shall never be written to disk, logs, audit entries, error messages or the metadata database, apart from the encrypted ID/PW case (FR-AUTH-04). | M |
| FR-AUTH-11 | Authentication failures (wrong credentials, expired token, denied Vault policy, missing IAM permission) shall be classified and reported clearly, retried with backoff for transient causes, and shown in coverage as `not-evaluated (auth failed)`, never as a clean result. Repeated failures shall be alerted (FR-LOG-10) and shall not lock out the source account through aggressive retry (retry limits). | M |
| FR-AUTH-12 | The test-connection operation (FR-SRC-03) shall verify each method end to end: Vault login and secret read, IAM identity resolution, source login, and read-only privilege check (NFR-SEC-01), reporting which step failed. | M |
| FR-AUTH-13 | Connections to storage systems shall use TLS where the platform supports it, with certificate validation by default and support for custom CA bundles and client certificates. | M |
| FR-AUTH-14 | Credentials shall be least-privileged: Pipedex shall document the minimum read-only grants/policies for each platform (and example Vault policies and IAM policies), and warn when a credential has more rights than needed. | S |
| FR-AUTH-15 | Credential rotation shall be supported: replacing an ID/PW or changing Vault/IAM settings shall take effect on the next job without downtime and without losing source history. | M |
| FR-AUTH-16 | Authentication for pipeline and orchestrator sources (Airflow, dbt, Kafka, etc.) shall use the same three methods. | M |
| FR-AUTH-17 | Each connector shall have tests for all three methods against a test double (mock Vault, mock IAM/STS or emulator) in CI (NFR-MNT-02). | S |

### 3.4 Scanning
| ID | Requirement | Pri |
|---|---|---|
| FR-SCN-01 | Pipedex shall scan registered storage systems and data pipelines (see §3.5 for supported platforms). | M |
| FR-SCN-02 | Scanning shall have two layers: **metadata** (names, types, constraints, comments, sizes) and **content** (sampled values matched against patterns). | M |
| FR-SCN-03 | Content scanning shall be **random-sample based only**, as specified in §3.4.1, with configurable sample sizes and safe defaults. | M |
| FR-SCN-04 | Scans shall be **incremental** where the platform allows (changed tables/partitions, modified-since). Where change information is unavailable, Pipedex samples again as usual; there is no full-scan fallback (§3.4.1). | S |
| FR-SCN-05 | Each match shall record: asset, definition, pattern, hit ratio, confidence score, masked sample, scan ID. Raw values are not stored unless explicitly enabled. | M |
| FR-SCN-06 | Scans shall be resilient: per-asset timeouts, retries with backoff, and continuation when individual assets fail; failures are reported, not fatal to the run. | M |
| FR-SCN-07 | Pipedex shall support concurrency limits and rate limits per source. | M |
| FR-SCN-08 | Pipeline scanning shall extract metadata from orchestrators and transformation tools: job/DAG definitions, SQL, mappings, topics, and configs, to identify input and output assets. | M |

### 3.4.1 Random sampling and load-safe scanning

All content scanning in Pipedex is done by **random sampling**. Pipedex has **no full-scan mode**, and no setting can turn one on. The goal is to learn what data an asset holds with a known level of confidence while putting no meaningful load on production systems.

**Operations that Pipedex shall never perform against a source:** full table, collection, index or bucket scans; `SELECT` without a row limit; unbounded `SCAN`/`KEYS`/list-all operations; exporting or dumping data; downloading entire large files; `COUNT(*)`/aggregates over whole large tables; `ORDER BY RANDOM()` (or equivalent) over a whole table; queries expected to read more than the configured budget.

| Platform type | Random sampling approach (informative; connector decides) |
|---|---|
| SQL | `TABLESAMPLE` (block or row), random primary-key or block ranges with `LIMIT`, sampling from random partitions |
| Document NoSQL / search | `$sample`-style stages with a small size, random `_id` ranges, sampler aggregations with a limit |
| Key-value | Bounded, small-batch `SCAN`/random-key calls from random positions, with per-call and total caps |
| Wide-column | Random token ranges with page limits |
| Graph | Random node/edge ID ranges per label/type with `LIMIT` |
| Vector | Random ID ranges or small scroll pages of payloads, never of vectors |
| Warehouse | `TABLESAMPLE` or partition-pruned reads with a pre-execution cost estimate (dry run) and a cost cap |
| Object storage | A random subset of objects, a random file section (row group, byte range), footer/header metadata first |
| Streams (Kafka) | Random offsets in a few partitions, a bounded number of messages |
| Pipelines | Code, config and metadata parsing; no data reads |

| ID | Requirement | Pri |
|---|---|---|
| FR-SMP-01 | Every content read shall be a **random sample with a hard upper limit** (rows/documents/objects/bytes per asset). The product shall enforce a ceiling that cannot be disabled or set to "unlimited"; Admins can adjust sample size only within it, with a warning above the default. | M |
| FR-SMP-02 | Samples shall be drawn **randomly** (not just the first N rows, which is biased), using the cheapest random method the platform offers (see table), recorded with the method and a **random seed** for reproducibility. If a platform cannot sample randomly at acceptable cost, the asset is scanned at the metadata layer only (§3.2.1) and shown as `metadata-only (no safe sampling)`. | M |
| FR-SMP-03 | **Default sample size shall be small** (draft: up to 1,000 values per field, at most 10,000 rows/documents per object, tuned per platform), and adaptive sampling may increase it only in small steps up to the per-asset cap when results are statistically ambiguous. | M |
| FR-SMP-04 | Results shall be reported as **sample-based estimates**: hit ratio with a confidence interval, sample size, and the **minimum prevalence detectable** at a stated confidence (e.g., "values present in ≥ 1% of rows would be found with 95% probability"). Absence in a sample shall be shown as `not detected in sample`, never as "no sensitive data" or "clean". | M |
| FR-SMP-05 | Confidence shall build up over time through **rotating samples**: each run uses a new seed so successive runs cover different parts, and Pipedex keeps aggregated counts (not values) per asset so cumulative coverage and confidence are shown without any one run being heavy. | S |
| FR-SMP-06 | Every source shall have a **load budget**, with defaults: maximum rows/bytes read per run, queries per minute, concurrent sessions (default 1–2), statement timeout (default 30 s), and total scan duration. When any limit is reached Pipedex shall stop, report coverage as `partial (budget reached)`, and continue on the next run. | M |
| FR-SMP-07 | Pipedex shall **estimate scan impact before running** where the platform allows (query plan, warehouse dry-run bytes, object counts), skip or shrink a query whose estimate exceeds the budget, and show metered cost for pay-per-scan platforms (e.g., bytes billed). | M |
| FR-SMP-08 | Scans shall be **non-intrusive**: read-only, non-locking (no table locks, no long transactions), small page sizes, low-priority sessions or resource groups where available, preferred use of **read replicas/standbys** or snapshots when configured, and a configurable allowed time window (e.g., off-peak) per source. | M |
| FR-SMP-09 | Pipedex shall apply **adaptive throttling**: it slows or pauses when source latency or error rates rise (circuit breaker, NFR-AVL-10), honors rate limits and quotas of cloud APIs, and never retries aggressively against a struggling source. | M |
| FR-SMP-10 | Row counts, sizes and similar volumes shall come from **catalog statistics or approximate counters**, not from counting data; if unavailable, the attribute is `not collected` or estimated from the sample (FR-MET-15). | M |
| FR-SMP-11 | Sampling shall skip or only read the head of **very large values** (e.g., LOB/blob/long text/embedding columns) up to a fixed byte limit, and avoid binary content unless a connector explicitly supports it. | M |
| FR-SMP-12 | Run reports and logs shall show the **actual load** imposed per source and asset (queries, rows/bytes read, duration, peak concurrency, bytes billed), so owners can verify and audit the footprint. | M |
| FR-SMP-13 | Connector tests in CI shall verify, with instrumented test doubles and containerized databases, that no operation exceeds the sample caps, no unbounded query is generated, and no full scan occurs (extends NFR-SEC-11). | M |
| FR-SMP-14 | Metadata discovery (names, types, constraints, statistics) shall be done via system catalogs and management APIs, which are cheap, and shall be paged and cached to avoid repeated heavy catalog queries on very large estates (e.g., millions of objects). | M |
| FR-SMP-15 | A **pilot/dry-run mode** shall run the planned scan against a handful of assets, showing the queries that would be issued and the estimated load, before a source is enabled for scheduled scanning. | S |

### 3.5 Supported platforms
Connectors shall follow a common plug-in interface (FR-SCN-09) so platforms can be added without core changes. v1 targets:

| Category | Platforms (initial) |
|---|---|
| Relational (SQL) | PostgreSQL, MySQL/MariaDB, Oracle, SQL Server, SQLite |
| Document / key-value / wide-column (NoSQL) | MongoDB, Redis, Cassandra, DynamoDB, Elasticsearch/OpenSearch |
| Graph | Neo4j, Amazon Neptune, JanusGraph |
| Vector | Pinecone, Milvus, Qdrant, Weaviate, pgvector, Chroma |
| Data warehouse / lakehouse | Snowflake, BigQuery, Redshift, Databricks, ClickHouse |
| Object / file storage | S3, GCS, Azure Blob, local/NFS (CSV, JSON, Parquet, Avro) |
| Pipelines / orchestration | Airflow, dbt, Kafka (topics + schema registry), Spark jobs, SQL scripts |

| ID | Requirement | Pri |
|---|---|---|
| FR-SCN-09 | Each connector shall implement: `test()`, `discover()` (asset tree), `sample(asset)`, `describe(asset)` (schema/metadata), and optionally `extract_relations()`. | M |
| FR-SCN-10 | Platform-specific behavior shall be handled by the connector, e.g.: SQL columns; NoSQL schema inference from sampled documents (nested fields as paths); graph node labels, edge types and properties; vector index metadata, payload/metadata fields, dimension and embedding model (vector contents themselves are not pattern-scanned); warehouse tables/views with query-history-based relations. | M |
| FR-SCN-11 | Third-party connectors shall be loadable as plug-ins. | S |
| FR-SCN-12 | The scanner shall choose the execution mode per asset from the connector's capability profile and the pattern binding (§3.2.1), and shall record the mode used. | M |
| FR-SCN-13 | Platforms without queryable content (e.g., vector indexes, key-only stores) shall be scanned through the layers they allow: names, payload/metadata fields, key patterns, TTL/type info. Limits shall be stated in the coverage report. | M |

**Platform differences the connectors must handle (informative)**

| Platform type | Unit scanned | Content matching notes |
|---|---|---|
| SQL | column | Typed values; cast to text; pushdown usually available, dialects differ |
| Document NoSQL | field path (`a.b[].c`) | Schema inferred from samples; mixed types per path; pushdown via native operators |
| Key-value (Redis, DynamoDB) | key pattern, hash field, attribute | Full scans are costly: use bounded `SCAN`/sampling; client-side matching |
| Wide-column (Cassandra) | column | Limited predicate pushdown; sample via token ranges |
| Graph | node label property, edge type property | Matching on property values; structure (labels, relations) feeds interconnections |
| Vector | index/collection, payload field | No content regex on embeddings; payload/metadata fields only; record dimension and embedding model |
| Warehouse | column, view | Pushdown; use information schema and query history; mind scan cost |
| Object storage | file → column/field | Format-aware readers (CSV, JSON, Parquet, Avro); client-side matching |
| Pipelines | job/task/topic | Metadata and code parsing (SQL, mappings, schemas) instead of value matching |

### 3.5.1 Scan deployment models (agentless and agent-based)

Scanning shall support two deployment models, selectable per source:

| Model | Description | Typical use |
|---|---|---|
| **Agentless (central)** | The Pipedex server's scan workers connect directly to the source | Reachable cloud/SaaS databases and warehouses |
| **Agent-based** | A lightweight **Pipedex Agent** runs inside the source's network or host (VPC, on-prem, Kubernetes sidecar/job, DB host). It scans locally and sends only results to the server | Private networks, firewalled or on-prem systems, strict data-residency rules, very large data volumes |

The agent hosts the same connectors, pattern bindings and execution modes (§3.2.1) as the central worker. Because the agent is next to the data, `client` mode matching happens locally and raw values never leave the source network.

| ID | Requirement | Pri |
|---|---|---|
| FR-AGT-01 | **Central workers are the default.** A source shall be assigned to an agent (or agent group) only where required, i.e., when the source is not reachable from the server, or data residency/security policy forbids central access or data transfer. The choice is part of the source registration. | M |
| FR-AGT-16 | When registering a source, Pipedex shall run a reachability check from the central workers. If it fails, or a policy requires local scanning, Pipedex shall recommend and require agent assignment, and shall record the reason (`unreachable`, `data-residency`, `policy`) in the source settings. | S |
| FR-AGT-17 | Both models shall behave identically from the user's perspective (same inventory, coverage, lineage and manual-config rules), so a source can be moved between central workers and an agent without losing history or manual settings. | M |
| FR-AGT-02 | Agents shall connect **outbound only** to the Pipedex server (HTTPS/gRPC over TLS) so no inbound firewall opening is needed; the server shall not require direct access to the source. | M |
| FR-AGT-03 | Agents shall register with a one-time token, then authenticate with mutual TLS or a rotating credential; the server can revoke an agent at any time. | M |
| FR-AGT-04 | The server shall distribute to agents: scan jobs, approved rules and bindings, scope and sampling policy, and connector versions. Agents shall cache these and verify their integrity (signature/hash). | M |
| FR-AGT-05 | Agents shall execute jobs on server dispatch (driven by the scheduler, §3.9) and may also run an optional local cron schedule that continues if the server is unreachable. | M |
| FR-AGT-06 | Agents shall send results as **metadata and detections only**: asset structure, definitions detected, hit ratios, confidence, coverage, and masked samples. Raw values are never transmitted unless explicitly enabled per source. | M |
| FR-AGT-07 | Source credentials shall be held locally by the agent, resolved from Vault or the agent's own IAM/workload identity (§3.3.1), and shall not be sent to the server. | M |
| FR-AGT-08 | Agents shall buffer results during server outages and upload them with retry, ensuring ordered, de-duplicated and idempotent delivery. | M |
| FR-AGT-09 | Agents shall send heartbeats with version, health, load and last-run status; the server shall flag agents that are silent, outdated or failing. | M |
| FR-AGT-10 | Agents shall self-limit resource usage (CPU, memory, concurrency, query rate) according to server policy and local overrides. | M |
| FR-AGT-11 | Agent upgrades shall be centrally managed (staged rollout, rollback) and version compatibility with the server shall be enforced. | S |
| FR-AGT-12 | Agents shall be deployable as a container image, a binary/system service, and a Kubernetes Job/DaemonSet; one agent can serve multiple sources. | M |
| FR-AGT-13 | Agents shall **not** modify manual configuration. They receive configuration as read-only from the server, and detections they report enter the auto layer only (§3.8). | M |
| FR-AGT-14 | Pipeline and orchestrator scanning (FR-SCN-08) shall also be possible by agents, for example reading local DAG folders, dbt projects or job configs. | S |
| FR-AGT-15 | Run reports (FR-SCH-05) shall include per-agent results, and an unreachable agent shall be reported as `not-evaluated (agent offline)` in the coverage, never as "no findings". | M |
