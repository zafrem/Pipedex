> Pipedex SRS v0.1 (Draft) · [↑ SRS index](../SRS.md) · [← previous](09-functional-retention-posture.md) · [next →](11-data-model.md)

## 4. Non-Functional Requirements

### 4.1 Security and privacy
| ID | Requirement |
|---|---|
| NFR-SEC-01 | Connectors use read-only access only; Pipedex shall refuse or warn if credentials have write privileges. |
| NFR-SEC-09 | **No direct modification of scanned systems.** No Pipedex component (server, worker, agent, connector, UI, API, LLM/research step) shall issue a write, DDL, delete, update, administrative or state-changing operation against a scanned storage system or pipeline. This applies equally to manual users: there is no UI, CLI or API function that changes a source system. |
| NFR-SEC-10 | **Technical enforcement in depth:** (a) connectors use an allowlist of read operations (e.g., `SELECT`/`DESCRIBE`/`SHOW`, `find`, `GET`/`LIST`, bounded `SCAN`) and reject anything else before sending; (b) where the platform supports it, sessions are opened read-only (e.g., read-only transactions, read-only replicas, read-only IAM policies); (c) query text is built by Pipedex, never from user-supplied or LLM-generated SQL; (d) generated regexes run only inside read queries or in Pipedex memory; (e) the documented minimum grants (FR-AUTH-14) contain read permissions only. |
| NFR-SEC-11 | Connector tests in CI shall verify that no write or state-changing call is made (recording test doubles that fail on any non-allowlisted operation), and Pipedex shall log the type of each operation executed against a source (not data), so read-only behavior can be audited (§3.13). |
| NFR-SEC-02 | Sampled values are processed in memory; persisted samples are masked, and raw storage is off by default. |
| NFR-SEC-03 | Secrets are never logged; TLS is used for all connections where the target supports it. |
| NFR-SEC-04 | Data sent to external LLMs and search services is limited to definition metadata and research queries derived from it (FR-PAT-07, FR-PAT-27); an on-prem/local LLM and local knowledge base option shall be supported. |
| NFR-SEC-08 | Web content retrieved during research is untrusted: it is sanitized, size-limited, and never executed or followed as instructions (FR-PAT-22). |
| NFR-SEC-05 | Audit log is append-only, tamper-evident and covers all manual and automated changes (§3.13.1). |
| NFR-SEC-06 | Agent–server communication uses mutual authentication and TLS; messages and distributed rule bundles are signed or hashed; revoked agents are rejected immediately. |
| NFR-SEC-07 | An agent holds the least privilege needed: read-only source access, no inbound ports, and a minimal local footprint. |

### 4.2 Performance and scalability
| ID | Requirement |
|---|---|
| NFR-PERF-01 | A daily run for 10,000 tables/collections shall complete within a configurable window (target: < 4 hours) using default sampling. |
| NFR-PERF-02 | Scan load on any source shall be bounded by configurable concurrency, row limits, and query timeouts. |
| NFR-PERF-03 | Lineage traversal queries return in < 2 s for graphs up to 1 M edges (depth ≤ 10) on PostgreSQL. On SQLite the same target applies up to 100 K edges. |
| NFR-PERF-04 | Connectors can run in parallel workers and agents; horizontal scaling by source and by agent. |
| NFR-PERF-05 | The agent shall use ≤ 512 MB memory and ≤ 1 CPU core by default; payload to the server is limited to results, not data. |
| NFR-PERF-06 | The server shall support at least 500 concurrently connected agents. |

### 4.3 Reliability
| ID | Requirement |
|---|---|
| NFR-REL-01 | Failure of one asset or source shall not abort the run or corrupt stored state. |
| NFR-REL-02 | State updates are transactional; a run either commits a consistent snapshot or leaves the prior one intact. |
| NFR-REL-03 | Metadata store backup/restore is supported and documented for both PostgreSQL and SQLite (FR-DB-09). |

### 4.4 Maintainability and extensibility
| ID | Requirement |
|---|---|
| NFR-MNT-01 | Connectors, LLM providers, notifiers, and exporters are plug-in interfaces with documented contracts. |
| NFR-MNT-02 | Each connector ships with integration tests runnable against containerized instances. |
| NFR-MNT-03 | Structured logging and metrics (Prometheus/OpenTelemetry) for runs and connectors. |

### 4.5 Quality of detection
| ID | Requirement |
|---|---|
| NFR-QUA-01 | Detection precision/recall shall be measurable against a labeled test set; target precision ≥ 90% for patterns with validators. |
| NFR-QUA-02 | Every detection carries a confidence score and can be marked as false positive by a user; false-positive marks persist (manual) and suppress recurrence. |

### 4.6 Usability and operations
| ID | Requirement |
|---|---|
| NFR-USE-01 | Deployable via a single container image plus metadata DB; configuration via file and environment variables. |
| NFR-USE-02 | Documentation: quick start, connector guide, operations runbook. |

### 4.7 Scalability

Scalability requirements apply to the PostgreSQL deployment. The SQLite deployment (§3.11) is limited to a single node and smaller targets, stated per requirement.

| ID | Requirement |
|---|---|
| NFR-SCA-01 | **Capacity targets (reference deployment):** 1,000 registered sources; 1,000,000 inventoried objects (tables, collections, labels, indexes, files); 20,000,000 fields; 10,000 data items; 1,000,000 lineage edges; 500 agents (NFR-PERF-06); 200 concurrent web/API users. SQLite supports up to 10% of these figures. |
| NFR-SCA-02 | The server's API and UI layer shall be **stateless**, so it can be scaled horizontally behind a load balancer. |
| NFR-SCA-03 | Scan work shall be split into independent jobs (per source, then per container/object) distributed through a work queue, so adding scan workers or agents increases throughput nearly linearly until the metadata store or the sources become the bottleneck. |
| NFR-SCA-04 | Workers shall be scalable manually or automatically (e.g., Kubernetes HPA on queue depth), with configurable minimum and maximum counts. |
| NFR-SCA-05 | Per-source and global concurrency, rate and bandwidth limits shall prevent large scans from overloading a source or the Pipedex server (back-pressure); a slow source shall not block other sources (resource isolation, per-source queues). |
| NFR-SCA-06 | Incremental scanning (FR-SCN-04) shall keep the daily run proportional to the amount of **change**, not to total size, when platforms allow it. The complete daily-run time target (NFR-PERF-01) scales with workers: doubling workers shall reduce the duration by at least 1.6x until a bottleneck is reached. |
| NFR-SCA-07 | The metadata store shall handle growth of history (detections per run, snapshots, lineage versions, audit and logs) through partitioning or time-based tables, configurable retention, and archival, so that query times in NFR-PERF-03 stay valid as history grows. |
| NFR-SCA-08 | The server shall support at least 500 agent heartbeats per minute and result batches from 100 agents uploading at once, with batching and compression, without loss. |
| NFR-SCA-09 | Lineage generation shall be incremental (only changed parts recomputed) and parallelizable, and the lineage graph UI shall remain responsive using progressive loading for graphs larger than 10,000 nodes. |
| NFR-SCA-10 | The pattern research/LLM step (§3.2.0) shall scale by queueing and rate-limiting requests to the LLM and search providers and shall not block scanning. |
| NFR-SCA-11 | Pipedex shall include a repeatable **load/scale test** (synthetic sources and a fake-asset generator) and publish measured limits per release, for both databases. |
| NFR-SCA-12 | Vault and IAM calls (§3.3.1) shall be rate-aware and cached within lease/token validity, so that thousands of jobs do not overload Vault or cloud identity services. |

### 4.8 Availability

| ID | Requirement |
|---|---|
| NFR-AVL-01 | **Targets (PostgreSQL, highly available deployment):** API/UI/read access ≥ 99.9% monthly availability (excluding announced maintenance); successful completion of the scheduled daily run (all reachable sources) ≥ 99% of days. |
| NFR-AVL-02 | There shall be no single point of failure in the highly available deployment: ≥ 2 API instances, ≥ 2 workers, a replicated PostgreSQL with automatic failover, and a scheduler with **leader election** (e.g., advisory lock) so exactly one scheduler is active and another takes over on failure within 60 seconds. |
| NFR-AVL-03 | **Recovery objectives (PostgreSQL):** RPO ≤ 5 minutes (continuous archiving/replication), RTO ≤ 30 minutes. **SQLite:** RPO equals the backup interval (default daily), RTO ≤ 1 hour from the last backup; availability is best-effort (single node). |
| NFR-AVL-04 | A failure of a worker, agent or connector mid-run shall not lose the run. Jobs are retried or reassigned from checkpoints (FR-SCH-03), and a worker crash shall be detected (job lease timeout) and the job requeued within 5 minutes. |
| NFR-AVL-05 | **Graceful degradation:** if scan workers or the scheduler are down, users can still browse and edit definitions, inventory and lineage; if the LLM/search provider, Vault or a cloud identity service is unavailable, only the dependent function (research, or scans of sources that depend on it) is affected and reported, and everything else continues. |
| NFR-AVL-06 | Agents shall continue to work during server outages: run their local schedule, buffer results for at least 7 days (configurable), and upload them in order afterwards (FR-AGT-05, 08). |
| NFR-AVL-07 | **Missed schedules:** if a scheduled run could not start (outage), Pipedex shall run it once when service resumes (catch-up) according to a configurable policy (catch-up, skip, or run next window), and shall report the miss. |
| NFR-AVL-08 | **Zero-downtime upgrades:** rolling upgrades of the API and workers shall be possible, with backward-compatible database migrations (expand/contract) and server–agent version compatibility of at least N-1 (FR-AGT-11). |
| NFR-AVL-09 | Liveness and readiness endpoints shall report component health (DB, queue, Vault, scheduler leader), enabling orchestrators to restart or remove unhealthy instances from load balancing. |
| NFR-AVL-10 | Scanning shall protect source availability: circuit breakers stop jobs on a source that shows errors or high latency, with exponential back-off, and automatic resume after recovery. |
| NFR-AVL-11 | Disaster recovery: backups and the encrypted export (FR-DB-08) shall be restorable into a clean environment; an optional cross-region or standby site and a documented, tested DR runbook shall be provided. Restore shall be tested at least once per release. |
| NFR-AVL-12 | Availability shall be measured: Pipedex shall expose SLI metrics (request success rate, run completion rate, agent connectivity, queue lag) and an SLO report (FR-LOG-10). |
| NFR-AVL-13 | Planned maintenance shall be announced in the UI and API, and a maintenance mode shall allow read-only operation while writes are paused. |

### 4.9 Practicality for real-world use

Pipedex must work in real, untidy environments (legacy systems, partial access, inconsistent data, limited staff time), not only in demos.

| ID | Requirement |
|---|---|
| NFR-PRA-01 | **Safe by default:** with default settings a new source can be scanned in production without noticeable impact (FR-SMP-01 to 09), read-only credentials, small samples, one or two sessions, off-peak preference. |
| NFR-PRA-02 | **Fast time to value:** a first source shall be registered, tested and its inventory visible within one hour of installation using a guided onboarding flow (register → test connection → pilot scan → review → schedule). |
| NFR-PRA-03 | **Incremental rollout:** scanning can be started with one source or a subset of schemas, and widened gradually; each scope has include/exclude rules with wildcards and shows the effect before saving. |
| NFR-PRA-04 | **Noise control:** system and temporary schemas, backup/test copies and known generated tables can be excluded by default rules and by user rules; false-positive feedback (NFR-QUA-02) suppresses repeats; findings are ranked by confidence and sensitivity so teams can act on the most important first. |
| NFR-PRA-05 | **Explainability:** every detection and finding shows why it was raised (rule, validator, sample statistics, masked example, source of the pattern) in plain language, so a reviewer can decide in minutes without extra tools. |
| NFR-PRA-06 | **Tolerance of messy data:** mixed types in a field, nulls, invalid encodings, nested or inconsistent documents, unusual locales and very wide tables shall not fail a scan; they are handled, noted in the run report, and continue (FR-SCN-06). |
| NFR-PRA-07 | **Tolerance of change:** schemas that change, assets that disappear or are renamed during a scan, and sources that go offline shall be handled without failed runs or false deletions (FR-DEL-04). |
| NFR-PRA-08 | **Works with limited access:** where only metadata access is granted, or only a subset of schemas, Pipedex still delivers value (inventory, attributes, lineage from metadata) and reports clearly what could not be evaluated. |
| NFR-PRA-09 | **Cost transparency:** the UI and reports show expected and actual costs of scanning and research (cloud bytes billed, LLM tokens), with configurable caps and alerts. |
| NFR-PRA-10 | **Fits existing operations:** runs under cron, Kubernetes CronJob or an existing scheduler; configuration as code (YAML/JSON, Git); standard logging/metrics; single container plus one database for small deployments; documented hardening and upgrade steps. |
| NFR-PRA-11 | **Internationalization:** Unicode throughout, locale-aware formats and data definitions (names, national IDs, addresses, phone numbers in multiple countries and scripts, including CJK), time zones with UTC storage, and an i18n-ready UI (languages to be decided). |
| NFR-PRA-12 | **Supportability:** a redacted diagnostics bundle (versions, config without secrets, recent logs, connector capability and run summaries) can be generated with one command, and error messages say what to do next. |
| NFR-PRA-13 | **Pilot-validated:** before release, Pipedex shall be validated on a realistic pilot environment (mixed platforms, at least one large source, one agent-based source) with measured load, detection precision/recall on a labelled sample, and operator effort recorded. |
