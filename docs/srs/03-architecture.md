> Pipedex SRS v0.1 (Draft) · [↑ SRS index](../SRS.md) · [← previous](02-overall-description.md) · [next →](04-functional-definitions-patterns.md)

### 2.4 System architecture

This section describes the architecture the requirements in §3–§4 assume. It is a logical architecture: implementation technology is not fixed (see open questions) but the component boundaries, trust zones and rules below are binding.

#### 2.4.1 Logical view

```
                           ┌──────────────────────── Pipedex Server (control plane) ────────────────────────┐
  Users ──► Web UI ──┐     │                                                                              │
  Scripts ─► CLI ────┼────►│ API Gateway ─► AuthN/AuthZ (roles, SSO) ─┬─► Definition Service (3-level,     │
  Tools ───► REST ───┘     │                                           │    versions, review, suggestions)  │
                           │                                           ├─► Rule Service (research + LLM,    │
   External services       │                                           │    rules, platform bindings)       │
   ┌────────────────┐      │                                           ├─► Inventory Service (assets,       │
   │ LLM / search / │◄─────┼──────────────────────────────────────────┤    attributes, manual overlay)     │
   │ local KB       │      │                                           ├─► Lineage Service (links, graph,   │
   ├────────────────┤      │                                           │    propagation, impact)            │
   │ HashiCorp Vault│◄─────┼───────────────┐                           ├─► Posture Service (findings, risk, │
   │ Cloud IAM / KMS│      │               │                           │    retention checks, dashboards)   │
   ├────────────────┤      │               │                           └─► Admin (sources, agents, retention│
   │ SIEM / tickets │◄─────┼─ Notifier /   │                                holds, settings)                │
   │ catalog / GRC  │      │   Exporter    │                                                                │
   └────────────────┘      │               │      ┌── Scheduler (leader-elected) ──► Job Queue ──┐          │
                           │               │      │                                              ▼          │
                           │   Audit & Log Service │                      Result Ingest (idempotent, batches)│
                           │               │      │                                              │          │
                           │  ┌────────────▼──────▼──────────────────────────────────────────────▼───────┐  │
                           │  │ Metadata Store (PostgreSQL or SQLite)  auto layer │ manual layer │ audit │  │
                           │  └──────────────────────────────────────────────────────────────────────────┘  │
                           └──────────────────────────────▲────────────────────▲─────────────────────────┘
                                                          │ jobs/rules (pull)  │ results (outbound only)
                                    ┌─────────────────────┴───────┐   ┌────────┴──────────────────────────┐
                                    │ Central Scan Workers        │   │ Pipedex Agent (in source network)    │
                                    │ (default, §3.5.1)           │   │ only where required (§3.5.1)      │
                                    ├─────────────────────────────┤   ├───────────────────────────────────┤
                                    │ Scan Engine: sampler, regex │   │ same Scan Engine and connectors,  │
                                    │ matcher, coverage, budgets  │   │ local credentials, local buffer   │
                                    │ Connector plug-ins          │   │                                   │
                                    └──────────────┬──────────────┘   └───────────────┬───────────────────┘
                                                   │ read-only, sampled                │ read-only, sampled
                                                   ▼                                   ▼
                          Scanned systems: SQL │ NoSQL │ Graph │ Vector │ Warehouse │ Object storage │ Pipelines
```

#### 2.4.2 Components

| Component | Responsibility | Main requirements |
|---|---|---|
| **Web UI / CLI / REST API** | One API for all clients; UI for definitions, inventory, lineage editor, findings, dashboards | FR-IF-01 to 04, FR-UI-LIN-01 to 19 |
| **AuthN/AuthZ** | Local accounts, optional SSO, four roles, per-category scoping, server-side enforcement | §3.12 |
| **Definition Service** | Three-level categories, Data IDs, records, versions, review workflow, concurrent editing, scope suggestions | §3.1 |
| **Rule Service** | Research-grounded rule generation with an LLM, Research Records, platform bindings and validation | §3.2 |
| **Source & Agent Admin** | Source registration, authentication method (ID/PW, Vault, IAM), agent enrollment and health | §3.3, §3.5.1 |
| **Scheduler** | Cron-driven pipeline (scan → inventory → links → lineage → posture); leader-elected; pins a definition snapshot per run | §3.9, FR-DEF-21 |
| **Job Queue** | Splits work per source/object, leases and retries jobs, back-pressure, per-source isolation | NFR-SCA-03 to 05, NFR-AVL-04 |
| **Scan Engine (worker and agent)** | Random sampling, regex/validator matching (pushdown or client), metadata and attribute collection, budgets, throttling, coverage | §3.4, §3.4.1, §3.6.1 |
| **Connector plug-ins** | One per platform: capability profile, discover, sample, describe, relations, authentication | FR-SCN-09 to 11, §3.3.1 |
| **Result Ingest** | Idempotent, ordered intake of results from workers and agents; writes only the auto layer | FR-AGT-06, 08 |
| **Inventory Service** | Stable asset identity, lifecycle (`active → missing → deleted → purged`), attributes, manual overlay | §3.6, §3.6.1, §3.14 |
| **Lineage Service** | Derives and stores links (declared, parsed, inferred, manual), builds graph, time snapshots, sensitivity propagation | §3.7, FR-POS-01 |
| **Posture Service** | Rule-based findings, retention checks, blast radius, risk score, compliance views, dashboards | §3.14.3, §3.15 |
| **Audit & Log Service** | Tamper-evident audit written in the same transaction as the change; structured operational logs and metrics | §3.13 |
| **Retention Job** | Archival and purge of Pipedex's own data, legal holds | §3.14.1 |
| **Notifier / Exporter** | Alerts, webhooks, SIEM, ticketing, catalog and GRC integrations, OpenLineage/CSV/JSON export | FR-SCH-06, FR-POS-12 |
| **Metadata Store** | PostgreSQL or SQLite behind one persistence layer and one migration set | §3.11 |

#### 2.4.3 Key architectural decisions

| # | Decision | Reason |
|---|---|---|
| AD-1 | **Read-only toward scanned systems**, enforced by operation allowlists, read-only sessions and read-only credentials | Safety in production; trust (NFR-SEC-09 to 11) |
| AD-2 | **Random sampling only**; budgets, throttling and cost estimates in the Scan Engine; no full-scan code path | Low load; practicality (§3.4.1) |
| AD-3 | **Central workers by default; agents only where required**, both running the same Scan Engine and connectors | Simple operation; reach into private networks (FR-AGT-01, 17) |
| AD-4 | **Agents connect outbound only** and hold credentials locally; the server never needs source credentials for them | Security, firewall friendliness |
| AD-5 | **Overlay data model:** auto layer is rebuilt each run; manual layer is stored separately and always wins; conflicts become suggestions | Manual settings are never overwritten (§3.8) |
| AD-6 | **Rule vs. binding split:** one platform-neutral Detection Rule, many platform-specific Pattern Bindings with explicit applicability and coverage | Regexes differ between platforms (§3.2.1) |
| AD-7 | **Research-grounded generation:** LLM output is accepted only with a saved Research Record and per-binding validation | Traceable, reviewable patterns (§3.2.0) |
| AD-8 | **Pinned definition snapshot per run** | Consistent, reproducible runs while users keep editing (FR-DEF-21) |
| AD-9 | **Queue-based, idempotent jobs** with checkpoints and leases; stateless API and workers | Scalability, availability, resumability (§4.7, §4.8) |
| AD-10 | **Single store, two backends:** one schema and ORM for PostgreSQL and SQLite; SQLite limited to single node | Easy start, scalable growth (§3.11) |
| AD-11 | **Audit in the same transaction as the change; fail closed** | Accountability (FR-AUD-07) |
| AD-12 | **Coverage honesty everywhere:** `unknown`, `not evaluated` and `not detected in sample` are separate states from "clean" | Prevents false assurance (FR-PAT-17, FR-SMP-04, FR-POS-13) |
| AD-13 | **No raw data stored by default;** only metadata, aggregates and masked samples cross the boundary | Privacy (NFR-SEC-02, FR-AGT-06) |

#### 2.4.4 Run data flow (daily pipeline)

1. **Scheduler** (leader) starts a run, pins the definition snapshot and active rule bindings, and acquires the run lock.
2. For each source, a **job** is queued to a central worker or the assigned agent. Credentials are resolved at the executor (ID/PW, Vault or IAM).
3. The **Scan Engine** discovers assets from catalogs, collects attributes, then takes bounded random samples and matches them against bindings in the mode the platform allows (pushdown or client).
4. Results (assets, attributes, detections with counts and masked samples, coverage, load figures, pipeline and SQL metadata) go to **Result Ingest**, in idempotent batches, writing to the **auto layer** only.
5. The **Inventory Service** reconciles assets (identity, lifecycle). Only complete scans may mark assets `missing`.
6. The **Lineage Service** derives links from constraints, parsed SQL, pipeline metadata and query history, applies manual links and rejections, builds the graph, and propagates sensitivity.
7. The **Posture Service** evaluates rules and retention checks, updates findings, scores and dashboards.
8. The **Notifier** sends alerts and exports; a **run report** is stored. Suggestions (scope, links, drift) wait in review queues for people to act on.

#### 2.4.5 Trust zones and boundaries

| Zone | Contents | Boundary rules |
|---|---|---|
| **User zone** | Browsers, CLI, API clients | Authenticated, role-checked on the server for every call |
| **Control plane** | Pipedex Server, queue, Metadata Store | No direct access to scanned systems; accessible from agents and workers only through authenticated channels |
| **Scan plane** | Central workers and agents | Holds resolved credentials in memory only; only read operations leave this zone toward sources; only metadata and aggregates return |
| **Source zone** | Scanned storage systems and pipelines | Never written to; owned and changed only by their owners |
| **External services** | LLM/search, Vault, IAM/KMS, SIEM, ticketing | Outbound only; LLM/search receive only definition metadata and research queries (FR-PAT-27) |

#### 2.4.6 Deployment views

| Profile | Topology | Database | Intended use |
|---|---|---|---|
| **Starter** | One container (server, scheduler, worker) plus optional UI | SQLite | Evaluation, pilot, small estates (§3.11) |
| **Standard** | ≥ 2 API instances, ≥ 2 workers, scheduler with leader election, Job Queue | PostgreSQL (replicated) | Production (§4.8) |
| **Distributed** | Standard profile plus agents in private networks, VPCs or on-premises | PostgreSQL | Mixed cloud and on-premises estates, data residency |
| **Restricted/air-gapped** | Standard profile with local LLM and local knowledge base, no external internet | PostgreSQL or SQLite | Regulated environments (FR-PAT-27) |

All profiles can be delivered as container images and Kubernetes manifests/Helm chart; agents can also be installed as a system service.

#### 2.4.7 Extension points

Connectors (new platforms), authentication providers, LLM providers, research sources, notifiers, exporters (e.g., OpenLineage) and attribute definitions (§3.6.1) are plug-in interfaces with versioned contracts (NFR-MNT-01), so new capabilities do not require changes to the core.

#### 2.4.8 Architectural constraints and assumptions

- Python is the assumed implementation language (open question 5); the component boundaries above do not depend on it.
- The job queue may be implemented on the metadata store (PostgreSQL `SKIP LOCKED`-style leasing) for simplicity, or an external broker in large deployments; SQLite deployments use an in-process queue.
- The architecture shall not require any inbound connection to scanned networks and shall run without any public internet access when a local LLM and knowledge base are configured.
