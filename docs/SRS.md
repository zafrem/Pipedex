# Lynx — Software Requirements Specification

| Item | Value |
|---|---|
| Version | 0.1 (Draft) |
| Date | 2026-12-09 |
| Status | For review |

## 1. Introduction

### 1.1 Purpose
This document specifies the requirements for **Lynx**, a system that discovers where an organization's internal data lives, inventories it, maps how it is connected, and produces data lineage. The process runs automatically on a schedule and never overwrites configuration that people have set by hand.

### 1.2 Scope
Lynx will:

1. Let users define **internal data definitions** (e.g., "customer email", "national ID", "card number").
2. **Generate regex patterns** for each definition, with LLM assistance.
3. **Scan** storage systems and data pipelines using those patterns.
4. Build an **inventory** of storage assets and pipelines.
5. Define **interconnections** between inventoried assets.
6. Generate **data lineage** from the interconnections.
7. Run steps 3–6 **periodically** (e.g., a daily cron job) without touching manual settings.

Out of scope for v1: remediation or masking of data, access-control enforcement, real-time (streaming) lineage capture, and a full BI-tool lineage integration.

### 1.3 Definitions

| Term | Meaning |
|---|---|
| Data definition (data item) | A Level 3 entry in a three-level category structure (Level 1 domain › Level 2 subcategory › Level 3 item), identified by a stable Data ID (e.g., `PII.CONTACT.EMAIL`), with definition, description, examples, potential mismatches, retention period and relevant regulations |
| Data ID | The unique, stable, never-reused identifier of a data item |
| Potential mismatch | Look-alike data that is not the defined data item; used as negative examples and for false-positive analysis |
| Research Record | The saved, versioned evidence behind a generated pattern: queries, sources, extracted facts, derived format specification, and the rationale linking pattern parts to sources |
| Detection Rule | The platform-neutral rule for a definition: canonical regex, validators (e.g., Luhn), name hints, scope |
| Pattern Binding | The executable form of a Detection Rule for one platform/dialect, with an execution mode and applicability status |
| Platform Capability Profile | A connector's declaration of regex dialect, pushdown support, value types and allowed scan layers |
| Vault / IAM authentication | Two of the three source authentication methods (besides ID/PW): credentials fetched from HashiCorp Vault, or the scanner's own cloud/workload identity used without stored passwords |
| Lynx Agent | A lightweight process deployed near a data source that scans locally and reports results to the Lynx server |
| Coverage | Whether an asset was actually evaluated for a definition, and how (or why not) |
| Metadata/configuration attribute | A described property of an inventory item (e.g., last write timestamp, retention period, size, encryption, region) that is collected automatically or entered manually, with provenance |
| Asset | A scannable object: database, schema, table, column, collection, field, graph label/edge type, vector index, bucket/file, topic, etc. |
| Connector | A plug-in that scans one platform type |
| Inventory | The catalog of assets and their detected data definitions |
| Interconnection | A directed relation between two assets (reads-from, writes-to, derived-from, FK, etc.) |
| Lineage | The graph produced by traversing interconnections |
| Manual | Any value created or edited by a human; contrast with *auto* (system-generated) |
| Run | One execution of the scan → lineage pipeline |

### 1.4 Overview of the workflow

```
Define data ─► Generate patterns (LLM) ─► Scan ─► Inventory ─► Interconnections ─► Lineage
   (manual)       (auto, reviewable)       └───────── scheduled run (cron) ─────────┘
```

### 1.5 Product positioning: between DSPM and data lineage

Lynx sits between two product categories and deliberately combines their strengths.

| | DSPM (Data Security Posture Management) | Data lineage tools | **Lynx** |
|---|---|---|---|
| Core question | *Where is sensitive data and how exposed is it?* | *Where does data come from and where does it go?* | ***Where is sensitive data, how is it kept, and how does it flow, so what is the impact?*** |
| Strength | Discovery, classification, posture checks (encryption, exposure, access) | Dependencies, pipelines, impact analysis | Both, in one model |
| Typical weakness | Assets are isolated: no view of flow, copies or downstream impact | Little knowledge of what the data *is* or how sensitive it is | Not a remediation, DLP, access-control or full BI-lineage product |

What this means for Lynx:

1. **Sensitivity-aware lineage:** lineage edges and paths carry the data items (Data IDs) found at their endpoints, so users see how sensitive data travels.
2. **Lineage-aware posture:** security and retention findings are shown with their context: where the data came from, what copies exist downstream, and what else is affected (blast radius).
3. **Definition-driven:** classification starts from the organization's own three-level data definitions, with retention periods and regulations (§3.1), not only generic built-in classifiers.
4. **Read-only and inventory-first:** Lynx observes, maps and reports; it does not modify systems (§2.3, NFR-SEC-09), enforce access, or remediate. It hands findings to the owners and tools that do.
5. **Human-curated:** automatic discovery is combined with manual metadata and links that automation never overwrites (§3.8).

Out of scope as a consequence: real-time monitoring of data access (DAM/DLP), automated remediation or masking, identity/entitlement governance beyond recorded access attributes, and BI-dashboard-level lineage in v1.

## 2. Overall Description

### 2.1 Users
- **Data steward / governance owner** — defines data definitions, reviews patterns, curates inventory and connections (role: Reviewer, or Manager when also administering users).
- **Platform / data engineer** — registers data sources and credentials, operates the scheduler (role: Admin).
- **Security / compliance analyst** — consumes inventory and lineage for audits and impact analysis (role: User).

### 2.2 Operating environment
- Linux/macOS server or container; runs as CLI, long-lived service, or one-shot job invoked by cron/Kubernetes CronJob.
- Metadata store: **PostgreSQL or SQLite**, selected by configuration (§3.11). Both are supported options; neither is required.
- Network read access to the target systems, either from central scan workers or from Lynx Agents deployed inside the source's network (§3.5.1). The server and agents communicate over outbound-only TLS connections.

### 2.3 Assumptions and constraints
- **Read-only principle:** Lynx never modifies, deletes, masks, moves or writes anything in the storage systems and data pipelines it scans. Every access is read-only (metadata reads, bounded sampling and in-source aggregates). The only data Lynx writes is its own (metadata store, logs, agent buffers). Any change to a scanned system is made by its owners, outside Lynx. See §4.1 (NFR-SEC-01, 09–11).
- Raw data values are not persisted by default; only metadata, match counts and masked samples (see NFR-SEC).
- The LLM provider is pluggable and optional; Lynx must work with hand-written patterns when no LLM is configured.

### 2.4 System architecture

This section describes the architecture the requirements in §3–§4 assume. It is a logical architecture: implementation technology is not fixed (see open questions) but the component boundaries, trust zones and rules below are binding.

#### 2.4.1 Logical view

```
                           ┌──────────────────────── Lynx Server (control plane) ────────────────────────┐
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
                                    │ Central Scan Workers        │   │ Lynx Agent (in source network)    │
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
| **Retention Job** | Archival and purge of Lynx's own data, legal holds | §3.14.1 |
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
| **Control plane** | Lynx Server, queue, Metadata Store | No direct access to scanned systems; accessible from agents and workers only through authenticated channels |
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

## 3. System Features (Functional Requirements)

Priority: **M** = must, **S** = should, **C** = could.

### 3.1 Data definition management
| ID | Requirement | Pri |
|---|---|---|
Defining the initial data is the foundation of every later step: patterns, scanning, inventory and lineage all derive from these entries. They must therefore be structured, complete and carefully governed.

#### 3.1.1 Category structure and Data ID

| ID | Requirement | Pri |
|---|---|---|
| FR-DEF-01 | Data definitions shall be organized in a **three-level category structure**: Level 1 (domain/category, e.g., `PII`), Level 2 (subcategory, e.g., `Contact`), Level 3 (data item, e.g., `Email`). Only Level 3 items are scannable and carry detection rules; Levels 1 and 2 are grouping nodes. | M |
| FR-DEF-02 | Every data item shall have a unique, stable **Data ID** that encodes its position (e.g., `PII.CONTACT.EMAIL`, or a numeric form such as `1.2.003`). IDs shall never be reused; renaming or moving an item shall keep its ID and keep history. | M |
| FR-DEF-03 | The structure shall be exactly three levels. Lynx shall reject deeper nesting. Categories at Levels 1–2 shall be creatable, renamable and movable, and can carry their own default values (e.g., retention, regulations) that Level 3 items inherit unless overridden. | M |
| FR-DEF-04 | Moving, merging or splitting categories and items shall preserve references from rules, detections, inventory and lineage (via Data ID), with a mapping recorded in history. | M |
| FR-DEF-05 | Lynx shall ship an optional starter library of common categories and items (e.g., PII, financial, health, credentials). | C |

#### 3.1.2 Record content

Each Level 3 data item shall be a record with these fields:

| Field | Description | Required |
|---|---|---|
| Data ID | Unique stable identifier (FR-DEF-02) | Yes |
| Category path | Level 1 / Level 2 / Level 3 names | Yes |
| Definition | Precise, short statement of what this data is | Yes |
| Description | Longer explanation: context, where it typically appears, how it is used, format variants, locale differences | Yes |
| Examples | Valid sample values (synthetic or public, never real personal data), optionally with format notes per locale | Yes |
| Potential mismatches | Look-alike or confusable data that is *not* this data item (e.g., an order number resembling a national ID) and typical false-positive causes, with example values and optionally the Data ID it is likely confused with | Yes |
| Retention period | How long the data may or must be kept (duration + start event, e.g., "5 years after contract end"), with disposal action | Yes |
| Relevant regulations | One or more regulations, with jurisdiction and clause references (e.g., GDPR Art. 5(1)(e), PIPA Art. 21) and the requirement they impose | Yes |
| Sensitivity / classification | e.g., public, internal, confidential, restricted | Yes |
| Owner / steward | Responsible person or team | Yes |
| Name hints and applicable types | Typical column/field names and data types (feeds detection scope, FR-PAT-14) | No |
| Locale / country | Where the format applies | No |
| Status | `draft`, `in review`, `active`, `deprecated` | Yes |
| Tags | Free-form | No |

| ID | Requirement | Pri |
|---|---|---|
| FR-DEF-06 | Lynx shall store, validate and version all fields above for each data item. Required fields must be filled before an item can become `active`. | M |
| FR-DEF-07 | Examples and potential mismatches shall be structured lists (value + note) so they can be used directly as positive and negative test cases for pattern generation and validation (FR-PAT-01, 02, 13) and shown in review screens. | M |
| FR-DEF-08 | Retention periods and regulations shall come from controlled vocabularies (managed list of regulations with jurisdiction and clauses; duration units and start events) to allow consistent reporting and filtering. | M |
| FR-DEF-09 | Retention and regulation values on a category shall be inherited by its items and display their origin (inherited or overridden). | S |
| FR-DEF-10 | Examples shall be checked for signs of real personal data (e.g., by running Lynx's own rules) and the user warned before saving. | S |

#### 3.1.3 Interfaces and history

| ID | Requirement | Pri |
|---|---|---|
| FR-DEF-11 | Definitions shall be manageable through the CLI, REST API, web UI, and declarative files (YAML/JSON) suitable for Git, with import/export (including CSV/spreadsheet import for initial bulk loading). | M |
| FR-DEF-12 | Every change shall be recorded in the audit log (§3.13.1: who, when, before/after, reason), and each data item shall keep a full version history that can be compared and restored. | M |

#### 3.1.4 Concurrent multi-user editing

Several stewards will build and maintain the definitions at the same time, so concurrent work must be safe.

| ID | Requirement | Pri |
|---|---|---|
| FR-DEF-13 | Multiple users shall be able to create and edit entries simultaneously without data loss. Concurrent edits to the same record shall be detected by **versioning (optimistic concurrency)**: a save based on an outdated version is rejected or merged, never silently overwritten. | M |
| FR-DEF-14 | Edits shall be merged at **field level**: changes by different users to different fields of the same record merge automatically; changes to the same field raise a conflict that shows both values and lets the user choose or combine. | M |
| FR-DEF-15 | The UI shall show who else is viewing or editing a record (presence) and shall notify a user when the record they are editing was changed by someone else. Soft locks or "edit in progress" indicators are allowed but must not block others permanently (they expire). | S |
| FR-DEF-16 | Lynx shall support a **draft → review → active** workflow: edits can be made in draft, reviewed by a second user, then published. Reviewer assignments, comments, and approval/rejection reasons shall be recorded. Whether review is mandatory shall be configurable per category. | M |
| FR-DEF-17 | Users shall be able to comment on records and fields, and mention other users. | S |
| FR-DEF-18 | Role-based permissions (§3.12) shall apply, optionally scoped per category (e.g., Reviewer for `PII` only, read-only elsewhere); bulk operations (moves, merges, imports) shall be atomic. | M |
| FR-DEF-19 | Concurrent editing shall work on both supported databases (§3.11). On SQLite, writes are serialized but shall remain safe for multiple simultaneous users of a single server instance. | M |

#### 3.1.5 Changing scope, including during scanning

The set of data definitions in scope will change: users add or retire items, and scanning itself reveals gaps and mismatches.

| ID | Requirement | Pri |
|---|---|---|
| FR-DEF-20 | Scope may be expanded or reduced at any time by users (adding, deprecating or retiring items; enabling/disabling items for scanning; limiting an item to certain sources or platforms). | M |
| FR-DEF-21 | A run shall use a **pinned snapshot** of the active definitions and rules, taken when the run starts. Changes made while a run is in progress apply to the next run, so a run stays internally consistent. The snapshot version shall be recorded in the run report. | M |
| FR-DEF-22 | Scanning may **propose scope expansion** as suggestions, not changes: (a) frequently occurring but unmatched value formats or column names that suggest a missing data item; (b) detections frequently confused with another item, suggesting new "potential mismatches" or a split; (c) items matching in unexpected platforms or types, suggesting wider scope. Each suggestion includes evidence (assets, counts, masked samples). | S |
| FR-DEF-23 | Scanning may **propose scope reduction** as suggestions, e.g., items with no detections over N runs, with very low precision (high false-positive marks), or not applicable on any registered platform; users can deprecate, narrow or keep them. | S |
| FR-DEF-24 | Suggestions shall enter a review queue and apply only after a user accepts them (and, where configured, a reviewer approves). Automated processes shall never add, edit, narrow or delete a record or field with `manual` provenance (§3.8). | M |
| FR-DEF-25 | When a definition is changed, deprecated or removed, Lynx shall show the impact (affected rules, bindings, inventory entries, links, lineage) and re-evaluate only the affected assets at the next run. Deprecated items keep their historical detections, and removed scope shall mark detections as `out of scope`, not delete them. | M |
| FR-DEF-26 | Adding an item shall trigger pattern generation (FR-PAT-01) and the new item shall be scanned from the next run, with its first-run results marked "new scope" in the report so that new findings are distinguishable from newly appearing data. | M |

### 3.2 Pattern generation
| ID | Requirement | Pri |
|---|---|---|
| FR-PAT-01 | For each data item, Lynx shall generate one or more regex patterns via an LLM, based on the researched format information (§3.2.0) and the item's record. | M |
| FR-PAT-02 | Generated patterns shall be validated before activation: compile check, ReDoS/backtracking safety check, match against positive examples, non-match against negative examples. | M |
| FR-PAT-03 | Patterns shall support companion validators (checksum, length, keyword proximity, column-name hints) to reduce false positives. | S |
| FR-PAT-04 | Patterns shall carry status: `draft`, `approved`, `disabled`; whether new auto-generated patterns are used immediately or require approval shall be configurable. | M |
| FR-PAT-05 | Users shall be able to write or edit patterns by hand; such patterns are **manual** and protected (see §3.8). | M |
| FR-PAT-06 | Pattern generation shall be re-run only when a definition changes or on explicit request, not on every scheduled run. | M |
| FR-PAT-07 | Only the data item's record content (definition, description, examples, mismatches) and research queries derived from it shall be sent to the LLM or search tools, never scanned data content (see also FR-PAT-27). | M |
| FR-PAT-08 | The LLM provider, model, prompt version and generation time shall be stored with each generated pattern, and linked to its Research Record (FR-PAT-20). | S |

### 3.2.0 Research-grounded generation

The LLM shall not write regexes from memory alone. For each data item, it first **researches** how that data is actually formatted and validated, then generates patterns from what it found, and Lynx **saves the research together with the pattern** so reviewers can see why it looks the way it does.

Research covers: official format specifications and standards (e.g., national ID structure, IBAN, card number ranges and Luhn, phone numbering plans), regulator or vendor documentation, well-known detection libraries and rule sets, and, per target platform, regex-dialect documentation (§3.2.1). Research input is the data item's record (definition, description, examples, potential mismatches, locale), never scanned data.

| ID | Requirement | Pri |
|---|---|---|
| FR-PAT-19 | Pattern generation shall be a two-step process: (1) **research**: the LLM, using search/retrieval tools, gathers format specifications, validation rules, variants, and known false-positive causes for the data item and locale; (2) **generation**: patterns, validators and name hints are produced from that research, not from unsupported recall. | M |
| FR-PAT-20 | Lynx shall save a **Research Record** linked to each generated rule and binding, containing: queries issued, sources consulted (URL/document, title, publisher, retrieval date, version), extracted facts and excerpts, the format specification derived (structure, length, character sets, checksum, locale variants), identified look-alikes/false-positive risks, and the LLM's rationale mapping each part of the pattern to its source. | M |
| FR-PAT-21 | Every generated pattern shall cite at least one source in its Research Record. A pattern with no research (e.g., research unavailable) shall be saved as `draft/unresearched`, flagged, and not auto-activated. | M |
| FR-PAT-22 | Sources shall be classified by trust (official/standard › regulator › vendor/library docs › community/other). Administrators shall be able to configure allowed and blocked sources and a minimum trust level. Retrieved content is treated as untrusted data: it can inform the pattern but can never act as instructions to the LLM or Lynx. | M |
| FR-PAT-23 | Research shall also gather the information needed for the item's record: findings that suggest additions to examples, potential mismatches, retention, or regulations shall be saved as **suggestions** to the definition (never written directly into a manual field, §3.8). | S |
| FR-PAT-24 | The Research Record shall be versioned and immutable once saved. A re-run of research creates a new version, shows a diff against the previous one, and sets a staleness date. Lynx shall flag records whose sources are older than a configurable age or whose source content changed. | S |
| FR-PAT-25 | Reviewers shall see the Research Record next to each pattern, the test results (FR-PAT-13), and the source citations in the UI, CLI and API, and shall be able to approve, reject or request re-research. | M |
| FR-PAT-26 | Platform-specific bindings (§3.2.1) shall be based on the research of that platform's regex dialect and function documentation (e.g., supported syntax, flags, escaping), saved in the same record. | M |
| FR-PAT-27 | Only the data item's record content and research queries derived from it may leave Lynx for web search or an external LLM. In restricted or air-gapped deployments, research shall run against a configured **local knowledge base** (uploaded standards/documents, internal wikis) and a local LLM, with the same Research Record format. | M |
| FR-PAT-28 | Manually written patterns may carry an optional user-supplied Research Record (notes and sources); a pattern with a manual research record is not overwritten by automated research (§3.8). | S |
| FR-PAT-29 | Research and generation cost and usage (queries, tokens, time) shall be logged per item, and a limit shall be configurable. | C |

### 3.2.1 Platform-specific detection (rule vs. binding)

A regex that works on one platform may be unsupported, behave differently, or make no sense on another (different regex dialects, no regex engine at all, typed or binary values, nested documents, vectors). Lynx therefore separates the platform-neutral **Detection Rule** from its platform-specific **Pattern Binding**.

- **Detection Rule** (one per definition): canonical regex, validators (checksum, length), name/metadata hints, applicable data types.
- **Pattern Binding** (one per rule × platform/dialect): the executable form for a platform, its execution mode, and its applicability status.

**Execution modes**

| Mode | Description | Typical platforms |
|---|---|---|
| `pushdown` | Regex runs inside the source (`REGEXP_LIKE`, `~`, `$regex`, `REGEXP_CONTAINS`, ES `regexp` query) | PostgreSQL, MySQL, Oracle, Snowflake, BigQuery, MongoDB, Elasticsearch |
| `client` | Sample is fetched and matched in Lynx's own regex engine | SQL Server, Redis, DynamoDB, Cassandra, object storage, graph property values, vector payloads |
| `metadata-only` | Only names, types, comments, tags are evaluated; no content matching | Platforms or assets where content sampling is forbidden or impossible (e.g., embedding vectors, encrypted/binary fields) |
| `not-applicable` | The rule cannot meaningfully apply to this platform/data type | e.g., a text regex against numeric-only or vector columns |

| ID | Requirement | Pri |
|---|---|---|
| FR-PAT-09 | Each connector shall publish a **Platform Capability Profile**: regex dialect (RE2, PCRE, Java, POSIX, none), pushdown support, supported value types, nested-path support, sampling methods, which scan layers (metadata/content) are allowed, and the authentication mechanisms available for ID/PW, Vault and IAM (§3.3.1). | M |
| FR-PAT-10 | Lynx shall compile each approved Detection Rule into a Pattern Binding per target platform, translating dialect-specific syntax (lookarounds, named groups, Unicode classes, flags, escaping) and marking each binding `native`, `translated`, `client-fallback`, `metadata-only` or `not-applicable`. | M |
| FR-PAT-11 | If a rule cannot be translated or the engine lacks regex support, Lynx shall fall back to `client` mode where permitted; otherwise it shall mark the binding `metadata-only` or `not-applicable`. It shall never run a silently altered or failing pattern. | M |
| FR-PAT-12 | The LLM prompt shall include the target platform profiles so the LLM can produce platform-appropriate variants (e.g., RE2-safe without lookaheads); LLM output is accepted only after passing validation per binding (FR-PAT-13). | M |
| FR-PAT-13 | Each binding shall be validated against a test corpus in the target's representation (e.g., string, number-as-text, JSON path value, byte string) and checked for dialect compile errors and backtracking risk. Failed bindings remain `draft` and are reported. | M |
| FR-PAT-14 | Definitions shall declare scope: applicable data types, platform categories, and name hints, so the scanner skips meaningless combinations instead of producing noise. | M |
| FR-PAT-15 | Users shall be able to override or supply a binding for a specific platform by hand; such bindings are **manual** and protected (§3.8). Automated regeneration shall only produce suggestions for them. | M |
| FR-PAT-16 | Value normalization (decoding, trimming, type-to-text conversion, Unicode normalization, JSON flattening) shall be defined per platform so that equivalent data matches consistently across platforms. | S |
| FR-PAT-17 | Scan results shall record the **coverage** of each asset × definition: `evaluated (mode, sample size, confidence)`, `metadata-only`, `not-applicable`, `not-evaluated (reason)`. "Not evaluated" must never be reported as "not found". | M |
| FR-PAT-18 | A coverage report shall show, per definition and platform, which bindings exist and where detection gaps are. | S |

### 3.3 Data source registration
| ID | Requirement | Pri |
|---|---|---|
| FR-SRC-01 | Users shall register sources with: type, connection parameters, credential reference, scan scope (include/exclude lists), sampling policy, and schedule override. | M |
| FR-SRC-02 | Credentials shall be stored only as references to a secret manager (Vault or identity-based) or encrypted at rest; never in plain text or logs (see §3.3.1). | M |
| FR-SRC-03 | Lynx shall provide a "test connection" operation reporting reachability, authentication success and privilege adequacy. | M |

#### 3.3.1 Storage system authentication

Every storage system connector shall support **three authentication methods**, selectable per source:

| Method | Description |
|---|---|
| **ID/PW** | Username and password (or equivalent static credential such as an API key or token) |
| **HashiCorp Vault** | Credentials are fetched from Vault at scan time: static secrets (KV v1/v2) or **dynamic secrets** (Vault database/cloud secrets engines, with leases) |
| **IAM-based** | Identity of the Lynx worker or agent (cloud IAM role, service account, managed identity or workload identity) is used to authenticate, with no stored password |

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
| FR-AUTH-05 | **Vault:** Lynx shall authenticate to Vault using AppRole, Kubernetes auth, JWT/OIDC, cloud IAM auth methods, or a token, and shall support Vault Enterprise namespaces, TLS (including custom CA), and configurable secret paths, keys and engine mounts. | M |
| FR-AUTH-06 | **Vault dynamic secrets:** Lynx shall request a short-lived credential per scan (Vault, not Lynx, creates and removes the account in the source; the Vault role used shall grant read-only rights, FR-AUTH-14), renew its lease while the scan is running, and **revoke it when the scan ends** or fails. Credentials shall be held in memory only. | M |
| FR-AUTH-07 | **Vault static secrets:** Lynx shall re-read the secret on each run (or when authentication fails), so that rotated secrets are picked up without restart or reconfiguration. Only a reference (path and key) is stored in Lynx. | M |
| FR-AUTH-08 | **IAM:** the worker or agent shall obtain and refresh temporary credentials or tokens automatically (e.g., STS, token refresh, IAM auth tokens with a short lifetime), supporting role assumption across accounts/projects/tenants with an external ID where applicable. No long-lived keys shall be needed. | M |
| FR-AUTH-09 | For central workers and for agents alike, the IAM identity is that of the process that runs the scan (worker/agent identity). Different sources may use different identities, and the identity used shall be visible in source settings and run logs. | M |
| FR-AUTH-10 | Secrets, tokens and resolved credentials shall never be written to disk, logs, audit entries, error messages or the metadata database, apart from the encrypted ID/PW case (FR-AUTH-04). | M |
| FR-AUTH-11 | Authentication failures (wrong credentials, expired token, denied Vault policy, missing IAM permission) shall be classified and reported clearly, retried with backoff for transient causes, and shown in coverage as `not-evaluated (auth failed)`, never as a clean result. Repeated failures shall be alerted (FR-LOG-10) and shall not lock out the source account through aggressive retry (retry limits). | M |
| FR-AUTH-12 | The test-connection operation (FR-SRC-03) shall verify each method end to end: Vault login and secret read, IAM identity resolution, source login, and read-only privilege check (NFR-SEC-01), reporting which step failed. | M |
| FR-AUTH-13 | Connections to storage systems shall use TLS where the platform supports it, with certificate validation by default and support for custom CA bundles and client certificates. | M |
| FR-AUTH-14 | Credentials shall be least-privileged: Lynx shall document the minimum read-only grants/policies for each platform (and example Vault policies and IAM policies), and warn when a credential has more rights than needed. | S |
| FR-AUTH-15 | Credential rotation shall be supported: replacing an ID/PW or changing Vault/IAM settings shall take effect on the next job without downtime and without losing source history. | M |
| FR-AUTH-16 | Authentication for pipeline and orchestrator sources (Airflow, dbt, Kafka, etc.) shall use the same three methods. | M |
| FR-AUTH-17 | Each connector shall have tests for all three methods against a test double (mock Vault, mock IAM/STS or emulator) in CI (NFR-MNT-02). | S |

### 3.4 Scanning
| ID | Requirement | Pri |
|---|---|---|
| FR-SCN-01 | Lynx shall scan registered storage systems and data pipelines (see §3.5 for supported platforms). | M |
| FR-SCN-02 | Scanning shall have two layers: **metadata** (names, types, constraints, comments, sizes) and **content** (sampled values matched against patterns). | M |
| FR-SCN-03 | Content scanning shall be **random-sample based only**, as specified in §3.4.1, with configurable sample sizes and safe defaults. | M |
| FR-SCN-04 | Scans shall be **incremental** where the platform allows (changed tables/partitions, modified-since). Where change information is unavailable, Lynx samples again as usual; there is no full-scan fallback (§3.4.1). | S |
| FR-SCN-05 | Each match shall record: asset, definition, pattern, hit ratio, confidence score, masked sample, scan ID. Raw values are not stored unless explicitly enabled. | M |
| FR-SCN-06 | Scans shall be resilient: per-asset timeouts, retries with backoff, and continuation when individual assets fail; failures are reported, not fatal to the run. | M |
| FR-SCN-07 | Lynx shall support concurrency limits and rate limits per source. | M |
| FR-SCN-08 | Pipeline scanning shall extract metadata from orchestrators and transformation tools: job/DAG definitions, SQL, mappings, topics, and configs, to identify input and output assets. | M |

### 3.4.1 Random sampling and load-safe scanning

All content scanning in Lynx is done by **random sampling**. Lynx has **no full-scan mode**, and no setting can turn one on. The goal is to learn what data an asset holds with a known level of confidence while putting no meaningful load on production systems.

**Operations that Lynx shall never perform against a source:** full table, collection, index or bucket scans; `SELECT` without a row limit; unbounded `SCAN`/`KEYS`/list-all operations; exporting or dumping data; downloading entire large files; `COUNT(*)`/aggregates over whole large tables; `ORDER BY RANDOM()` (or equivalent) over a whole table; queries expected to read more than the configured budget.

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
| FR-SMP-05 | Confidence shall build up over time through **rotating samples**: each run uses a new seed so successive runs cover different parts, and Lynx keeps aggregated counts (not values) per asset so cumulative coverage and confidence are shown without any one run being heavy. | S |
| FR-SMP-06 | Every source shall have a **load budget**, with defaults: maximum rows/bytes read per run, queries per minute, concurrent sessions (default 1–2), statement timeout (default 30 s), and total scan duration. When any limit is reached Lynx shall stop, report coverage as `partial (budget reached)`, and continue on the next run. | M |
| FR-SMP-07 | Lynx shall **estimate scan impact before running** where the platform allows (query plan, warehouse dry-run bytes, object counts), skip or shrink a query whose estimate exceeds the budget, and show metered cost for pay-per-scan platforms (e.g., bytes billed). | M |
| FR-SMP-08 | Scans shall be **non-intrusive**: read-only, non-locking (no table locks, no long transactions), small page sizes, low-priority sessions or resource groups where available, preferred use of **read replicas/standbys** or snapshots when configured, and a configurable allowed time window (e.g., off-peak) per source. | M |
| FR-SMP-09 | Lynx shall apply **adaptive throttling**: it slows or pauses when source latency or error rates rise (circuit breaker, NFR-AVL-10), honors rate limits and quotas of cloud APIs, and never retries aggressively against a struggling source. | M |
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
| **Agentless (central)** | The Lynx server's scan workers connect directly to the source | Reachable cloud/SaaS databases and warehouses |
| **Agent-based** | A lightweight **Lynx Agent** runs inside the source's network or host (VPC, on-prem, Kubernetes sidecar/job, DB host). It scans locally and sends only results to the server | Private networks, firewalled or on-prem systems, strict data-residency rules, very large data volumes |

The agent hosts the same connectors, pattern bindings and execution modes (§3.2.1) as the central worker. Because the agent is next to the data, `client` mode matching happens locally and raw values never leave the source network.

| ID | Requirement | Pri |
|---|---|---|
| FR-AGT-01 | **Central workers are the default.** A source shall be assigned to an agent (or agent group) only where required, i.e., when the source is not reachable from the server, or data residency/security policy forbids central access or data transfer. The choice is part of the source registration. | M |
| FR-AGT-16 | When registering a source, Lynx shall run a reachability check from the central workers. If it fails, or a policy requires local scanning, Lynx shall recommend and require agent assignment, and shall record the reason (`unreachable`, `data-residency`, `policy`) in the source settings. | S |
| FR-AGT-17 | Both models shall behave identically from the user's perspective (same inventory, coverage, lineage and manual-config rules), so a source can be moved between central workers and an agent without losing history or manual settings. | M |
| FR-AGT-02 | Agents shall connect **outbound only** to the Lynx server (HTTPS/gRPC over TLS) so no inbound firewall opening is needed; the server shall not require direct access to the source. | M |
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

### 3.6 Inventory
| ID | Requirement | Pri |
|---|---|---|
| FR-INV-01 | Lynx shall maintain an inventory of assets in a uniform model: `source → container (db/schema/bucket) → object (table/collection/label/index/file) → field (column/path/property)`, plus pipeline assets (job, task, topic). | M |
| FR-INV-02 | Each asset shall record: unique stable ID, type, platform, location/URN, owner, description, tags, detected definitions with confidence, first-seen, last-seen, status (`active`, `missing`, `deleted`). | M |
| FR-INV-03 | Assets no longer found shall be marked `missing` and after a configurable grace period `deleted`; history shall be retained, not erased. | M |
| FR-INV-04 | Identity of assets shall be stable across runs (same asset is updated, not duplicated), and rename detection should be attempted. | M |
| FR-INV-05 | Inventory shall be searchable and filterable (by definition, sensitivity, platform, owner, tag) and exportable (CSV, JSON). | M |
| FR-INV-06 | Users shall be able to manually add assets that cannot be scanned. | S |
| FR-INV-07 | Platform-specific asset kinds shall map to the uniform model (e.g., table/collection/node label/index/file → `object`; column/field path/property/payload field → `field`) while preserving native attributes (native type, dialect, index config, vector dimension, partition/key design) in a platform-specific attribute set. | M |
| FR-INV-08 | Each inventory entry shall carry detection **coverage** per definition (FR-PAT-17) and the scan layers/mode used, so users can distinguish "clean" from "not checked". | M |

### 3.6.1 Metadata and configuration attributes

Knowing *that* an asset holds a data item is not enough to judge its impact. Users also need to know how fresh the data is, how long it is kept, how big it is, how it is protected and where it lives. Lynx shall therefore hold a set of **metadata and configuration attributes** for each inventory item, filled **automatically** by connectors where the platform exposes the information, and **manually** where it does not (or where people know better).

#### Built-in attribute groups

| Group | Example attributes |
|---|---|
| Freshness and activity | **Last data write/save timestamp**, last schema change, creation time, last read/access (where available), update frequency or cadence, last successful load (pipelines: last run, schedule, status, duration) |
| Retention and lifecycle | **Configured retention period**/TTL, partition expiry, lifecycle or archival rule, disposal method, backup retention |
| Volume and growth | Row/document/object count, size in bytes, number of partitions/files, growth rate |
| Protection and resilience | Encryption at rest/in transit, key management (KMS/Vault), backup schedule and last backup, replication/HA, point-in-time recovery, versioning/immutability |
| Access and governance | Owner and steward, access groups/roles, public/external exposure, audit logging enabled, masking or row-level security |
| Location and environment | Region/country, cloud account/project, environment (prod/test/dev), cross-border flag |
| Business context | Purpose, system of record, business criticality, SLA/RPO/RTO, known consumers, cost center |
| Platform-specific configuration | Replication factor, index/sharding setup, vector dimension and metric, storage class, compression, schema registry settings |

| ID | Requirement | Pri |
|---|---|---|
| FR-MET-01 | Lynx shall maintain a **catalog of attribute definitions**: key, label, description, data type (text, number, boolean, timestamp, duration, enum, list), unit, allowed values, validation rule, applicable asset levels (source, container, object, field, pipeline job) and platforms, and whether the value may be collected, entered manually, or both. The built-in groups above are provided; Admins can add custom attributes without code changes. | M |
| FR-MET-02 | Attribute values shall be attachable at every inventory level (source, container, object, field, pipeline job) and optionally inherited from a parent (e.g., retention set on a bucket applies to its files) with the origin of the value shown. | M |
| FR-MET-03 | Each connector shall declare in its Platform Capability Profile (FR-PAT-09) which attributes it can collect and by which method, and shall collect them during the metadata layer of a scan (FR-SCN-02) using read-only calls: system catalogs and statistics, cloud/management APIs, object metadata, configuration endpoints, and, for pipelines, orchestrator run history. | M |
| FR-MET-04 | **Last write timestamp** shall be collected with the best available method and the method shall be stored with the value: (1) native modification time from the platform (object `LastModified`, table last-altered/DML time, partition/segment times, oplog or commit time); (2) catalog statistics (approximate); (3) opt-in **bounded** lookup of the newest value, allowed only when it can be answered from an index, partition metadata or the newest partition/segment (e.g., newest-first index read with `LIMIT 1`), never by scanning a table; otherwise the value is estimated from the random sample and marked `approximate (lower bound)`; (4) manual entry. Costly or load-heavy methods are off by default and enabled per source. | M |
| FR-MET-05 | **Retention and lifecycle configuration** shall be collected where the platform exposes it (TTL, partition expiration, lifecycle rules, table retention, topic `retention.ms`, backup retention) and normalized into a duration plus disposal action. This is the evidence used by FR-RET-10/11. | M |
| FR-MET-06 | Every value shall record its **provenance and quality**: value, unit, origin (`collected` or `manual`), collection method, as-of time (when it was true in the source), collected-at time, confidence (`exact`, `approximate`, `estimated`), connector/agent and version, or the user who entered it. | M |
| FR-MET-07 | **Manual entry** (stored only in Lynx's own metadata store; it never changes the source system, NFR-SEC-09) shall be possible for any attribute, at any level, through the UI, CLI/API, and bulk import (CSV/YAML/JSON), by Reviewer and above (§3.12). Manual entries carry a mandatory author, an optional note/source (ticket, document, contract) and an optional **review-by date**. | M |
| FR-MET-08 | Manual values are **protected** (§3.8): a later scan never overwrites them. When a collected value differs from a manual one, Lynx keeps the manual value as effective, stores the collected value next to it, and raises a **drift suggestion** (FR-MAN-03). Users can accept the collected value, keep the manual one, or release the field to auto-management (FR-MAN-05). | M |
| FR-MET-09 | The **effective value** of an attribute is the manual value if present, otherwise the latest collected value, otherwise inherited, otherwise `unknown`. The UI and API shall always show which of these applies. `unknown` and `not collected` shall be distinct from "none" or "false" (consistent with FR-PAT-17). | M |
| FR-MET-10 | Manual values that pass their review-by date, and collected values older than a configurable freshness limit, shall be flagged **stale** and listed in a review queue. | S |
| FR-MET-11 | Lynx shall keep a **history** of numeric and timestamp attributes (size, row count, last write, retention) per run, so trends (growth, stalled updates, configuration changes) can be shown, subject to retention rules (§3.14.1). Changes in configuration attributes (e.g., encryption turned off, retention shortened) shall be recorded as change events and may trigger notifications (FR-SCH-06). | S |
| FR-MET-12 | Metadata and configuration attributes shall be **searchable, filterable, sortable and exportable** with inventory data (e.g., "objects holding `PII.*` with last write older than 90 days", "unencrypted stores with restricted data", "retention > 5 years"), and shall be selectable as columns in inventory views and reports. | M |
| FR-MET-13 | **Impact view:** lineage and impact analysis (FR-LIN-05, FR-UI-LIN-10) shall display chosen attributes on nodes and paths, and compute simple propagated indicators, for example: effective freshness of a downstream asset limited by its stalest upstream asset; the shortest retention along a path versus the downstream retention; the lowest protection level (encryption, region) found along a path carrying a given data item. | S |
| FR-MET-14 | Attribute-based **findings** shall be definable as rules (Admin/Manager): condition on attributes, data items, and platform, with severity (e.g., "restricted data in a store without encryption at rest", "no write in 30 days for an asset marked daily"). Findings appear in the same review queue as retention findings (FR-RET-12) and respect exceptions with expiry. | S |
| FR-MET-15 | Collection shall be safe and cheap: read-only (NFR-SEC-01, NFR-SEC-09), bounded by per-source limits (FR-SCN-07), skippable per attribute and per source, and return only metadata or aggregates, never data values or samples. Failures to collect an attribute shall be reported as `not collected (reason)` and shall not fail the scan (FR-SCN-06). | M |
| FR-MET-16 | Metadata collection shall work with both central workers and agents (§3.5.1) and all three authentication methods (§3.3.1), and shall run on the same schedule as scanning, with an option for a more frequent, metadata-only run (e.g., hourly freshness checks). | S |
| FR-MET-17 | Attribute definitions, manual values, and bulk imports shall be validated (type, unit, range, allowed values), versioned, and audited (§3.13.1) with before/after values. Admin-only: create, edit or retire attribute definitions and configure collection; Reviewer and above: edit values (§3.12.1). | M |
| FR-MET-18 | Custom attribute definitions and values shall be exportable and importable as declarative files (YAML/JSON), so they can be kept in Git (FR-DEF-11 style), and imported values from files shall be treated as manual. | S |

### 3.7 Interconnections and lineage
| ID | Requirement | Pri |
|---|---|---|
| FR-LIN-01 | Lynx shall derive interconnections automatically from: declared constraints (FKs), SQL parsing (views, CTAS, INSERT…SELECT, stored procedures), warehouse query history, orchestrator DAG/task I/O, dbt manifests, Kafka producers/consumers, and (optionally) value-overlap/name-similarity heuristics. | M |
| FR-LIN-02 | Each interconnection shall have: source, target, relation type, **origin** (`manual` / `declared` / `parsed` / `inferred`), confidence, evidence reference, first-seen, last-seen. | M |
| FR-LIN-03 | Users shall be able to add, confirm, reject and edit interconnections manually. Rejected inferred links shall stay rejected on later runs. | M |
| FR-LIN-04 | Lynx shall generate a lineage graph at asset level and, where SQL parsing allows, at field (column) level. | M |
| FR-LIN-05 | Lineage shall support upstream/downstream traversal with depth limit, and "where does definition X flow?" queries. | M |
| FR-LIN-06 | Lineage shall be time-aware: each run produces a snapshot or deltas so users can see what changed. | S |
| FR-LIN-07 | Lineage shall be exportable to JSON, GraphML/DOT, and OpenLineage-compatible format, and viewable in a web UI graph view. | S |

### 3.8 Preservation of manual configuration
This is a core requirement: automated processing must never silently overwrite human decisions.

| ID | Requirement | Pri |
|---|---|---|
| FR-MAN-01 | Every record (definition, pattern, source setting, asset attribute, interconnection) shall carry **provenance** per field: `manual` or `auto`, with actor and timestamp. | M |
| FR-MAN-02 | Automated processes shall **never modify, delete or override** a field with `manual` provenance. They may only add suggestions alongside it. | M |
| FR-MAN-03 | When an auto-detected value conflicts with a manual value, Lynx shall keep the manual value and record the conflict as a reviewable **suggestion/drift** item. | M |
| FR-MAN-04 | Manual records shall not be deleted when their asset becomes `missing`; they stay and are flagged. | M |
| FR-MAN-05 | Users may explicitly *release* a manual field back to auto-management. | S |
| FR-MAN-06 | Auto-managed records shall be fully re-derivable on each run; manual overlays are stored separately (overlay model) so a re-scan can replace the auto layer without touching the manual layer. | M |
| FR-MAN-07 | Declarative config files edited by humans (e.g., YAML in Git) shall be treated as manual, and the system shall not rewrite them. | M |
| FR-MAN-08 | Manual overrides include: asset descriptions/owners/tags/classification, "ignore this asset/field", forced or suppressed definition on a field, manual patterns, manual and rejected interconnections. | M |

### 3.9 Scheduling and execution
| ID | Requirement | Pri |
|---|---|---|
| FR-SCH-01 | The scan → inventory → interconnection → lineage pipeline shall be runnable as a single command (e.g., `lynx run`) suitable for cron or Kubernetes CronJob, with documented exit codes. | M |
| FR-SCH-02 | Lynx shall also provide an internal scheduler configurable with cron expressions, globally and per source. | S |
| FR-SCH-03 | Stages shall be individually runnable (`scan`, `inventory`, `link`, `lineage`) and resumable after failure. | M |
| FR-SCH-04 | Overlapping runs shall be prevented with a run lock; stale locks shall expire. | M |
| FR-SCH-05 | Each run shall produce a report: duration, assets found/changed/missing, new detections, new/changed links, errors, pending suggestions. | M |
| FR-SCH-06 | Failures and significant changes (e.g., new sensitive data found) shall trigger notifications (email, Slack/webhook). | S |
| FR-SCH-07 | Runs shall be idempotent: re-running with unchanged sources produces no changes in inventory or lineage. | M |
| FR-SCH-08 | Dry-run mode shall show what a run would change without writing. | S |

### 3.10 Interfaces
| ID | Requirement | Pri |
|---|---|---|
| FR-IF-01 | CLI covering all operations. | M |
| FR-IF-02 | Versioned REST API with authentication. | M |
| FR-IF-03 | Web UI: definitions, patterns review, sources, inventory browser, lineage graph, suggestions/drift queue, run history. | S |
| FR-IF-04 | Role-based access with the roles User, Reviewer, Manager and Admin as specified in §3.12. | M |

#### 3.10.1 Linking inventory items to lineage in the UI

Automated discovery will not find every connection, and some it finds will be wrong. The web UI shall therefore let people move directly between an inventory item and its lineage, and create, confirm, correct or reject connections visually. Edits follow the permission model (User: view; Reviewer and above: edit) and the manual-protection rules (§3.8).

| ID | Requirement | Pri |
|---|---|---|
| FR-UI-LIN-01 | Every inventory item (object or field) shall have a **Lineage** view reachable in one click, and every node in the lineage graph shall open the corresponding inventory record, so users can move between the two in both directions. | M |
| FR-UI-LIN-02 | The lineage view shall be an interactive graph centered on the selected item, showing upstream and downstream assets with adjustable depth, direction filter, platform/source filter, and a data-item filter (e.g., "show only paths carrying `PII.CONTACT.EMAIL`"). | M |
| FR-UI-LIN-03 | Each edge shall display its origin (`manual`, `declared`, `parsed`, `inferred`), confidence, relation type, evidence and first/last-seen, with distinct visual styles for each origin and for rejected or unconfirmed links. | M |
| FR-UI-LIN-04 | Reviewers and above shall be able to **create a link** from the UI by (a) dragging from one node to another, (b) using "Add upstream/downstream" on an item with a searchable asset picker (by name, platform, source, Data ID, tag), or (c) from the inventory list with multi-select. They choose the relation type (e.g., reads-from, writes-to, derived-from, copy-of) and may add a comment or evidence link. | M |
| FR-UI-LIN-05 | The UI shall support **field-level mapping**: for a link between two objects, users can open a mapping editor to connect source fields to target fields (including transformations noted as free text or SQL expression), with auto-suggested matches by name and type. | S |
| FR-UI-LIN-06 | A **suggestions inbox** shall list automatically inferred links with evidence and confidence, and allow confirm, reject (remembered, FR-LIN-03), or edit, individually and in bulk. Confirmed links become `manual`. | M |
| FR-UI-LIN-07 | Users shall be able to edit and remove manual links, and reject or hide automatic ones. Automatic links shall not be deleted from the UI; rejection marks them as rejected, and the history is kept (§3.8, FR-LIN-03). | M |
| FR-UI-LIN-08 | The UI shall validate a new link before saving: no duplicates, no self-link, warnings for cycles, type-incompatible endpoints, cross-platform mismatches, and links to `missing` or `deleted` assets. Validation errors explain the reason, and warnings can be overridden with a comment. | M |
| FR-UI-LIN-09 | An **unlinked assets** view shall list inventory items with no upstream or downstream connections (orphans), filterable by platform, owner, sensitivity and detected data item, with direct actions to link or mark as "no lineage expected". | M |
| FR-UI-LIN-10 | The UI shall provide **impact analysis**: from any item, show all downstream assets affected (and upstream sources), with counts, sensitive data items present on the path, and export of the result. | S |
| FR-UI-LIN-11 | For a data item (Data ID), the UI shall show **where it lives and flows**: the inventory items holding it and the lineage paths connecting them. | S |
| FR-UI-LIN-12 | Every UI change shall support undo/redo within the editing session, and shall be applied only when saved. Multiple edits can be saved as one change set with one comment, written atomically (and audited as such, §3.13). | S |
| FR-UI-LIN-13 | Concurrent editing shall be safe: the UI shows when another user edits the same node or link, uses optimistic versioning (FR-DEF-13), and shows the conflict if the underlying link changed in the meantime or by a scheduled run. | M |
| FR-UI-LIN-14 | A **time selector** shall show lineage at a past run, and highlight what changed between two runs (added, removed, changed links), including links lost because assets disappeared. | S |
| FR-UI-LIN-15 | The graph shall remain responsive for large graphs through progressive loading, collapsing and grouping (by container, source or platform), and search within the graph (NFR-SCA-09). | M |
| FR-UI-LIN-16 | Users with the User role shall see the same views read-only, with edit actions hidden or disabled, and the server shall enforce this (FR-ROL-02). | M |
| FR-UI-LIN-17 | The graph shall be exportable as an image/PDF/SVG and in the lineage formats of FR-LIN-07, and each view shall have a shareable link (permission-checked). | S |
| FR-UI-LIN-18 | The lineage editing UI shall be keyboard-operable (an alternative to drag-and-drop through a form) and meet WCAG 2.1 AA. | S |
| FR-UI-LIN-19 | All UI actions shall use the same REST API as other clients (FR-IF-02), so anything possible in the UI can also be scripted. | M |

### 3.11 Metadata store (database)

Lynx keeps its own state (definitions, rules, bindings, inventory, interconnections, lineage, provenance, audit log, run history) in a metadata store. The user chooses **either PostgreSQL or SQLite** by configuration.

| ID | Requirement | Pri |
|---|---|---|
| FR-DB-01 | The database backend shall be selected by a configuration setting (e.g., connection URL `postgresql://…` or `sqlite:///path`) with no code changes. | M |
| FR-DB-02 | Both backends shall support the full functional feature set, including manual/auto layers (§3.8), audit log, lineage queries and run locking. Differences shall be limited to scale and concurrency. | M |
| FR-DB-03 | The persistence layer shall be a single abstraction (ORM/query builder) with one schema definition and one migration set that applies to both backends. Backend-specific SQL shall be isolated and tested. | M |
| FR-DB-04 | Schema migrations shall be versioned, run automatically or on demand (`lynx db migrate`), and be safe to repeat. | M |
| FR-DB-05 | Features that differ between backends (JSON columns, full-text search, recursive queries for lineage traversal, concurrent writers, locking) shall use portable constructs or have per-backend implementations covered by the same tests. | M |
| FR-DB-06 | SQLite mode shall be documented as suited to single-node, small-to-medium, or evaluation deployments. It shall use WAL mode and serialize writes. The server shall refuse to run multiple server instances or concurrent scheduler processes against one SQLite file. | M |
| FR-DB-07 | PostgreSQL mode shall support multi-instance deployments (e.g., multiple API/worker processes, 500 connected agents) using advisory locks or equivalent for run locking (FR-SCH-04). | M |
| FR-DB-08 | Lynx shall provide export/import of the metadata store in a backend-neutral format so users can migrate between SQLite and PostgreSQL without losing provenance, audit history or manual settings. | S |
| FR-DB-09 | Backup/restore procedures for both backends shall be documented. SQLite backups shall use a consistent method (online backup API), not a plain file copy of a live database. | M |
| FR-DB-10 | The CI test suite shall run the full test set against both backends. | M |

### 3.12 User roles and permissions

Lynx has four user types. Roles are cumulative: each role includes everything the previous one can do.

| Role | Summary |
|---|---|
| **User** | Read-only. Can view and search definitions, inventory, interconnections, lineage and reports. Cannot change anything. |
| **Reviewer** | User + **edit**. Can create and edit data definitions, rules, manual overrides, inventory annotations and interconnections, and can review, approve or reject changes and suggestions. |
| **Manager** | Reviewer + **add and manage users**. Can create user accounts and assign the roles User and Reviewer. |
| **Admin** | Manager + full system administration: sources, agents, connectors, LLM/research settings, schedules, database, authentication and all role assignments. |

#### 3.12.1 Permission matrix

● = allowed, ○ = not allowed, ◐ = view only masked or limited content (see FR-ROL-06)

| Capability | User | Reviewer | Manager | Admin |
|---|:-:|:-:|:-:|:-:|
| View definitions, categories, rules, Research Records | ● | ● | ● | ● |
| View inventory, interconnections, lineage, coverage, run reports | ● | ● | ● | ● |
| View detection samples | ◐ | ◐ | ◐ | ◐ |
| Search, filter, export (CSV/JSON/lineage formats) | ● | ● | ● | ● |
| Comment on records | ○ | ● | ● | ● |
| Create/edit categories and data items (all §3.1.2 fields) | ○ | ● | ● | ● |
| Edit/add manual patterns, bindings and research notes | ○ | ● | ● | ● |
| Request or re-run pattern research (FR-PAT-19) | ○ | ● | ● | ● |
| Review: approve / reject definition and pattern changes | ○ | ● | ● | ● |
| Accept / reject scan suggestions (scope, links, mismatches) | ○ | ● | ● | ● |
| Edit inventory annotations (owner, tags, ignore, forced/suppressed definition) | ○ | ● | ● | ● |
| Add / confirm / reject / edit interconnections | ○ | ● | ● | ● |
| View audit log | ○ | ○ | ● | ● |
| Add users | ○ | ○ | ● | ● |
| Deactivate users, reset credentials, change role to User/Reviewer | ○ | ○ | ● | ● |
| Assign Manager or Admin role; manage Managers and Admins | ○ | ○ | ○ | ● |
| Register/edit/delete sources, credentials references, scan scope | ○ | ○ | ○ | ● |
| Manage agents (register, revoke, upgrade) | ○ | ○ | ○ | ● |
| Configure connectors, LLM, research sources, local knowledge base | ○ | ○ | ○ | ● |
| Configure schedules, trigger or cancel runs | ○ | ○ | ○ | ● |
| Configure authentication, notifications, retention of Lynx's own data | ○ | ○ | ○ | ● |
| Manage database settings, migrations, export/import, backup | ○ | ○ | ○ | ● |
| Release a manual field back to auto-management (FR-MAN-05) | ○ | ● | ● | ● |
| Enter/edit metadata and configuration attribute values (FR-MET-07) | ○ | ● | ● | ● |
| Define attributes, attribute rules and collection settings (FR-MET-14, 17) | ○ | ○ | ○ | ● |
| Soft-delete, deprecate or retire records (FR-DEL-01) | ○ | ● | ● | ● |
| Restore soft-deleted records (FR-DEL-10) | ○ | ○ | ● | ● |
| Acknowledge retention findings, record exceptions (FR-RET-12) | ○ | ● | ● | ● |
| Configure retention, legal holds, purge, pseudonymize users (§3.14) | ○ | ○ | ○ | ● |

#### 3.12.2 Requirements

| ID | Requirement | Pri |
|---|---|---|
| FR-ROL-01 | Lynx shall provide exactly the four roles **User**, **Reviewer**, **Manager** and **Admin** with the permissions in §3.12.1; every account has exactly one role. | M |
| FR-ROL-02 | Permissions shall be enforced **on the server** for every interface (web UI, CLI and REST API). Hiding a control in the UI is not sufficient. A denied action returns a clear authorization error and is logged. | M |
| FR-ROL-03 | **Manager** can add users and set their role to User or Reviewer, and can deactivate those accounts; a Manager cannot create, modify or deactivate Manager or Admin accounts, nor raise anyone to Manager or Admin. | M |
| FR-ROL-04 | **Admin** can manage all accounts and roles. The system shall prevent removing, deactivating or demoting the last active Admin. | M |
| FR-ROL-05 | Users shall be created by invitation or direct creation with a one-time credential or SSO link. Self-registration shall be disabled by default. | M |
| FR-ROL-06 | Visibility of detection samples shall follow policy: samples are stored masked (NFR-SEC-02). An Admin can restrict their display further per role or per sensitivity level, or hide them completely. | S |
| FR-ROL-07 | Permissions may be further **scoped by category** (FR-DEF-18): a Reviewer or Manager can be limited to chosen Level 1/2 categories for editing and approving, while keeping read access everywhere. Scoping only narrows permissions and never grants more than the role. | S |
| FR-ROL-08 | **Separation of duties:** an Admin can enable a rule that the author of a change cannot approve their own change (FR-DEF-16); this applies to all roles. | S |
| FR-ROL-09 | Lynx shall authenticate users with local accounts (hashed passwords, optional MFA) and, as an option, with SSO (OIDC/SAML) with role mapping from identity-provider groups. | M |
| FR-ROL-10 | API tokens and CLI credentials shall act with the role of the user who owns them (or lower), be revocable, and be expirable. | M |
| FR-ROL-11 | Agents and scheduled runs are **non-human system principals** with their own narrowly scoped identities (§3.5.1). They are not users and have no role in this section; whatever they write is `auto` and can never change `manual` data (§3.8). All edits made by User-type accounts with edit rights are recorded as `manual`. | M |
| FR-ROL-12 | All account and permission changes (creation, role change, deactivation, failed authorization, login) shall be recorded in the append-only audit log (NFR-SEC-05) with actor, target, before/after and time. | M |
| FR-ROL-13 | Deactivating a user shall revoke sessions and tokens immediately, but keep their name on past audit and provenance records. | M |
| FR-ROL-14 | Role changes shall take effect without requiring a restart, and no later than the user's next request. | S |
| FR-ROL-15 | Both supported databases (§3.11) shall store accounts and roles identically. | M |

### 3.13 Audit and logging

Lynx keeps two distinct records: the **audit log** (who did what to which data, for accountability and compliance) and **operational logs** (how the system is running, for diagnosis). They have different content, retention and access rules.

#### 3.13.1 Audit log

| ID | Requirement | Pri |
|---|---|---|
| FR-AUD-01 | Lynx shall record in the audit log every create, update, delete, move, merge, status change, approval, rejection and restore of: categories, data items and their fields; rules, bindings and Research Records; sources and agents; inventory annotations and overrides; interconnections; suggestions (accepted/rejected); settings; and schedules. | M |
| FR-AUD-02 | Each audit entry shall contain: unique ID, timestamp (UTC, synchronized), actor (user ID and role, or system principal such as scheduler/agent/LLM), actor origin (UI, CLI, API, IP, client/token ID), action, target type and ID (e.g., Data ID), before and after values (field-level diff), reason or comment when given, request/correlation ID, and result (success/denied/failed). | M |
| FR-AUD-03 | Security events shall be audited: logins, logouts, failed logins, MFA events, token creation/revocation, authorization denials, user and role changes (FR-ROL-12), agent registration/revocation, and credential-reference changes. | M |
| FR-AUD-04 | Automated actions shall be audited under their system principal and flagged `auto`; manual actions are flagged `manual` (§3.8). Every run shall record the definition snapshot version, rule versions, connector and agent versions, LLM model and prompt version used, so that any result can be reproduced and explained. | M |
| FR-AUD-05 | Audit entries shall be **append-only**: they cannot be edited or deleted through the application or API by any role, including Admin. Corrections are made by new entries. | M |
| FR-AUD-06 | Audit integrity shall be verifiable: entries are chained with hashes (or signed) so that modification or removal can be detected, and a verification command (`lynx audit verify`) shall report any break. | S |
| FR-AUD-07 | An audited change and its audit entry shall be written in the **same transaction**. If the audit entry cannot be written, the change shall fail (fail closed). | M |
| FR-AUD-08 | The audit log shall be searchable and filterable by time, actor, role, action, target, Data ID, source, result and run, in the UI, CLI and API, and shall show the full change history of any single record. | M |
| FR-AUD-09 | Audit access is limited to Manager and Admin roles (§3.12.1). Reading the audit log is itself audited. | M |
| FR-AUD-10 | The audit log shall be exportable (JSON/CSV) and streamable to external systems (syslog, webhook, SIEM) in near real time, with delivery retry and without duplicates. | S |
| FR-AUD-11 | Audit retention shall be configurable (default: no less than 7 years, to be confirmed; see §3.14.1), with archival to cold storage before removal. Removal of expired entries is only allowed by a documented retention job and is itself recorded. | M |
| FR-AUD-12 | Audit entries shall never contain secrets, credentials, tokens or raw scanned data values. Detection samples appear only masked (NFR-SEC-02), and sensitive field values in before/after diffs shall be masked according to policy. | M |
| FR-AUD-13 | Audit data shall be preserved when a user is deactivated or a record is deleted; names and IDs remain attached to historical entries (FR-ROL-13). | M |

#### 3.13.2 Operational logs

| ID | Requirement | Pri |
|---|---|---|
| FR-LOG-01 | All components (server, API, scheduler, scan workers, agents, connectors, LLM/research client, UI backend) shall emit **structured logs** (JSON) with timestamp, level, component, version, message, and correlation IDs (run ID, job ID, source ID, agent ID, request ID, Data ID where relevant). | M |
| FR-LOG-02 | Standard levels (`DEBUG`, `INFO`, `WARN`, `ERROR`, `FATAL`) shall be supported, configurable globally and per component, and changeable at runtime without restart (Admin). | M |
| FR-LOG-03 | Run logs shall record, per run, source and asset: start/end, duration, execution mode (§3.2.1), rows/documents sampled, counts of detections, coverage results, retries, timeouts, and errors with cause, enabling the run report (FR-SCH-05) to be reconstructed. | M |
| FR-LOG-04 | LLM and research activity shall be logged: model, prompt version, queries, sources fetched, token counts, duration, cost and failures. Prompts or responses containing only item metadata may be kept (linked to the Research Record); no scanned data may appear. | M |
| FR-LOG-05 | Agent logs shall be kept locally on the agent and the key events (start, stop, errors, upgrade, job results, buffering and resend, version mismatch) shall be forwarded to the server. Local logs rotate by size and age. | M |
| FR-LOG-06 | Logs shall never contain passwords, secrets, tokens, connection strings with credentials, or raw data values. Sensitive fields are redacted at the logging layer. Automated tests shall check this for every connector. | M |
| FR-LOG-07 | Log output shall be configurable to stdout (for containers), files with rotation, and syslog/OTLP/forwarders, and logs from agents and workers shall be collectable centrally. | M |
| FR-LOG-08 | Operational log retention is configurable (default 90 days, §3.14.1), independently of the audit log. | S |
| FR-LOG-09 | Errors shall carry actionable information (what failed, on which asset or source, probable cause, retry status), and error classes shall be stable and documented so alerts can be built on them. | S |
| FR-LOG-10 | Lynx shall expose health and metrics endpoints (run duration, success/failure counts, assets scanned, queue depth, agent status, DB latency, audit write failures) in Prometheus/OpenTelemetry format (NFR-MNT-03), and Admins shall be able to configure alerts for failed runs, silent agents, audit write failures and authorization-denial spikes (FR-SCH-06). | S |
| FR-LOG-11 | Logging shall not significantly affect performance: asynchronous writing, bounded buffers, and a defined behavior (drop DEBUG first, never drop audit) under pressure. | S |

#### 3.13.3 Time and storage

| ID | Requirement | Pri |
|---|---|---|
| FR-AUD-14 | All servers and agents shall use UTC timestamps and ISO 8601 format. Agents shall report clock skew, and entries from agents with excessive skew shall be flagged. | S |
| FR-AUD-15 | Audit and operational data shall be stored in the metadata store (§3.11) on both PostgreSQL and SQLite, with the audit table protected from update/delete operations (e.g., permissions, triggers). Large deployments may route operational logs to external log systems instead. | M |

### 3.14 Data retention and deletion handling

This section covers three related topics:

1. **Lynx's own data**: how long Lynx keeps what it stores, and how that data is purged.
2. **Deletion handling**: what happens inside Lynx when something is deleted, whether a definition, a user, a source, or an asset that disappears from a scanned system.
3. **Retention policy awareness**: using the retention periods recorded in the data definitions (§3.1.2) to show and report on how long the data Lynx finds should be kept.

Lynx is a read-only scanner (NFR-SEC-01). It **never deletes or modifies data in scanned systems**; it informs the people who do.

#### 3.14.1 Retention of Lynx's own data

| Data class | Examples | Default retention (configurable) |
|---|---|---|
| Audit log | Change and security events (§3.13.1) | ≥ 7 years, then archive (to be confirmed) |
| Operational logs | Component and run logs (§3.13.2) | 90 days |
| Run history and detections | Per-run scan results, coverage, masked samples | Last 13 months in full; older runs summarized (aggregated), unless pinned |
| Inventory and lineage history | Asset versions, link history, lineage snapshots | Kept while the asset exists, plus 3 years after deletion |
| Definition versions and Research Records | Version history of data items, rules, research | Kept for as long as the item exists, plus 7 years |
| Suggestions and review records | Accepted/rejected suggestions, review comments | 3 years |
| Agent buffers | Pending result batches on agents | Until acknowledged, max. 7 days (NFR-AVL-06) |
| Backups and exports | Metadata store backups, encrypted exports | 35 days (configurable) |

| ID | Requirement | Pri |
|---|---|---|
| FR-RET-01 | Each data class above shall have a configurable retention period (including "keep forever") that an Admin can change, with a minimum enforced for the audit log (FR-AUD-11). Changes are audited. | M |
| FR-RET-02 | Expiry shall be enforced by a scheduled **retention job** that archives or purges data past retention, runs in batches (no long locks, valid for SQLite and PostgreSQL), and records what was removed (counts, class, date range) in the audit log. | M |
| FR-RET-03 | Before purging, Lynx may **summarize** older run data (e.g., per-asset detection counts per month) so trends remain while detailed rows and masked samples are removed. | S |
| FR-RET-04 | Masked samples are the most sensitive stored values and shall have their own, shorter retention (default 30 days, or none if disabled), independent of the rest of the detection record. | M |
| FR-RET-05 | An Admin shall be able to place a **legal hold** on a scope (a definition, source, asset, time range or the whole system). Held data shall not be archived, purged, or compacted until the hold is released. Holds, and their release, are audited. | M |
| FR-RET-06 | Backups and exports shall follow their own retention and be encrypted. When data is purged from the live store, it is considered deleted once backups containing it expire (documented in the runbook); a purge shall never be silently reversed by a restore: after any restore, the retention job shall be re-run to re-apply expired purges. | M |
| FR-RET-07 | A **dry-run** of the retention job shall show what would be removed before it is enabled or changed, and a retention report shall show data volumes per class and growth trends. | S |
| FR-RET-08 | Retention and purge shall work consistently when the store is SQLite or PostgreSQL and when logs are shipped to an external system (the external system's retention is documented as outside Lynx's control). | M |

#### 3.14.2 Deletion handling in Lynx

| ID | Requirement | Pri |
|---|---|---|
| FR-DEL-01 | Deletion of records by users shall be a **soft delete** by default (status `deprecated`/`retired`/`deleted`, hidden from normal views, recoverable), not an immediate removal. Hard deletion (purge) is performed only by the retention job (FR-RET-02) or by an Admin through an explicit purge action that requires a reason and confirmation, and is audited. | M |
| FR-DEL-02 | Before any delete, move or merge, the UI/API shall display the **impact** (affected rules, bindings, inventory entries, links, lineage, open suggestions, users) and require confirmation. Bulk deletions shall be atomic and limited by a configurable size threshold requiring a second confirmation. | M |
| FR-DEL-03 | **Data items:** a data item that has detections or has ever been `active` shall not be hard-deleted; it is deprecated, then retired, keeping its Data ID reserved (never reused, FR-DEF-02), version history and past detections (marked `out of scope`, FR-DEF-25). Items never activated and with no references may be removed by an Admin. | M |
| FR-DEL-04 | **Assets removed from a source:** the lifecycle `active → missing → deleted → purged` applies (FR-INV-03). `missing` after the first scan that does not find it, `deleted` after a configurable grace period (default 14 days) or immediately if confirmed by the source's catalog, and `purged` after the retention period for inventory history (§3.14.1). A scan that did not complete or was `not-evaluated` (agent offline, auth failed) shall **never** cause an asset to be marked `missing`. | M |
| FR-DEL-05 | Links and lineage involving a deleted asset are kept and marked **stale/historical**: they disappear from the current lineage view but remain in the history and time selector (FR-UI-LIN-14). Downstream assets are flagged "upstream deleted". | M |
| FR-DEL-06 | Manual annotations, overrides and manual links on a deleted asset are kept and flagged (FR-MAN-04). If a deleted asset reappears (same identity, e.g., restored table), its previous state and manual settings shall be re-attached automatically. Rename detection shall be offered before treating a drop and a create as two events (FR-INV-04). | M |
| FR-DEL-07 | **Sources:** removing a source stops scanning and sets its assets to `deleted` after confirmation; the user chooses to keep history (default) or schedule a purge of its inventory, detections and masked samples. Credentials and secret references, and the agent's local copies, are deleted at once (FR-AUTH-10). | M |
| FR-DEL-08 | **Agents:** removing an agent revokes its identity, drops its buffered results after warning, and unassigns its sources (which are then reported as `not-evaluated`, FR-AGT-15). | M |
| FR-DEL-09 | **Users:** users are deactivated, not deleted (FR-ROL-13). On a verified erasure request, an Admin can **pseudonymize** the user (replace name, email and profile with a stable pseudonym), which removes personal details while keeping the audit trail and its integrity (FR-AUD-05, FR-AUD-13). | M |
| FR-DEL-10 | **Restore:** a Manager or Admin can restore soft-deleted records within the recovery window (default 90 days), with versions, links and annotations intact. The restore is audited. | M |
| FR-DEL-11 | Deletion shall respect the **manual/auto** rule: automated processes never delete manual records or manual fields (§3.8); they may only suggest. Deletion by retention job applies to the auto layer and to data classes in §3.14.1, and never to manual configuration unless the user deleted it. | M |
| FR-DEL-12 | Deletions that remove the last reference to data in a held scope (FR-RET-05) shall be blocked with a clear message. | M |

#### 3.14.3 Retention-policy awareness of scanned data

The retention period of each data item (§3.1.2) is guidance for the systems Lynx inventories. Lynx surfaces it and helps spot where it may not be met.

| ID | Requirement | Pri |
|---|---|---|
| FR-RET-09 | The inventory shall show, for every asset field with a detected data item, the **applicable retention period and disposal action** and its regulation references (inherited from the data item, FR-DEF-09), with an optional per-asset manual override and justification (e.g., contractual or legal reason). | M |
| FR-RET-10 | Using the metadata attributes of §3.6.1 (FR-MET-04, 05), where the platform provides suitable metadata (e.g., TTL/expiry settings, partition or lifecycle rules, object lifecycle policies, table retention settings, date/timestamp column ranges), connectors shall collect it as **retention evidence** and Lynx shall compare it against the applicable retention period. | S |
| FR-RET-11 | Lynx shall report **retention findings** per asset: `no retention mechanism found`, `configured retention exceeds policy`, `data older than policy observed` (from sampled timestamps or partition dates), `consistent`, or `unknown (insufficient evidence)`. "Unknown" is never reported as "consistent" (as in FR-PAT-17). | S |
| FR-RET-12 | Retention findings shall be listed in a review queue and reports, filterable by data item, regulation, platform, owner and age of the finding, and exportable for owners. Users can acknowledge, assign to an owner, add a note, or mark as an accepted exception with an expiry date. | S |
| FR-RET-13 | Lynx shall **notify owners** (§3.9, FR-SCH-06) of new retention findings and may create a task in an external tracker (webhook/ticket; this writes to the tracker, never to a scanned system) containing asset identifiers and the policy, never data values. | C |
| FR-RET-14 | Per the read-only principle (NFR-SEC-09), Lynx shall never delete, mask or modify data in a scanned system. A deletion decision remains with the system owner. Lynx shall track a requested deletion as a status (`requested`, `confirmed by owner`, `verified by next scan`), and the next scan shall verify the result (e.g., asset or data older than retention no longer present). | S |
| FR-RET-15 | Pipelines and lineage shall be used to show **downstream copies**: for a retention finding or a deleted source asset, Lynx lists the downstream assets that may still hold derived or copied data and need the same handling. | S |
| FR-RET-16 | Changes to a data item's retention period or regulations shall create a new definition version, shall re-evaluate retention findings for affected assets at the next run, and shall show the effect before the change is published (FR-DEF-25). | M |

Permission rules for this section follow §3.12: soft delete, deprecate and retire require Reviewer or above; restore requires Manager or above; retention configuration, legal holds, purge and pseudonymization require Admin. Retention findings are visible to all roles, and acknowledgement or exceptions require Reviewer or above.

### 3.15 Posture-aware lineage (DSPM meets lineage)

This section joins the two halves: security/retention posture (§3.6.1, §3.14.3) and lineage (§3.7). It adds no new collection; it combines what the other sections produce.

| ID | Requirement | Pri |
|---|---|---|
| FR-POS-01 | **Sensitivity propagation:** Lynx shall derive, along lineage links, which data items likely exist downstream of an asset where a data item was detected, and mark them `inherited` (distinct from `detected`) with the path as evidence. Inherited classification is a suggestion-level fact: it never overrides a detected or manual value (§3.8) and can be confirmed, rejected or scanned for. | M |
| FR-POS-02 | **Lineage-aware detection:** a downstream asset with an inherited data item but no detection shall be listed as a verification candidate (e.g., content could not be sampled, was masked, or transformed), prioritizing scans and review. | S |
| FR-POS-03 | **Posture checks** shall be rules over attributes and data items (FR-MET-14), delivered with defaults such as: restricted data without encryption at rest; sensitive data in a public or cross-border location; retention beyond policy; stale or unmanaged copies; missing owner; no backup. Rules are defined, versioned, and managed by Admin/Manager. | M |
| FR-POS-04 | Every finding shall show **lineage context**: upstream sources, downstream copies and consumers, the data items at risk, and a one-click link to the lineage view (FR-UI-LIN-01). | M |
| FR-POS-05 | **Blast radius:** for any asset or finding, Lynx shall compute the set of upstream and downstream assets, systems, owners and data items affected, with counts per platform and sensitivity, available in the UI and API (extends FR-UI-LIN-10). | M |
| FR-POS-06 | **Risk score:** Lynx shall compute a transparent, configurable score per asset (and aggregated per source, owner and data item) from data sensitivity, volume, posture findings, exposure/location, freshness, and lineage reach (number of downstream copies). The formula and weights are visible and adjustable by an Admin, and each score shows its contributing factors. Manual overrides are allowed with a justification and are protected (§3.8). | S |
| FR-POS-07 | **Copy and sprawl detection:** Lynx shall highlight the same data item present in multiple assets, especially where a lineage path is missing (possible untracked copy, supported by FR-UI-LIN-09), and show retention and protection differences between a source and its copies. | S |
| FR-POS-08 | **Compliance view:** a view per regulation (from the data item records, §3.1.2) shall list the assets holding in-scope data, their posture and retention findings, ownership, and coverage gaps (not evaluated assets). It is exportable as an evidence report with timestamps and the definition snapshot version. | S |
| FR-POS-09 | **Dashboards** shall give an overview (by data item, source, platform, owner, regulation): inventory coverage, findings by severity and age, trends over time, top risky assets, orphaned (unlinked) assets, and scan health. | S |
| FR-POS-10 | **Change tracking:** a posture timeline shall show when findings appeared or were resolved, and what changed (new copy, new link, configuration change, scope change), tying posture changes to lineage and definition changes. | S |
| FR-POS-11 | Findings shall have a lifecycle (`open`, `acknowledged`, `assigned`, `accepted exception` with expiry, `resolved`, `verified by next scan`). "Resolved" is set only by an owner's action or confirmed by a later read-only scan, never by Lynx changing the system (NFR-SEC-09). | M |
| FR-POS-12 | Findings, scores and lineage context shall be exportable and pushable to external tools (ticketing, SIEM, catalog, GRC) via API/webhook, containing identifiers and context, never data values (FR-RET-13, FR-AUD-10). | S |
| FR-POS-13 | All posture features shall respect coverage honesty (FR-PAT-17, FR-MET-09): areas that were not evaluated or have unknown attributes are shown as unknown, never as "secure" or "compliant", and dashboards display coverage percentage next to every score. | M |

## 4. Non-Functional Requirements

### 4.1 Security and privacy
| ID | Requirement |
|---|---|
| NFR-SEC-01 | Connectors use read-only access only; Lynx shall refuse or warn if credentials have write privileges. |
| NFR-SEC-09 | **No direct modification of scanned systems.** No Lynx component (server, worker, agent, connector, UI, API, LLM/research step) shall issue a write, DDL, delete, update, administrative or state-changing operation against a scanned storage system or pipeline. This applies equally to manual users: there is no UI, CLI or API function that changes a source system. |
| NFR-SEC-10 | **Technical enforcement in depth:** (a) connectors use an allowlist of read operations (e.g., `SELECT`/`DESCRIBE`/`SHOW`, `find`, `GET`/`LIST`, bounded `SCAN`) and reject anything else before sending; (b) where the platform supports it, sessions are opened read-only (e.g., read-only transactions, read-only replicas, read-only IAM policies); (c) query text is built by Lynx, never from user-supplied or LLM-generated SQL; (d) generated regexes run only inside read queries or in Lynx memory; (e) the documented minimum grants (FR-AUTH-14) contain read permissions only. |
| NFR-SEC-11 | Connector tests in CI shall verify that no write or state-changing call is made (recording test doubles that fail on any non-allowlisted operation), and Lynx shall log the type of each operation executed against a source (not data), so read-only behavior can be audited (§3.13). |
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
| NFR-SCA-05 | Per-source and global concurrency, rate and bandwidth limits shall prevent large scans from overloading a source or the Lynx server (back-pressure); a slow source shall not block other sources (resource isolation, per-source queues). |
| NFR-SCA-06 | Incremental scanning (FR-SCN-04) shall keep the daily run proportional to the amount of **change**, not to total size, when platforms allow it. The complete daily-run time target (NFR-PERF-01) scales with workers: doubling workers shall reduce the duration by at least 1.6x until a bottleneck is reached. |
| NFR-SCA-07 | The metadata store shall handle growth of history (detections per run, snapshots, lineage versions, audit and logs) through partitioning or time-based tables, configurable retention, and archival, so that query times in NFR-PERF-03 stay valid as history grows. |
| NFR-SCA-08 | The server shall support at least 500 agent heartbeats per minute and result batches from 100 agents uploading at once, with batching and compression, without loss. |
| NFR-SCA-09 | Lineage generation shall be incremental (only changed parts recomputed) and parallelizable, and the lineage graph UI shall remain responsive using progressive loading for graphs larger than 10,000 nodes. |
| NFR-SCA-10 | The pattern research/LLM step (§3.2.0) shall scale by queueing and rate-limiting requests to the LLM and search providers and shall not block scanning. |
| NFR-SCA-11 | Lynx shall include a repeatable **load/scale test** (synthetic sources and a fake-asset generator) and publish measured limits per release, for both databases. |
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
| NFR-AVL-07 | **Missed schedules:** if a scheduled run could not start (outage), Lynx shall run it once when service resumes (catch-up) according to a configurable policy (catch-up, skip, or run next window), and shall report the miss. |
| NFR-AVL-08 | **Zero-downtime upgrades:** rolling upgrades of the API and workers shall be possible, with backward-compatible database migrations (expand/contract) and server–agent version compatibility of at least N-1 (FR-AGT-11). |
| NFR-AVL-09 | Liveness and readiness endpoints shall report component health (DB, queue, Vault, scheduler leader), enabling orchestrators to restart or remove unhealthy instances from load balancing. |
| NFR-AVL-10 | Scanning shall protect source availability: circuit breakers stop jobs on a source that shows errors or high latency, with exponential back-off, and automatic resume after recovery. |
| NFR-AVL-11 | Disaster recovery: backups and the encrypted export (FR-DB-08) shall be restorable into a clean environment; an optional cross-region or standby site and a documented, tested DR runbook shall be provided. Restore shall be tested at least once per release. |
| NFR-AVL-12 | Availability shall be measured: Lynx shall expose SLI metrics (request success rate, run completion rate, agent connectivity, queue lag) and an SLO report (FR-LOG-10). |
| NFR-AVL-13 | Planned maintenance shall be announced in the UI and API, and a maintenance mode shall allow read-only operation while writes are paused. |

### 4.9 Practicality for real-world use

Lynx must work in real, untidy environments (legacy systems, partial access, inconsistent data, limited staff time), not only in demos.

| ID | Requirement |
|---|---|
| NFR-PRA-01 | **Safe by default:** with default settings a new source can be scanned in production without noticeable impact (FR-SMP-01 to 09), read-only credentials, small samples, one or two sessions, off-peak preference. |
| NFR-PRA-02 | **Fast time to value:** a first source shall be registered, tested and its inventory visible within one hour of installation using a guided onboarding flow (register → test connection → pilot scan → review → schedule). |
| NFR-PRA-03 | **Incremental rollout:** scanning can be started with one source or a subset of schemas, and widened gradually; each scope has include/exclude rules with wildcards and shows the effect before saving. |
| NFR-PRA-04 | **Noise control:** system and temporary schemas, backup/test copies and known generated tables can be excluded by default rules and by user rules; false-positive feedback (NFR-QUA-02) suppresses repeats; findings are ranked by confidence and sensitivity so teams can act on the most important first. |
| NFR-PRA-05 | **Explainability:** every detection and finding shows why it was raised (rule, validator, sample statistics, masked example, source of the pattern) in plain language, so a reviewer can decide in minutes without extra tools. |
| NFR-PRA-06 | **Tolerance of messy data:** mixed types in a field, nulls, invalid encodings, nested or inconsistent documents, unusual locales and very wide tables shall not fail a scan; they are handled, noted in the run report, and continue (FR-SCN-06). |
| NFR-PRA-07 | **Tolerance of change:** schemas that change, assets that disappear or are renamed during a scan, and sources that go offline shall be handled without failed runs or false deletions (FR-DEL-04). |
| NFR-PRA-08 | **Works with limited access:** where only metadata access is granted, or only a subset of schemas, Lynx still delivers value (inventory, attributes, lineage from metadata) and reports clearly what could not be evaluated. |
| NFR-PRA-09 | **Cost transparency:** the UI and reports show expected and actual costs of scanning and research (cloud bytes billed, LLM tokens), with configurable caps and alerts. |
| NFR-PRA-10 | **Fits existing operations:** runs under cron, Kubernetes CronJob or an existing scheduler; configuration as code (YAML/JSON, Git); standard logging/metrics; single container plus one database for small deployments; documented hardening and upgrade steps. |
| NFR-PRA-11 | **Internationalization:** Unicode throughout, locale-aware formats and data definitions (names, national IDs, addresses, phone numbers in multiple countries and scripts, including CJK), time zones with UTC storage, and an i18n-ready UI (languages to be decided). |
| NFR-PRA-12 | **Supportability:** a redacted diagnostics bundle (versions, config without secrets, recent logs, connector capability and run summaries) can be generated with one command, and error messages say what to do next. |
| NFR-PRA-13 | **Pilot-validated:** before release, Lynx shall be validated on a realistic pilot environment (mixed platforms, at least one large source, one agent-based source) with measured load, detection precision/recall on a labelled sample, and operator effort recorded. |

## 5. Data Model (high level)

```
Category(level 1) 1─* Category(level 2) 1─* DataDefinition(level 3, Data ID)   — exactly 3 levels
DataDefinition fields: definition, description, examples[], potential_mismatches[], retention, regulations[] (→ Regulation vocabulary), sensitivity, owner, status, version
DataDefinition 1─* DefinitionVersion / Comment / ReviewRecord;   Suggestion(scope_expand|scope_reduce, evidence)
Run ─ pinned ─ DefinitionSnapshot(version)
DataDefinition 1─* ResearchRecord(version, queries, sources[url, trust, retrieved_at], findings, derived_spec, rationale, stale_after)
ResearchRecord 1─* DetectionRule / PatternBinding   (every generated pattern cites its research)
DataDefinition 1─* DetectionRule (canonical regex, validators, name hints, scope)
DetectionRule 1─* PatternBinding (platform/dialect, mode, status: native|translated|client-fallback|metadata-only|not-applicable)
PlatformProfile 1─* PatternBinding  (capability profile published by each connector)
Agent 1─* Source   (scan_mode: agentless | agent; agent holds credentials locally)
Source.auth: method (id_pw | vault | iam) + parameters (secret ref / Vault path+auth method / IAM role+identity); never the secret itself, except encrypted ID/PW
Agent 1─* AgentJob / AgentHeartbeat / ResultBatch(idempotency key)
Source 1─* Asset (self-hierarchical: container → object → field; + platform-specific attributes)
Asset *─* DataDefinition   via Detection(scan_id, binding, mode, confidence, hit_ratio, masked_sample)
AttributeDefinition(key, type, unit, levels, platforms, collectable, manual_allowed) 1─* AttributeValue(asset, value, origin: collected|manual|inherited, method, as_of, collected_at, confidence, actor, review_by)
AttributeValue history per run (numeric/timestamp) ; manual and collected values stored side by side (effective = manual ?? collected ?? inherited ?? unknown)
Asset *─* DataDefinition   via Coverage(status: evaluated|metadata-only|not-applicable|not-evaluated, reason)
Asset *─* Asset            via Interconnection(origin, type, confidence, evidence)
Run 1─* Scan / Detection / Interconnection snapshot
All mutable fields: value + provenance(manual|auto) + actor + timestamp
Suggestion(entity, field, proposed_value, reason, status)
AuditLog(entity, actor, action, before, after, time)
```

Design note: the **overlay model** (FR-MAN-06) keeps `auto` and `manual` values in separate layers; the effective value is `manual ?? auto`.

## 6. Key Processing Rules

1. **Run order:** load config → acquire lock → per source: discover → diff against inventory → sample/scan changed assets → update auto layer → extract relations → rebuild auto links → compute lineage → write report → release lock.
2. **Merge rule:** effective = manual if present, else auto. Auto writes target only the auto layer.
3. **Deletion rule:** auto records not seen become `missing` → `deleted` after grace period; manual records are never removed automatically.
4. **Rejection rule:** a manually rejected link or detection is remembered by key and never re-created automatically.

## 7. Acceptance Criteria (summary)

1. A steward creates `PII.CONTACT.EMAIL` with all required fields (definition, description, examples, potential mismatches, retention, regulations). A fourth category level is rejected. Renaming or moving the item keeps its Data ID and its links to detections.
2. Two users edit the same record at once: changes to different fields merge automatically, and a change to the same field produces a conflict that must be resolved, and nothing is silently lost. This works on both SQLite and PostgreSQL.
3. A definition is edited while a run is in progress: the run completes with its pinned snapshot, and the change takes effect on the next run.
4. After several runs Lynx suggests a new item for a frequently seen unmatched format, and suggests deprecating an item with no detections. Neither change applies until a user accepts it, and manual fields are untouched.
5. For a new item (e.g., an IBAN), Lynx researches the format, saves a Research Record with cited sources, retrieval dates and the derived specification, and generates a pattern plus checksum validator whose parts are traced to those sources. A reviewer sees the record beside the pattern. A pattern generated without any research is flagged `unresearched` and is not auto-activated.
6. Given a definition `EMAIL`, an LLM-generated pattern is validated and, once approved, flags email columns in PostgreSQL, fields in MongoDB, properties in Neo4j, payload fields in Qdrant, and columns in Snowflake.
7. After a manual edit of an asset's owner and a manually added link, three consecutive scheduled runs leave both unchanged, and a conflicting auto-detected owner appears only as a suggestion.
8. Re-running with no source changes yields an identical inventory and lineage (idempotence) and a report showing zero changes.
9. A dropped table becomes `missing`, then `deleted`; its manual annotations remain visible.
10. A failing source is reported while other sources complete and the run exits with a documented partial-failure code.
11. A definition whose regex uses a lookahead is compiled as `native` on PostgreSQL, rewritten or marked `client-fallback` for an RE2-only engine, `client` on Redis, and `metadata-only`/`not-applicable` on a vector index. Each outcome appears in the coverage report.
12. A database in a private network with no inbound access is scanned by an agent using only an outbound connection. The server receives detections and metadata but no source credentials and no raw values. If the server is down during the scan, results are uploaded afterwards without duplicates.
13. When an agent goes offline, the affected assets appear as `not-evaluated (agent offline)` and the run reports it, and no assets are marked `missing` because of it.
14. A column on a platform where the rule is `not-applicable` is shown as "not applicable", never as "no sensitive data found".
15. The same install runs unchanged on SQLite and on PostgreSQL by changing only the database URL, and exporting from one and importing to the other keeps all manual settings, provenance and audit history. Starting a second server instance on a SQLite file is refused.
16. Lineage for a view built from two tables shows both upstream edges, at column level where SQL parsing is supported.
17. A User account can browse and export but every edit attempt, in UI, CLI and API, is refused and logged. A Reviewer can edit and approve but cannot add users. A Manager can add a Reviewer but is refused when creating an Admin. Only an Admin can register a source or agent. The last Admin cannot be demoted.
18. A Reviewer edits a retention period: the audit log shows actor, role, origin, time, before/after values and a correlation ID. Attempting to alter or delete that audit entry fails for every role, and `lynx audit verify` detects a row altered directly in the database. If the audit write is forced to fail, the edit is rolled back.
19. After a daily run, the run logs and the audit trail identify the definition snapshot version, rule versions, connector/agent versions and LLM model used. Searching all logs for a test password, token and raw sample value returns nothing.
20. One PostgreSQL source is scanned with ID/PW, a second with credentials from Vault (a dynamic database secret is created for the scan and revoked at its end), and a third (cloud database) with IAM role-based authentication and no stored password. Rotating the Vault secret or password requires no restart. A grep of logs, audit entries and the metadata database finds none of the secrets.
21. A wrong Vault policy or missing IAM permission makes the source show `not-evaluated (auth failed)` with the failing step identified by test-connection, while other sources complete.
22. Killing a worker mid-run results in the job being requeued and completed. Stopping the active scheduler results in another instance taking over within 60 seconds, and only one scheduler runs at a time. During a Vault outage, users can still browse and edit, and only the dependent sources are reported as not evaluated.
23. Doubling the number of workers on the load-test dataset reduces the full-run time by at least 1.6x, and query times stay within NFR-PERF-03 after the history tables have grown by 12 months of simulated runs.
24. From an inventory table, a Reviewer opens the lineage graph in one click, drags a link from a staging table to a warehouse table, picks the relation type, and saves it. The link appears as `manual` and survives three scheduled runs. Opening a node returns to its inventory record. A User sees the graph but cannot edit, and the API refuses edits from that account.
25. A Reviewer confirms one inferred link and rejects another in the suggestions inbox. The next run keeps the confirmed link as `manual` and does not re-create the rejected one. Two users editing the same link at once receive a conflict message, and no edit is lost.
26. The unlinked assets view lists tables with no lineage. Linking one removes it from the list. The impact view for a source table lists all downstream assets and the sensitive data items on the paths.
27. A table is dropped in a source. After the next complete scan it is `missing`, after the grace period `deleted`, and finally `purged` after the history retention period. Its lineage links become historical, downstream assets are flagged, and its manual annotations stay. If the table is recreated, its annotations are re-attached. A scan that was `not-evaluated` (agent offline) never marks any asset `missing`.
28. An Admin sets masked-sample retention to 30 days and places a legal hold on one source. The retention job (dry-run first) removes expired samples everywhere except the held source and records the counts in the audit log. After a database restore, the job removes the already-expired data again.
29. A Reviewer deprecates a data item that has detections. Lynx shows the impact first, the Data ID stays reserved, past detections stay as `out of scope`, and a Manager can restore the item within the recovery window. Only an Admin can purge, and only with a reason.
30. A user is pseudonymized after an erasure request. Their name and email disappear from the UI and exports, and `lynx audit verify` still passes.
31. A column holds `PII.CONTACT.EMAIL` (retention: 5 years after contract end). The inventory shows this policy, and a bucket lifecycle rule of 10 years yields the finding `configured retention exceeds policy`. A source with no available evidence shows `unknown`, not `consistent`. Lynx deletes nothing in either system.
32. For a PostgreSQL table and an S3 bucket, a scan collects last write time (with method and confidence), size and row/object count, and the bucket's lifecycle rule as retention, without reading any data values. For a platform where a value cannot be read, the attribute shows `not collected (reason)`, and the scan completes.
33. A Reviewer enters a retention period and a last-load date for a legacy system that cannot be queried, and adds a ticket reference and a review-by date. Three following scans leave these values unchanged. When a scan later collects a different retention value, it appears as a drift suggestion beside the manual value, which remains effective.
34. A Reviewer filters the inventory for objects holding `PII.*` with last write older than 90 days and no encryption at rest, adds the attributes as columns, and exports the result. In the lineage view of one such object, the downstream stalest-upstream freshness and the shortest retention along the path are displayed.
35. An Admin adds a custom attribute `business_criticality` (enum) for tables and containers. It appears in the UI and API, can be bulk-imported from CSV as manual values, and every change is in the audit log.
36. With a recording test double for each connector, a complete scan run, metadata collection and test-connection run issue only allowlisted read operations. A deliberately injected write or DDL statement is rejected before it is sent. A credential found to have write rights produces a warning. No UI, CLI or API call exists that changes a scanned system, and entering a manual retention period changes only Lynx's own record.
37. `PII.CONTACT.EMAIL` is detected in a source table, and a downstream warehouse table fed by it, but not sampled, shows the item as `inherited` with the lineage path as evidence. It is listed as a verification candidate, and after a scan detects it there, the status becomes `detected`. A rejected inheritance stays rejected.
38. A posture rule "restricted data without encryption at rest" yields a finding on one bucket. The finding page shows upstream sources, downstream copies, owners and the blast radius, with a link to the lineage view. After the owner enables encryption, the next read-only scan marks the finding `verified`. Lynx made no change to the bucket.
39. The dashboard shows a risk score for each source with its factors and its coverage percentage. An asset that was not evaluated is shown as `unknown`, never as compliant.
40. A table with 500 million rows is scanned on a production database replica. The run issues only bounded random-sample queries (e.g., block sampling with `LIMIT`), reads no more than the configured cap, takes no table locks and finishes within its time budget. The report shows sample size, method, seed, confidence and actual load. No setting enables a full scan, and the CI test fails any connector that issues an unbounded query.
41. A field in which 0.2% of values are national IDs is not detected in one run's sample. The result reads `not detected in sample (min. detectable prevalence 1% at 95%)`, not "clean". After several runs with different seeds the cumulative confidence rises and the item may be detected, without any run becoming heavy.
42. When the source latency doubles during a scan, Lynx throttles and then pauses, finishes later, and marks the unread assets `partial (budget reached)`. A warehouse query whose dry-run estimate exceeds the cost cap is skipped and reported.
43. On a fresh installation, an operator registers one PostgreSQL source, runs the pilot scan (queries and estimated load shown), reviews the inventory and schedules the daily run within one hour, with default settings and no manual tuning.

## 8. Open Questions

1. Primary deployment model (self-hosted only, or also SaaS)?
2. Must new LLM-generated patterns require human approval before use (default), or auto-activate?
3. Is column-level lineage required for all platforms in v1, or SQL/warehouse only?
4. Which connectors are the highest priority for the first release?
5. Preferred language/runtime (Python assumed; the metadata store may be PostgreSQL or SQLite, see §3.11)?
6. Regulatory drivers (GDPR, PIPA, HIPAA, PCI) that influence default definitions and retention?
7. Should lineage be pushed to an external catalog (DataHub, OpenMetadata, Atlan) in addition to the built-in view?
8. Are Level 1–2 category names fixed by a company standard, or defined freely by stewards? Should Data IDs be mnemonic (`PII.CONTACT.EMAIL`) or numeric?
9. Which regulations must the controlled vocabulary include at launch (e.g., GDPR, PIPA, HIPAA, PCI DSS, CCPA)?
10. Is the review workflow (FR-DEF-16) mandatory for all categories, or only for sensitive ones?
11. Is real-time collaborative editing (presence, live cursors) needed, or is optimistic versioning with conflict resolution enough?
12. Should pushdown matching be preferred (less data movement, dialect risk) or client-side matching by default (consistent behavior, more data transfer)?
13. For platforms with no content access (e.g., vectors), is metadata-only detection acceptable, or must payload sampling be mandatory?
14. Which canonical regex dialect should the Detection Rule use (RE2 recommended for safety and portability)?
15. Should the agent also run lineage/relation extraction locally (e.g., parsing SQL), or only report raw metadata for the server to process?
16. What agent runtime and footprint is acceptable (single static binary vs. container only)?
17. Which sources count as authoritative for research (standards bodies, regulators, vendor docs), and may the LLM use open web search or only a curated knowledge base?
18. How long before a Research Record is considered stale (e.g., 12 months), and should staleness trigger automatic re-research as a suggestion?
19. Should Reviewers be allowed to deprecate or delete data items and perform bulk category moves/merges, or should those be limited to Managers?
20. May Managers trigger on-demand scan runs, or only Admins?
21. Should Managers be able to manage other Managers, or only Admins (current draft: only Admins)?
22. Is SSO (OIDC/SAML) required at launch?
23. What audit retention period do legal or regulatory requirements demand (draft: 7 years)?
24. Is streaming of audit events to a SIEM required at launch, and which formats (syslog, webhook, OTLP)?
25. Is cryptographic tamper evidence (hash chaining/signing) mandatory, or is database-level protection enough?
26. Which platforms must have IAM-based authentication at launch, and which clouds (AWS, GCP, Azure) are in scope? Are Kerberos/LDAP and mTLS acceptable as the "IAM-equivalent" method on self-hosted systems?
27. Which Vault auth methods and secret engines must be supported first (AppRole, Kubernetes, dynamic database secrets), and is Vault Enterprise (namespaces) in scope?
28. Are the availability targets (99.9% service, RPO 5 min, RTO 30 min) and capacity figures in §4.7 and §4.8 right for the expected deployment, or should they be lowered or raised?
29. Is an active/passive multi-region disaster-recovery setup required, or is backup-and-restore enough?
30. Is a graphical drag-and-drop link editor required for v1, or is a form-based "add upstream/downstream" flow sufficient at first?
31. Is field-level (column) mapping editing required in the UI for v1, or only asset-level links?
32. Should manually created links take effect immediately, or require review/approval like definition changes (FR-DEF-16)?
33. Should Lynx's own retention defaults (§3.14.1) follow a specific legal requirement, e.g., 7 years for audit logs, 13 months for run history?
34. How long should the grace period be before a missing asset becomes `deleted` (draft: 14 days), and is the recovery window (draft: 90 days) right?
35. Is retention evidence collection (TTL, lifecycle rules, timestamp ranges) required for v1, or only displaying the policy per asset?
36. Is integration with a ticketing system (Jira, ServiceNow) wanted for retention findings and deletion requests?
37. Are data subject requests (access, erasure) in scope for Lynx beyond its own user data, given that it stores only masked samples?
38. Which metadata attributes matter most for v1 (draft list: last write timestamp, retention, size/row count, encryption, region, owner)? Which are optional?
39. May Lynx run the opt-in bounded newest-value lookup (index/partition based, FR-MET-04) to determine last write time, or must it rely on catalog metadata and sampling only?
40. Should attribute history be kept for every run, or only changes plus periodic snapshots (storage cost)?
41. Which attribute-based rules/findings should be shipped as defaults (e.g., unencrypted restricted data, stale data, retention above policy)?
42. Which DSPM capabilities are essential for v1 (posture rules, risk scoring, compliance views), and which can wait?
43. Should sensitivity inheritance along lineage (FR-POS-01) be shown by default in views, or only on request?
44. Which external tools should Lynx integrate with first (SIEM, ticketing, GRC, data catalog)?
45. What are the default sample sizes and ceiling per asset (draft: 1,000 values per field, 10,000 rows per object), and what minimum detectable prevalence and confidence level (draft: 1% at 95%) are acceptable?
46. Is it acceptable that rare sensitive data may be missed by sampling (reported with confidence), or does any source or definition require a stricter approach, e.g., exhaustive checking by the system owner outside Lynx?
47. Should scans prefer read replicas or snapshots by default where available, and may Lynx require a replica for large production databases?
48. Which languages must the UI and data definitions support at launch?
49. Should the job queue be built on the metadata store for all profiles, or should an external broker (e.g., Redis, RabbitMQ, a cloud queue) be supported for large deployments?
50. Is a monolithic deployable (one codebase, several roles) preferred over separately deployed microservices for the control plane?
