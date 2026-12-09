> Pipedex SRS v0.1 (Draft) · [↑ SRS index](../SRS.md) · [← previous](05-functional-sources-scanning.md) · [next →](07-functional-operations-interfaces.md)

### 3.6 Inventory
| ID | Requirement | Pri |
|---|---|---|
| FR-INV-01 | Pipedex shall maintain an inventory of assets in a uniform model: `source → container (db/schema/bucket) → object (table/collection/label/index/file) → field (column/path/property)`, plus pipeline assets (job, task, topic). | M |
| FR-INV-02 | Each asset shall record: unique stable ID, type, platform, location/URN, owner, description, tags, detected definitions with confidence, first-seen, last-seen, status (`active`, `missing`, `deleted`). | M |
| FR-INV-03 | Assets no longer found shall be marked `missing` and after a configurable grace period `deleted`; history shall be retained, not erased. | M |
| FR-INV-04 | Identity of assets shall be stable across runs (same asset is updated, not duplicated), and rename detection should be attempted. | M |
| FR-INV-05 | Inventory shall be searchable and filterable (by definition, sensitivity, platform, owner, tag) and exportable (CSV, JSON). | M |
| FR-INV-06 | Users shall be able to manually add assets that cannot be scanned. | S |
| FR-INV-07 | Platform-specific asset kinds shall map to the uniform model (e.g., table/collection/node label/index/file → `object`; column/field path/property/payload field → `field`) while preserving native attributes (native type, dialect, index config, vector dimension, partition/key design) in a platform-specific attribute set. | M |
| FR-INV-08 | Each inventory entry shall carry detection **coverage** per definition (FR-PAT-17) and the scan layers/mode used, so users can distinguish "clean" from "not checked". | M |

### 3.6.1 Metadata and configuration attributes

Knowing *that* an asset holds a data item is not enough to judge its impact. Users also need to know how fresh the data is, how long it is kept, how big it is, how it is protected and where it lives. Pipedex shall therefore hold a set of **metadata and configuration attributes** for each inventory item, filled **automatically** by connectors where the platform exposes the information, and **manually** where it does not (or where people know better).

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
| FR-MET-01 | Pipedex shall maintain a **catalog of attribute definitions**: key, label, description, data type (text, number, boolean, timestamp, duration, enum, list), unit, allowed values, validation rule, applicable asset levels (source, container, object, field, pipeline job) and platforms, and whether the value may be collected, entered manually, or both. The built-in groups above are provided; Admins can add custom attributes without code changes. | M |
| FR-MET-02 | Attribute values shall be attachable at every inventory level (source, container, object, field, pipeline job) and optionally inherited from a parent (e.g., retention set on a bucket applies to its files) with the origin of the value shown. | M |
| FR-MET-03 | Each connector shall declare in its Platform Capability Profile (FR-PAT-09) which attributes it can collect and by which method, and shall collect them during the metadata layer of a scan (FR-SCN-02) using read-only calls: system catalogs and statistics, cloud/management APIs, object metadata, configuration endpoints, and, for pipelines, orchestrator run history. | M |
| FR-MET-04 | **Last write timestamp** shall be collected with the best available method and the method shall be stored with the value: (1) native modification time from the platform (object `LastModified`, table last-altered/DML time, partition/segment times, oplog or commit time); (2) catalog statistics (approximate); (3) opt-in **bounded** lookup of the newest value, allowed only when it can be answered from an index, partition metadata or the newest partition/segment (e.g., newest-first index read with `LIMIT 1`), never by scanning a table; otherwise the value is estimated from the random sample and marked `approximate (lower bound)`; (4) manual entry. Costly or load-heavy methods are off by default and enabled per source. | M |
| FR-MET-05 | **Retention and lifecycle configuration** shall be collected where the platform exposes it (TTL, partition expiration, lifecycle rules, table retention, topic `retention.ms`, backup retention) and normalized into a duration plus disposal action. This is the evidence used by FR-RET-10/11. | M |
| FR-MET-06 | Every value shall record its **provenance and quality**: value, unit, origin (`collected` or `manual`), collection method, as-of time (when it was true in the source), collected-at time, confidence (`exact`, `approximate`, `estimated`), connector/agent and version, or the user who entered it. | M |
| FR-MET-07 | **Manual entry** (stored only in Pipedex's own metadata store; it never changes the source system, NFR-SEC-09) shall be possible for any attribute, at any level, through the UI, CLI/API, and bulk import (CSV/YAML/JSON), by Reviewer and above (§3.12). Manual entries carry a mandatory author, an optional note/source (ticket, document, contract) and an optional **review-by date**. | M |
| FR-MET-08 | Manual values are **protected** (§3.8): a later scan never overwrites them. When a collected value differs from a manual one, Pipedex keeps the manual value as effective, stores the collected value next to it, and raises a **drift suggestion** (FR-MAN-03). Users can accept the collected value, keep the manual one, or release the field to auto-management (FR-MAN-05). | M |
| FR-MET-09 | The **effective value** of an attribute is the manual value if present, otherwise the latest collected value, otherwise inherited, otherwise `unknown`. The UI and API shall always show which of these applies. `unknown` and `not collected` shall be distinct from "none" or "false" (consistent with FR-PAT-17). | M |
| FR-MET-10 | Manual values that pass their review-by date, and collected values older than a configurable freshness limit, shall be flagged **stale** and listed in a review queue. | S |
| FR-MET-11 | Pipedex shall keep a **history** of numeric and timestamp attributes (size, row count, last write, retention) per run, so trends (growth, stalled updates, configuration changes) can be shown, subject to retention rules (§3.14.1). Changes in configuration attributes (e.g., encryption turned off, retention shortened) shall be recorded as change events and may trigger notifications (FR-SCH-06). | S |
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
| FR-LIN-01 | Pipedex shall derive interconnections automatically from: declared constraints (FKs), SQL parsing (views, CTAS, INSERT…SELECT, stored procedures), warehouse query history, orchestrator DAG/task I/O, dbt manifests, Kafka producers/consumers, and (optionally) value-overlap/name-similarity heuristics. | M |
| FR-LIN-02 | Each interconnection shall have: source, target, relation type, **origin** (`manual` / `declared` / `parsed` / `inferred`), confidence, evidence reference, first-seen, last-seen. | M |
| FR-LIN-03 | Users shall be able to add, confirm, reject and edit interconnections manually. Rejected inferred links shall stay rejected on later runs. | M |
| FR-LIN-04 | Pipedex shall generate a lineage graph at asset level and, where SQL parsing allows, at field (column) level. | M |
| FR-LIN-05 | Lineage shall support upstream/downstream traversal with depth limit, and "where does definition X flow?" queries. | M |
| FR-LIN-06 | Lineage shall be time-aware: each run produces a snapshot or deltas so users can see what changed. | S |
| FR-LIN-07 | Lineage shall be exportable to JSON, GraphML/DOT, and OpenLineage-compatible format, and viewable in a web UI graph view. | S |

### 3.8 Preservation of manual configuration
This is a core requirement: automated processing must never silently overwrite human decisions.

| ID | Requirement | Pri |
|---|---|---|
| FR-MAN-01 | Every record (definition, pattern, source setting, asset attribute, interconnection) shall carry **provenance** per field: `manual` or `auto`, with actor and timestamp. | M |
| FR-MAN-02 | Automated processes shall **never modify, delete or override** a field with `manual` provenance. They may only add suggestions alongside it. | M |
| FR-MAN-03 | When an auto-detected value conflicts with a manual value, Pipedex shall keep the manual value and record the conflict as a reviewable **suggestion/drift** item. | M |
| FR-MAN-04 | Manual records shall not be deleted when their asset becomes `missing`; they stay and are flagged. | M |
| FR-MAN-05 | Users may explicitly *release* a manual field back to auto-management. | S |
| FR-MAN-06 | Auto-managed records shall be fully re-derivable on each run; manual overlays are stored separately (overlay model) so a re-scan can replace the auto layer without touching the manual layer. | M |
| FR-MAN-07 | Declarative config files edited by humans (e.g., YAML in Git) shall be treated as manual, and the system shall not rewrite them. | M |
| FR-MAN-08 | Manual overrides include: asset descriptions/owners/tags/classification, "ignore this asset/field", forced or suppressed definition on a field, manual patterns, manual and rejected interconnections. | M |
