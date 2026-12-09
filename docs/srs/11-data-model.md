> Pipedex SRS v0.1 (Draft) · [↑ SRS index](../SRS.md) · [← previous](10-non-functional-requirements.md) · [next →](12-processing-rules.md)

## 5. Data Model

This section defines the logical data model of Pipedex's own metadata store (§3.11). It covers entities, keys, relationships, provenance and lifecycles. Physical details (column types, indexes) are decided at design time within the rules in §5.7.

### 5.1 Modelling principles

| # | Principle | Source |
|---|---|---|
| DM-1 | **Overlay model:** every mutable business field has an `auto` value (rebuilt by runs) and an optional `manual` value (set by people, never touched by automation). Effective value = `manual` ?? `auto` ?? inherited ?? `unknown`. | §3.8, FR-MAN-06, FR-MET-09 |
| DM-2 | **Provenance everywhere:** each value records origin (`manual`/`auto`/`inherited`), actor (user or system principal), method, and timestamps. | FR-MAN-01, FR-MET-06 |
| DM-3 | **Stable identifiers:** Data IDs, asset IDs and link keys never change and are never reused. Names and locations are attributes, not keys. | FR-DEF-02, FR-INV-04 |
| DM-4 | **Versioned definitions and rules:** changes create new immutable versions. Runs reference versions through a pinned snapshot. | FR-DEF-12, FR-DEF-21 |
| DM-5 | **Soft delete and history:** records are retired through status fields; history is kept until the retention job purges it. | §3.14 |
| DM-6 | **No raw scanned values:** only metadata, counts, ratios, hashes where needed and masked samples are stored. | NFR-SEC-02 |
| DM-7 | **Unknown is a value:** coverage, attributes and findings have explicit `unknown`/`not evaluated` states. | FR-PAT-17, FR-POS-13 |
| DM-8 | **Portable:** one schema runs on PostgreSQL and SQLite; UTC timestamps; JSON for flexible structures. | FR-DB-03, FR-AUD-14 |

### 5.2 Overview (entity relationships)

```
 DEFINITIONS                         RULES & RESEARCH                        SOURCES
 Category L1 ─┐                      ResearchRecord ──┐                      Agent 1──* Source ──1 AuthConfig
 Category L2 ─┼─ DataDefinition ───► DetectionRule ───┼─► PatternBinding ◄── PlatformProfile (per connector)
 (3 levels)   │   1─* DefinitionVersion               │      (platform/dialect, mode, status)
              │   1─* Comment / ReviewRecord          │
 Regulation ──┘   *─* (via DefinitionRegulation)      │         Run ── pins ──► DefinitionSnapshot
 Suggestion ◄──── (scope, link, drift) from runs      │          │
                                                      │          ▼
 INVENTORY                                           SCANNING   ScanJob ── ResultBatch (idempotency key)
 Source 1─* Asset (container ▸ object ▸ field; self-reference, kind)
 Asset 1─* AssetVersion (schema/identity history)       Detection (asset × definition × binding × run)
 Asset *─* DataDefinition via Coverage (per run)       Coverage (evaluated / metadata-only / n/a / not-evaluated)
 AttributeDefinition 1─* AttributeValue ─► AttributeHistory

 LINEAGE                              POSTURE                                  GOVERNANCE
 Asset *─* Asset via Link             PostureRule ──► Finding ◄── Exception     User ─ Role ─ CategoryScope
 Link 1─* LinkEvidence / FieldMapping Finding 1─* FindingEvent                  AuditEntry (append-only, hash chain)
 LineageSnapshot (per run, deltas)    RiskScore (per asset, factors)            RetentionPolicy ─ LegalHold ─ RetentionRun
 InheritedClassification (via lineage)                                          Notification / ExportJob
```

### 5.3 Entities

Common fields on every entity unless stated: `id` (internal key), `created_at`, `created_by`, `updated_at`, `updated_by`, `version` (for optimistic concurrency, FR-DEF-13). Fields marked **[O]** follow the overlay model (separate `manual` and `auto` values with provenance).

#### 5.3.1 Definitions

| Entity | Key fields | Notes |
|---|---|---|
| **Category** | `category_id`, `level` (1 or 2), `parent_id`, `code`, `name`, default retention, default regulations, status | Exactly three levels in total (FR-DEF-03); code is part of the Data ID |
| **DataDefinition** (Level 3 item) | `data_id` (e.g., `PII.CONTACT.EMAIL`, unique, never reused), `category_id`, `name`, `definition`, `description`, `examples[]` (value, note, locale), `potential_mismatches[]` (value, note, confused_with_data_id), `retention` (duration, start_event, disposal_action, origin: own/inherited), `sensitivity`, `owner`, `name_hints[]`, `applicable_types[]`, `locale`, `status` (`draft`/`in_review`/`active`/`deprecated`/`retired`), `tags[]`, `current_version` | Fields in §3.1.2; most are **[O]**-capable when suggestions touch them |
| **DefinitionVersion** | `data_id`, `version_no`, full field snapshot (JSON), `change_reason`, `author`, `reviewer`, `state` | Immutable; supports diff and restore |
| **Regulation** | `regulation_id`, `name`, `jurisdiction`, `clause_ref`, `requirement_text`, `url` | Controlled vocabulary (FR-DEF-08) |
| **DefinitionRegulation** | `data_id`, `regulation_id`, `note` | Many-to-many |
| **Comment / ReviewRecord** | `target_type`, `target_id`, `author`, `body`, `mentions[]`, `decision` (`approve`/`reject`/`request_changes`), `reason` | FR-DEF-16, 17 |
| **Suggestion** | `suggestion_id`, `kind` (`scope_expand`, `scope_reduce`, `mismatch`, `link`, `attribute_drift`, `research_update`), `target_type`, `target_id`, `proposed_value` (JSON), `evidence` (JSON), `run_id`, `status` (`open`/`accepted`/`rejected`/`expired`), `decided_by`, `decided_at` | Rejected suggestions are remembered by a fingerprint |
| **DefinitionSnapshot** | `snapshot_id`, `run_id`, list of (`data_id`, `version_no`, rule/binding versions) | Pinned at run start (FR-DEF-21) |

#### 5.3.2 Rules and research

| Entity | Key fields |
|---|---|
| **ResearchRecord** | `research_id`, `data_id`, `version_no`, `queries[]`, `sources[]` (url/doc, title, publisher, trust level, retrieved_at, content hash, excerpt), `findings`, `derived_spec` (structure, length, charset, checksum, locale variants), `false_positive_risks[]`, `rationale` (pattern part → source), `stale_after`, `llm_model`, `prompt_version`, `cost` (immutable once saved, FR-PAT-24) |
| **DetectionRule** | `rule_id`, `data_id`, `version_no`, `canonical_regex`, `dialect` (RE2 recommended), `validators[]` (checksum, length, keyword proximity), `name_hints[]`, `scope` (types, platform categories), `research_id`, `status` (`draft`/`unresearched`/`approved`/`disabled`), `origin` (`llm`/`manual`) |
| **PatternBinding** | `binding_id`, `rule_id`, `platform_profile_id`, `dialect`, `compiled_pattern`, `mode` (`pushdown`/`client`/`metadata_only`/`not_applicable`), `applicability` (`native`/`translated`/`client_fallback`/…), `validation_result` (corpus results, ReDoS check), `status`, `origin` **[O]** |
| **PlatformProfile** | `profile_id`, `platform`, `connector_version`, `regex_dialect`, `pushdown`, `value_types[]`, `sampling_methods[]`, `scan_layers[]`, `attributes_collectable[]`, `auth_mechanisms` (per method: id_pw/vault/iam) |

#### 5.3.3 Sources, agents and runs

| Entity | Key fields |
|---|---|
| **Source** | `source_id`, `name`, `platform`, `connection_params` (JSON, no secrets), `scan_mode` (`central`/`agent`), `agent_id`, `agent_reason` (`unreachable`/`data_residency`/`policy`), `scope_rules` (include/exclude), `sampling_policy`, `load_budget`, `schedule`, `time_window`, `status` |
| **AuthConfig** | `source_id`, `method` (`id_pw`/`vault`/`iam`), parameters: secret reference (Vault path+key+auth method+namespace) **or** IAM role/identity/external ID **or** encrypted ID/PW blob (envelope-encrypted, write-only) |
| **Agent** | `agent_id`, `name`, `identity` (cert/credential fingerprint), `version`, `status`, `last_heartbeat`, `clock_skew`, `capabilities` |
| **Run** | `run_id`, `trigger` (`schedule`/`manual`/`dry_run`), `started_at`, `finished_at`, `status`, `snapshot_id`, `stats` (assets, detections, errors, load), `report` |
| **ScanJob** | `job_id`, `run_id`, `source_id`, `executor` (worker/agent id), `scope`, `lease_until`, `attempts`, `state`, `load_actual` (queries, rows/bytes read, billed bytes, duration, peak concurrency) |
| **ResultBatch** | `batch_id`, `job_id`, `idempotency_key` (unique), `sequence`, `received_at`, `payload_hash`, `status` |

#### 5.3.4 Inventory

| Entity | Key fields |
|---|---|
| **Asset** | `asset_id` (stable), `urn` (see §5.5), `source_id`, `parent_id`, `kind` (`container`/`object`/`field`/`pipeline_job`/`topic`…), `native_type`, `name`, `path`, `native_ids` (e.g., table OID, object key), `status` (`active`/`missing`/`deleted`/`purged`), `first_seen`, `last_seen`, `missing_since`, `owner` **[O]**, `description` **[O]**, `tags` **[O]**, `ignore` **[O]**, `platform_attrs` (JSON: index/sharding/dimension…) |
| **AssetVersion** | `asset_id`, `valid_from`, `valid_to`, schema/identity snapshot (name, type, path), change type (`created`/`renamed`/`type_changed`/`moved`) |
| **Detection** | `detection_id`, `run_id`, `asset_id` (field level), `data_id`, `binding_id`, `mode`, `hit_ratio`, `ci_low`, `ci_high`, `sample_size`, `confidence`, `masked_samples[]` (own retention, FR-RET-04), `sample_method`, `seed`, `status` (`detected`/`inherited`/`suppressed`/`false_positive`/`out_of_scope`) |
| **DetectionOverride** | `asset_id`, `data_id`, `action` (`force`/`suppress`/`false_positive`), `reason`, `actor` | Manual; protected (FR-MAN-08) |
| **Coverage** | `run_id`, `asset_id`, `data_id`, `status` (`evaluated`/`metadata_only`/`not_applicable`/`not_evaluated`/`partial_budget`/`unavailable`), `mode`, `reason` (e.g., agent offline, auth failed, no safe sampling), `min_detectable_prevalence`, `cumulative_confidence` |

#### 5.3.5 Metadata and configuration attributes

| Entity | Key fields |
|---|---|
| **AttributeDefinition** | `key`, `label`, `group`, `type`, `unit`, `allowed_values`, `validation`, `levels[]`, `platforms[]`, `collectable`, `manual_allowed`, `inheritable`, `built_in` |
| **AttributeValue** | `asset_id`, `key`, `manual_value`, `manual_actor`, `manual_note`, `review_by`, `collected_value`, `collected_at`, `as_of`, `method`, `confidence` (`exact`/`approximate`/`estimated`), `effective_origin` (`manual`/`collected`/`inherited`/`unknown`), `stale` | Manual and collected values stored side by side (FR-MET-08, 09) |
| **AttributeHistory** | `asset_id`, `key`, `run_id`, `value`, `as_of` | Numeric/timestamp attributes and change events (FR-MET-11) |

#### 5.3.6 Lineage

| Entity | Key fields |
|---|---|
| **Link** | `link_id`, `link_key` (hash of source, target, relation type: used for rejection memory), `source_asset_id`, `target_asset_id`, `relation_type`, `origin` (`manual`/`declared`/`parsed`/`inferred`), `confidence`, `state` (`active`/`confirmed`/`rejected`/`stale`), `first_seen`, `last_seen`, `comment` **[O]** |
| **LinkEvidence** | `link_id`, `kind` (constraint, SQL text/ref, DAG task, query history, name similarity), `reference`, `run_id`, `excerpt` |
| **FieldMapping** | `link_id`, `source_field_asset_id`, `target_field_asset_id`, `transformation` (text/SQL), `origin` |
| **LineageSnapshot** | `snapshot_id`, `run_id`, `link_delta` (added/removed/changed), counts (supports time selector, FR-UI-LIN-14) |
| **InheritedClassification** | `asset_id`, `data_id`, `via_path` (list of link ids), `status` (`proposed`/`confirmed`/`rejected`), `run_id` | FR-POS-01 |

#### 5.3.7 Posture and retention findings

| Entity | Key fields |
|---|---|
| **PostureRule** | `rule_id`, `name`, `condition` (over attributes, data items, platform), `severity`, `enabled`, `version`, `owner` |
| **Finding** | `finding_id`, `finding_key` (rule + asset, for dedup), `rule_id`/`type` (including retention findings), `asset_id`, `data_ids[]`, `severity`, `status` (`open`/`acknowledged`/`assigned`/`accepted_exception`/`resolved`/`verified`), `assignee`, `first_seen`, `last_seen`, `evidence` (JSON), `lineage_context` (blast radius summary) |
| **FindingEvent** | `finding_id`, `event` (opened, changed, acknowledged, exception set, resolved, verified), `actor`, `time`, `note` |
| **Exception** | `finding_key`, `reason`, `approved_by`, `expires_at` |
| **RiskScore** | `asset_id`, `run_id`, `score`, `factors` (JSON), `coverage_pct`, `override` **[O]** |

#### 5.3.7a Notification and export

| Entity | Key fields |
|---|---|
| **NotificationRule / NotificationLog** | `channel` (email/Slack/webhook/SIEM/ticket), `filter`, `target`, `last_delivery`, `status` |

#### 5.3.8 Governance, audit and retention

| Entity | Key fields |
|---|---|
| **User** | `user_id`, `login`, `display_name`, `email`, `role` (`user`/`reviewer`/`manager`/`admin`), `status` (`active`/`deactivated`/`pseudonymized`), `auth_type` (`local`/`sso`), `mfa` |
| **CategoryScope** | `user_id`, `category_id`, `permission` (narrowing only, FR-ROL-07) |
| **ApiToken** | `token_id`, `user_id`, `hash`, `expires_at`, `revoked_at` |
| **AuditEntry** | `entry_id`, `time`, `actor_id`/`principal`, `role`, `origin`, `action`, `target_type`, `target_id`, `data_id`, `before`, `after`, `reason`, `correlation_id`, `result`, `prev_hash`, `hash` (append-only, FR-AUD-05, 06) |
| **RetentionPolicy** | `data_class`, `period`, `action` (archive/purge/summarize), `enabled` |
| **LegalHold** | `hold_id`, `scope` (definition/source/asset/time range/system), `reason`, `placed_by`, `placed_at`, `released_at` |
| **RetentionRun** | `run_id`, `dry_run`, `class`, `range`, `counts`, `time` |

### 5.4 Provenance and the overlay model

Each overlay field **[O]** is stored as a pair of layers plus provenance:

```
field:  auto_value, auto_origin(method, run_id, time)
        manual_value, manual_actor, manual_time, manual_note   (NULL when not set)
effective = manual_value  if set
          else auto_value if set
          else inherited / unknown
```

Rules: automated processes write only `auto_*` columns (FR-MAN-02); a differing `auto_value` for a field with a manual value creates a `Suggestion(kind=attribute_drift…)` rather than a change (FR-MAN-03); releasing a field clears the manual layer (FR-MAN-05); deleting an asset never removes manual layers (FR-MAN-04).

### 5.5 Identity and keys

| Concept | Rule |
|---|---|
| **Data ID** | Mnemonic or numeric path code (`PII.CONTACT.EMAIL`), unique, immutable after activation, reserved forever after retirement (FR-DEF-02) |
| **Asset ID / URN** | Internal immutable `asset_id`, plus a descriptive URN `pipedex:<platform>:<source>:<container-path>:<object>[:<field-path>]`. Matching across runs uses native identifiers where available (table OID, object key, collection UUID) and falls back to the path; rename suggestions are raised when a path disappears and a similar one appears (FR-INV-04) |
| **Link key** | Hash of (source asset, target asset, relation type, field mapping if any); remembers manual rejections across runs (FR-LIN-03) |
| **Finding key** | Hash of (rule, asset, data item) for de-duplication across runs |
| **Idempotency key** | `(job_id, batch sequence)` for result batches from workers and agents (FR-AGT-08) |
| **Suggestion fingerprint** | Hash of (kind, target, proposed value) so rejected suggestions are not raised again |

### 5.6 Lifecycles

| Entity | States and transitions |
|---|---|
| **DataDefinition** | `draft → in_review → active → deprecated → retired`; `active ↔ in_review` on edit with review enabled; never hard-deleted once active (FR-DEL-03) |
| **PatternBinding / DetectionRule** | `draft/unresearched → approved → disabled`; regenerated binding stays `draft` until validated (FR-PAT-13, 21) |
| **Asset** | `active → missing → deleted → purged`; `missing/deleted → active` if it reappears; only complete scans may mark `missing` (FR-DEL-04) |
| **Link** | `active` (auto) / `confirmed` (manual) / `rejected` / `stale` (asset deleted) |
| **Suggestion** | `open → accepted | rejected | expired` |
| **Finding** | `open → acknowledged → assigned → resolved → verified`; `accepted_exception` until expiry; reopened if the condition returns (FR-POS-11) |
| **Source / Agent** | `registered → active → paused → removed`; agents also `offline` and `revoked` |
| **Run / ScanJob** | `queued → running → succeeded | partial | failed | cancelled`; jobs retry from checkpoints |
| **User** | `active → deactivated → pseudonymized` |

### 5.7 Storage and portability rules

| ID | Rule |
|---|---|
| DM-R1 | One logical schema and one migration set for PostgreSQL and SQLite (FR-DB-03). Use portable column types; timestamps in UTC; booleans, enums as text with check constraints; large structured content as JSON (JSONB on PostgreSQL, JSON text on SQLite). |
| DM-R2 | Surrogate keys for internal use, unique constraints on business keys (`data_id`, `urn` per source, `idempotency_key`, `link_key`, `finding_key`). |
| DM-R3 | Foreign keys enforced; cascades only for dependent history rows. Business entities are retired by status, not deleted (§3.14.2). |
| DM-R4 | `AuditEntry` is append-only: update/delete blocked by permission or trigger, hash-chained (FR-AUD-06, FR-AUD-15). |
| DM-R5 | High-volume history tables (`Detection`, `Coverage`, `AttributeHistory`, `LineageSnapshot`, `FindingEvent`, logs) are partitioned or time-bucketed by run date to support retention and fast queries (NFR-SCA-07). |
| DM-R6 | Required indexes include: asset by (`source_id`, `status`, `path`), detection by (`data_id`, `run_id`), detection by (`asset_id`, `run_id`), link by source and by target asset (for recursive lineage traversal), finding by (`status`, `severity`), audit by (`time`, `target`, `actor`). |
| DM-R7 | Lineage traversal uses recursive queries (CTE) with depth limits on both databases; where graph size requires it, an adjacency cache or materialized closure table is permitted if it can be rebuilt from `Link` (FR-DB-05). |
| DM-R8 | Masked samples and any sensitive before/after values are encrypted at the column or application level, with keys from KMS/Vault, and have their own retention (FR-RET-04, FR-AUD-12). |
| DM-R9 | Optimistic concurrency via `version` on every editable entity (FR-DEF-13); the manual and auto layers update independently, so a run never conflicts with a user edit. |
| DM-R10 | Export/import uses a backend-neutral format keeping provenance, versions and audit chain (FR-DB-08). |

### 5.8 Expected volumes (reference deployment, NFR-SCA-01)

| Entity | Order of magnitude |
|---|---|
| DataDefinition / versions | 10⁴ / 10⁵ |
| Source / Agent | 10³ / 5×10² |
| Asset (objects + fields) | 2×10⁷ |
| Detection per run (only fields with detections) | 10⁵–10⁶; 13 months of runs retained in detail (§3.14.1) |
| Link / FieldMapping | 10⁶ / 10⁷ |
| AttributeValue | 10⁷–10⁸ (sparse; only populated attributes) |
| Finding / FindingEvent | 10⁵ / 10⁶ |
| AuditEntry | 10⁷ per year |
