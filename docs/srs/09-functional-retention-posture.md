> Pipedex SRS v0.1 (Draft) · [↑ SRS index](../SRS.md) · [← previous](08-functional-security-governance.md) · [next →](10-non-functional-requirements.md)

### 3.14 Data retention and deletion handling

This section covers three related topics:

1. **Pipedex's own data**: how long Pipedex keeps what it stores, and how that data is purged.
2. **Deletion handling**: what happens inside Pipedex when something is deleted, whether a definition, a user, a source, or an asset that disappears from a scanned system.
3. **Retention policy awareness**: using the retention periods recorded in the data definitions (§3.1.2) to show and report on how long the data Pipedex finds should be kept.

Pipedex is a read-only scanner (NFR-SEC-01). It **never deletes or modifies data in scanned systems**; it informs the people who do.

#### 3.14.1 Retention of Pipedex's own data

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
| FR-RET-03 | Before purging, Pipedex may **summarize** older run data (e.g., per-asset detection counts per month) so trends remain while detailed rows and masked samples are removed. | S |
| FR-RET-04 | Masked samples are the most sensitive stored values and shall have their own, shorter retention (default 30 days, or none if disabled), independent of the rest of the detection record. | M |
| FR-RET-05 | An Admin shall be able to place a **legal hold** on a scope (a definition, source, asset, time range or the whole system). Held data shall not be archived, purged, or compacted until the hold is released. Holds, and their release, are audited. | M |
| FR-RET-06 | Backups and exports shall follow their own retention and be encrypted. When data is purged from the live store, it is considered deleted once backups containing it expire (documented in the runbook); a purge shall never be silently reversed by a restore: after any restore, the retention job shall be re-run to re-apply expired purges. | M |
| FR-RET-07 | A **dry-run** of the retention job shall show what would be removed before it is enabled or changed, and a retention report shall show data volumes per class and growth trends. | S |
| FR-RET-08 | Retention and purge shall work consistently when the store is SQLite or PostgreSQL and when logs are shipped to an external system (the external system's retention is documented as outside Pipedex's control). | M |

#### 3.14.2 Deletion handling in Pipedex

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

The retention period of each data item (§3.1.2) is guidance for the systems Pipedex inventories. Pipedex surfaces it and helps spot where it may not be met.

| ID | Requirement | Pri |
|---|---|---|
| FR-RET-09 | The inventory shall show, for every asset field with a detected data item, the **applicable retention period and disposal action** and its regulation references (inherited from the data item, FR-DEF-09), with an optional per-asset manual override and justification (e.g., contractual or legal reason). | M |
| FR-RET-10 | Using the metadata attributes of §3.6.1 (FR-MET-04, 05), where the platform provides suitable metadata (e.g., TTL/expiry settings, partition or lifecycle rules, object lifecycle policies, table retention settings, date/timestamp column ranges), connectors shall collect it as **retention evidence** and Pipedex shall compare it against the applicable retention period. | S |
| FR-RET-11 | Pipedex shall report **retention findings** per asset: `no retention mechanism found`, `configured retention exceeds policy`, `data older than policy observed` (from sampled timestamps or partition dates), `consistent`, or `unknown (insufficient evidence)`. "Unknown" is never reported as "consistent" (as in FR-PAT-17). | S |
| FR-RET-12 | Retention findings shall be listed in a review queue and reports, filterable by data item, regulation, platform, owner and age of the finding, and exportable for owners. Users can acknowledge, assign to an owner, add a note, or mark as an accepted exception with an expiry date. | S |
| FR-RET-13 | Pipedex shall **notify owners** (§3.9, FR-SCH-06) of new retention findings and may create a task in an external tracker (webhook/ticket; this writes to the tracker, never to a scanned system) containing asset identifiers and the policy, never data values. | C |
| FR-RET-14 | Per the read-only principle (NFR-SEC-09), Pipedex shall never delete, mask or modify data in a scanned system. A deletion decision remains with the system owner. Pipedex shall track a requested deletion as a status (`requested`, `confirmed by owner`, `verified by next scan`), and the next scan shall verify the result (e.g., asset or data older than retention no longer present). | S |
| FR-RET-15 | Pipelines and lineage shall be used to show **downstream copies**: for a retention finding or a deleted source asset, Pipedex lists the downstream assets that may still hold derived or copied data and need the same handling. | S |
| FR-RET-16 | Changes to a data item's retention period or regulations shall create a new definition version, shall re-evaluate retention findings for affected assets at the next run, and shall show the effect before the change is published (FR-DEF-25). | M |

Permission rules for this section follow §3.12: soft delete, deprecate and retire require Reviewer or above; restore requires Manager or above; retention configuration, legal holds, purge and pseudonymization require Admin. Retention findings are visible to all roles, and acknowledgement or exceptions require Reviewer or above.

### 3.15 Posture-aware lineage (DSPM meets lineage)

This section joins the two halves: security/retention posture (§3.6.1, §3.14.3) and lineage (§3.7). It adds no new collection; it combines what the other sections produce.

| ID | Requirement | Pri |
|---|---|---|
| FR-POS-01 | **Sensitivity propagation:** Pipedex shall derive, along lineage links, which data items likely exist downstream of an asset where a data item was detected, and mark them `inherited` (distinct from `detected`) with the path as evidence. Inherited classification is a suggestion-level fact: it never overrides a detected or manual value (§3.8) and can be confirmed, rejected or scanned for. | M |
| FR-POS-02 | **Lineage-aware detection:** a downstream asset with an inherited data item but no detection shall be listed as a verification candidate (e.g., content could not be sampled, was masked, or transformed), prioritizing scans and review. | S |
| FR-POS-03 | **Posture checks** shall be rules over attributes and data items (FR-MET-14), delivered with defaults such as: restricted data without encryption at rest; sensitive data in a public or cross-border location; retention beyond policy; stale or unmanaged copies; missing owner; no backup. Rules are defined, versioned, and managed by Admin/Manager. | M |
| FR-POS-04 | Every finding shall show **lineage context**: upstream sources, downstream copies and consumers, the data items at risk, and a one-click link to the lineage view (FR-UI-LIN-01). | M |
| FR-POS-05 | **Blast radius:** for any asset or finding, Pipedex shall compute the set of upstream and downstream assets, systems, owners and data items affected, with counts per platform and sensitivity, available in the UI and API (extends FR-UI-LIN-10). | M |
| FR-POS-06 | **Risk score:** Pipedex shall compute a transparent, configurable score per asset (and aggregated per source, owner and data item) from data sensitivity, volume, posture findings, exposure/location, freshness, and lineage reach (number of downstream copies). The formula and weights are visible and adjustable by an Admin, and each score shows its contributing factors. Manual overrides are allowed with a justification and are protected (§3.8). | S |
| FR-POS-07 | **Copy and sprawl detection:** Pipedex shall highlight the same data item present in multiple assets, especially where a lineage path is missing (possible untracked copy, supported by FR-UI-LIN-09), and show retention and protection differences between a source and its copies. | S |
| FR-POS-08 | **Compliance view:** a view per regulation (from the data item records, §3.1.2) shall list the assets holding in-scope data, their posture and retention findings, ownership, and coverage gaps (not evaluated assets). It is exportable as an evidence report with timestamps and the definition snapshot version. | S |
| FR-POS-09 | **Dashboards** shall give an overview (by data item, source, platform, owner, regulation): inventory coverage, findings by severity and age, trends over time, top risky assets, orphaned (unlinked) assets, and scan health. | S |
| FR-POS-10 | **Change tracking:** a posture timeline shall show when findings appeared or were resolved, and what changed (new copy, new link, configuration change, scope change), tying posture changes to lineage and definition changes. | S |
| FR-POS-11 | Findings shall have a lifecycle (`open`, `acknowledged`, `assigned`, `accepted exception` with expiry, `resolved`, `verified by next scan`). "Resolved" is set only by an owner's action or confirmed by a later read-only scan, never by Pipedex changing the system (NFR-SEC-09). | M |
| FR-POS-12 | Findings, scores and lineage context shall be exportable and pushable to external tools (ticketing, SIEM, catalog, GRC) via API/webhook, containing identifiers and context, never data values (FR-RET-13, FR-AUD-10). | S |
| FR-POS-13 | All posture features shall respect coverage honesty (FR-PAT-17, FR-MET-09): areas that were not evaluated or have unknown attributes are shown as unknown, never as "secure" or "compliant", and dashboards display coverage percentage next to every score. | M |
