> Pipedex SRS v0.1 (Draft) · [↑ SRS index](../SRS.md) · [← previous](06-functional-inventory-lineage.md) · [next →](08-functional-security-governance.md)

### 3.9 Scheduling and execution
| ID | Requirement | Pri |
|---|---|---|
| FR-SCH-01 | The scan → inventory → interconnection → lineage pipeline shall be runnable as a single command (e.g., `pipedex run`) suitable for cron or Kubernetes CronJob, with documented exit codes. | M |
| FR-SCH-02 | Pipedex shall also provide an internal scheduler configurable with cron expressions, globally and per source. | S |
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

Pipedex keeps its own state (definitions, rules, bindings, inventory, interconnections, lineage, provenance, audit log, run history) in a metadata store. The user chooses **either PostgreSQL or SQLite** by configuration.

| ID | Requirement | Pri |
|---|---|---|
| FR-DB-01 | The database backend shall be selected by a configuration setting (e.g., connection URL `postgresql://…` or `sqlite:///path`) with no code changes. | M |
| FR-DB-02 | Both backends shall support the full functional feature set, including manual/auto layers (§3.8), audit log, lineage queries and run locking. Differences shall be limited to scale and concurrency. | M |
| FR-DB-03 | The persistence layer shall be a single abstraction (ORM/query builder) with one schema definition and one migration set that applies to both backends. Backend-specific SQL shall be isolated and tested. | M |
| FR-DB-04 | Schema migrations shall be versioned, run automatically or on demand (`pipedex db migrate`), and be safe to repeat. | M |
| FR-DB-05 | Features that differ between backends (JSON columns, full-text search, recursive queries for lineage traversal, concurrent writers, locking) shall use portable constructs or have per-backend implementations covered by the same tests. | M |
| FR-DB-06 | SQLite mode shall be documented as suited to single-node, small-to-medium, or evaluation deployments. It shall use WAL mode and serialize writes. The server shall refuse to run multiple server instances or concurrent scheduler processes against one SQLite file. | M |
| FR-DB-07 | PostgreSQL mode shall support multi-instance deployments (e.g., multiple API/worker processes, 500 connected agents) using advisory locks or equivalent for run locking (FR-SCH-04). | M |
| FR-DB-08 | Pipedex shall provide export/import of the metadata store in a backend-neutral format so users can migrate between SQLite and PostgreSQL without losing provenance, audit history or manual settings. | S |
| FR-DB-09 | Backup/restore procedures for both backends shall be documented. SQLite backups shall use a consistent method (online backup API), not a plain file copy of a live database. | M |
| FR-DB-10 | The CI test suite shall run the full test set against both backends. | M |
