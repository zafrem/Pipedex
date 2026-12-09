> Pipedex SRS v0.1 (Draft) · [↑ SRS index](../SRS.md) · [← previous](07-functional-operations-interfaces.md) · [next →](09-functional-retention-posture.md)

### 3.12 User roles and permissions

Pipedex has four user types. Roles are cumulative: each role includes everything the previous one can do.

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
| Configure authentication, notifications, retention of Pipedex's own data | ○ | ○ | ○ | ● |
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
| FR-ROL-01 | Pipedex shall provide exactly the four roles **User**, **Reviewer**, **Manager** and **Admin** with the permissions in §3.12.1; every account has exactly one role. | M |
| FR-ROL-02 | Permissions shall be enforced **on the server** for every interface (web UI, CLI and REST API). Hiding a control in the UI is not sufficient. A denied action returns a clear authorization error and is logged. | M |
| FR-ROL-03 | **Manager** can add users and set their role to User or Reviewer, and can deactivate those accounts; a Manager cannot create, modify or deactivate Manager or Admin accounts, nor raise anyone to Manager or Admin. | M |
| FR-ROL-04 | **Admin** can manage all accounts and roles. The system shall prevent removing, deactivating or demoting the last active Admin. | M |
| FR-ROL-05 | Users shall be created by invitation or direct creation with a one-time credential or SSO link. Self-registration shall be disabled by default. | M |
| FR-ROL-06 | Visibility of detection samples shall follow policy: samples are stored masked (NFR-SEC-02). An Admin can restrict their display further per role or per sensitivity level, or hide them completely. | S |
| FR-ROL-07 | Permissions may be further **scoped by category** (FR-DEF-18): a Reviewer or Manager can be limited to chosen Level 1/2 categories for editing and approving, while keeping read access everywhere. Scoping only narrows permissions and never grants more than the role. | S |
| FR-ROL-08 | **Separation of duties:** an Admin can enable a rule that the author of a change cannot approve their own change (FR-DEF-16); this applies to all roles. | S |
| FR-ROL-09 | Pipedex shall authenticate users with local accounts (hashed passwords, optional MFA) and, as an option, with SSO (OIDC/SAML) with role mapping from identity-provider groups. | M |
| FR-ROL-10 | API tokens and CLI credentials shall act with the role of the user who owns them (or lower), be revocable, and be expirable. | M |
| FR-ROL-11 | Agents and scheduled runs are **non-human system principals** with their own narrowly scoped identities (§3.5.1). They are not users and have no role in this section; whatever they write is `auto` and can never change `manual` data (§3.8). All edits made by User-type accounts with edit rights are recorded as `manual`. | M |
| FR-ROL-12 | All account and permission changes (creation, role change, deactivation, failed authorization, login) shall be recorded in the append-only audit log (NFR-SEC-05) with actor, target, before/after and time. | M |
| FR-ROL-13 | Deactivating a user shall revoke sessions and tokens immediately, but keep their name on past audit and provenance records. | M |
| FR-ROL-14 | Role changes shall take effect without requiring a restart, and no later than the user's next request. | S |
| FR-ROL-15 | Both supported databases (§3.11) shall store accounts and roles identically. | M |

### 3.13 Audit and logging

Pipedex keeps two distinct records: the **audit log** (who did what to which data, for accountability and compliance) and **operational logs** (how the system is running, for diagnosis). They have different content, retention and access rules.

#### 3.13.1 Audit log

| ID | Requirement | Pri |
|---|---|---|
| FR-AUD-01 | Pipedex shall record in the audit log every create, update, delete, move, merge, status change, approval, rejection and restore of: categories, data items and their fields; rules, bindings and Research Records; sources and agents; inventory annotations and overrides; interconnections; suggestions (accepted/rejected); settings; and schedules. | M |
| FR-AUD-02 | Each audit entry shall contain: unique ID, timestamp (UTC, synchronized), actor (user ID and role, or system principal such as scheduler/agent/LLM), actor origin (UI, CLI, API, IP, client/token ID), action, target type and ID (e.g., Data ID), before and after values (field-level diff), reason or comment when given, request/correlation ID, and result (success/denied/failed). | M |
| FR-AUD-03 | Security events shall be audited: logins, logouts, failed logins, MFA events, token creation/revocation, authorization denials, user and role changes (FR-ROL-12), agent registration/revocation, and credential-reference changes. | M |
| FR-AUD-04 | Automated actions shall be audited under their system principal and flagged `auto`; manual actions are flagged `manual` (§3.8). Every run shall record the definition snapshot version, rule versions, connector and agent versions, LLM model and prompt version used, so that any result can be reproduced and explained. | M |
| FR-AUD-05 | Audit entries shall be **append-only**: they cannot be edited or deleted through the application or API by any role, including Admin. Corrections are made by new entries. | M |
| FR-AUD-06 | Audit integrity shall be verifiable: entries are chained with hashes (or signed) so that modification or removal can be detected, and a verification command (`pipedex audit verify`) shall report any break. | S |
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
| FR-LOG-10 | Pipedex shall expose health and metrics endpoints (run duration, success/failure counts, assets scanned, queue depth, agent status, DB latency, audit write failures) in Prometheus/OpenTelemetry format (NFR-MNT-03), and Admins shall be able to configure alerts for failed runs, silent agents, audit write failures and authorization-denial spikes (FR-SCH-06). | S |
| FR-LOG-11 | Logging shall not significantly affect performance: asynchronous writing, bounded buffers, and a defined behavior (drop DEBUG first, never drop audit) under pressure. | S |

#### 3.13.3 Time and storage

| ID | Requirement | Pri |
|---|---|---|
| FR-AUD-14 | All servers and agents shall use UTC timestamps and ISO 8601 format. Agents shall report clock skew, and entries from agents with excessive skew shall be flagged. | S |
| FR-AUD-15 | Audit and operational data shall be stored in the metadata store (§3.11) on both PostgreSQL and SQLite, with the audit table protected from update/delete operations (e.g., permissions, triggers). Large deployments may route operational logs to external log systems instead. | M |
