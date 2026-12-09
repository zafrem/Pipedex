> Pipedex SRS v0.1 (Draft) · [↑ SRS index](../SRS.md) · [← previous](03-architecture.md) · [next →](05-functional-sources-scanning.md)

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
| FR-DEF-03 | The structure shall be exactly three levels. Pipedex shall reject deeper nesting. Categories at Levels 1–2 shall be creatable, renamable and movable, and can carry their own default values (e.g., retention, regulations) that Level 3 items inherit unless overridden. | M |
| FR-DEF-04 | Moving, merging or splitting categories and items shall preserve references from rules, detections, inventory and lineage (via Data ID), with a mapping recorded in history. | M |
| FR-DEF-05 | Pipedex shall ship an optional starter library of common categories and items (e.g., PII, financial, health, credentials). | C |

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
| FR-DEF-06 | Pipedex shall store, validate and version all fields above for each data item. Required fields must be filled before an item can become `active`. | M |
| FR-DEF-07 | Examples and potential mismatches shall be structured lists (value + note) so they can be used directly as positive and negative test cases for pattern generation and validation (FR-PAT-01, 02, 13) and shown in review screens. | M |
| FR-DEF-08 | Retention periods and regulations shall come from controlled vocabularies (managed list of regulations with jurisdiction and clauses; duration units and start events) to allow consistent reporting and filtering. | M |
| FR-DEF-09 | Retention and regulation values on a category shall be inherited by its items and display their origin (inherited or overridden). | S |
| FR-DEF-10 | Examples shall be checked for signs of real personal data (e.g., by running Pipedex's own rules) and the user warned before saving. | S |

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
| FR-DEF-16 | Pipedex shall support a **draft → review → active** workflow: edits can be made in draft, reviewed by a second user, then published. Reviewer assignments, comments, and approval/rejection reasons shall be recorded. Whether review is mandatory shall be configurable per category. | M |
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
| FR-DEF-25 | When a definition is changed, deprecated or removed, Pipedex shall show the impact (affected rules, bindings, inventory entries, links, lineage) and re-evaluate only the affected assets at the next run. Deprecated items keep their historical detections, and removed scope shall mark detections as `out of scope`, not delete them. | M |
| FR-DEF-26 | Adding an item shall trigger pattern generation (FR-PAT-01) and the new item shall be scanned from the next run, with its first-run results marked "new scope" in the report so that new findings are distinguishable from newly appearing data. | M |

### 3.2 Pattern generation
| ID | Requirement | Pri |
|---|---|---|
| FR-PAT-01 | For each data item, Pipedex shall generate one or more regex patterns via an LLM, based on the researched format information (§3.2.0) and the item's record. | M |
| FR-PAT-02 | Generated patterns shall be validated before activation: compile check, ReDoS/backtracking safety check, match against positive examples, non-match against negative examples. | M |
| FR-PAT-03 | Patterns shall support companion validators (checksum, length, keyword proximity, column-name hints) to reduce false positives. | S |
| FR-PAT-04 | Patterns shall carry status: `draft`, `approved`, `disabled`; whether new auto-generated patterns are used immediately or require approval shall be configurable. | M |
| FR-PAT-05 | Users shall be able to write or edit patterns by hand; such patterns are **manual** and protected (see §3.8). | M |
| FR-PAT-06 | Pattern generation shall be re-run only when a definition changes or on explicit request, not on every scheduled run. | M |
| FR-PAT-07 | Only the data item's record content (definition, description, examples, mismatches) and research queries derived from it shall be sent to the LLM or search tools, never scanned data content (see also FR-PAT-27). | M |
| FR-PAT-08 | The LLM provider, model, prompt version and generation time shall be stored with each generated pattern, and linked to its Research Record (FR-PAT-20). | S |

### 3.2.0 Research-grounded generation

The LLM shall not write regexes from memory alone. For each data item, it first **researches** how that data is actually formatted and validated, then generates patterns from what it found, and Pipedex **saves the research together with the pattern** so reviewers can see why it looks the way it does.

Research covers: official format specifications and standards (e.g., national ID structure, IBAN, card number ranges and Luhn, phone numbering plans), regulator or vendor documentation, well-known detection libraries and rule sets, and, per target platform, regex-dialect documentation (§3.2.1). Research input is the data item's record (definition, description, examples, potential mismatches, locale), never scanned data.

| ID | Requirement | Pri |
|---|---|---|
| FR-PAT-19 | Pattern generation shall be a two-step process: (1) **research**: the LLM, using search/retrieval tools, gathers format specifications, validation rules, variants, and known false-positive causes for the data item and locale; (2) **generation**: patterns, validators and name hints are produced from that research, not from unsupported recall. | M |
| FR-PAT-20 | Pipedex shall save a **Research Record** linked to each generated rule and binding, containing: queries issued, sources consulted (URL/document, title, publisher, retrieval date, version), extracted facts and excerpts, the format specification derived (structure, length, character sets, checksum, locale variants), identified look-alikes/false-positive risks, and the LLM's rationale mapping each part of the pattern to its source. | M |
| FR-PAT-21 | Every generated pattern shall cite at least one source in its Research Record. A pattern with no research (e.g., research unavailable) shall be saved as `draft/unresearched`, flagged, and not auto-activated. | M |
| FR-PAT-22 | Sources shall be classified by trust (official/standard › regulator › vendor/library docs › community/other). Administrators shall be able to configure allowed and blocked sources and a minimum trust level. Retrieved content is treated as untrusted data: it can inform the pattern but can never act as instructions to the LLM or Pipedex. | M |
| FR-PAT-23 | Research shall also gather the information needed for the item's record: findings that suggest additions to examples, potential mismatches, retention, or regulations shall be saved as **suggestions** to the definition (never written directly into a manual field, §3.8). | S |
| FR-PAT-24 | The Research Record shall be versioned and immutable once saved. A re-run of research creates a new version, shows a diff against the previous one, and sets a staleness date. Pipedex shall flag records whose sources are older than a configurable age or whose source content changed. | S |
| FR-PAT-25 | Reviewers shall see the Research Record next to each pattern, the test results (FR-PAT-13), and the source citations in the UI, CLI and API, and shall be able to approve, reject or request re-research. | M |
| FR-PAT-26 | Platform-specific bindings (§3.2.1) shall be based on the research of that platform's regex dialect and function documentation (e.g., supported syntax, flags, escaping), saved in the same record. | M |
| FR-PAT-27 | Only the data item's record content and research queries derived from it may leave Pipedex for web search or an external LLM. In restricted or air-gapped deployments, research shall run against a configured **local knowledge base** (uploaded standards/documents, internal wikis) and a local LLM, with the same Research Record format. | M |
| FR-PAT-28 | Manually written patterns may carry an optional user-supplied Research Record (notes and sources); a pattern with a manual research record is not overwritten by automated research (§3.8). | S |
| FR-PAT-29 | Research and generation cost and usage (queries, tokens, time) shall be logged per item, and a limit shall be configurable. | C |

### 3.2.1 Platform-specific detection (rule vs. binding)

A regex that works on one platform may be unsupported, behave differently, or make no sense on another (different regex dialects, no regex engine at all, typed or binary values, nested documents, vectors). Pipedex therefore separates the platform-neutral **Detection Rule** from its platform-specific **Pattern Binding**.

- **Detection Rule** (one per definition): canonical regex, validators (checksum, length), name/metadata hints, applicable data types.
- **Pattern Binding** (one per rule × platform/dialect): the executable form for a platform, its execution mode, and its applicability status.

**Execution modes**

| Mode | Description | Typical platforms |
|---|---|---|
| `pushdown` | Regex runs inside the source (`REGEXP_LIKE`, `~`, `$regex`, `REGEXP_CONTAINS`, ES `regexp` query) | PostgreSQL, MySQL, Oracle, Snowflake, BigQuery, MongoDB, Elasticsearch |
| `client` | Sample is fetched and matched in Pipedex's own regex engine | SQL Server, Redis, DynamoDB, Cassandra, object storage, graph property values, vector payloads |
| `metadata-only` | Only names, types, comments, tags are evaluated; no content matching | Platforms or assets where content sampling is forbidden or impossible (e.g., embedding vectors, encrypted/binary fields) |
| `not-applicable` | The rule cannot meaningfully apply to this platform/data type | e.g., a text regex against numeric-only or vector columns |

| ID | Requirement | Pri |
|---|---|---|
| FR-PAT-09 | Each connector shall publish a **Platform Capability Profile**: regex dialect (RE2, PCRE, Java, POSIX, none), pushdown support, supported value types, nested-path support, sampling methods, which scan layers (metadata/content) are allowed, and the authentication mechanisms available for ID/PW, Vault and IAM (§3.3.1). | M |
| FR-PAT-10 | Pipedex shall compile each approved Detection Rule into a Pattern Binding per target platform, translating dialect-specific syntax (lookarounds, named groups, Unicode classes, flags, escaping) and marking each binding `native`, `translated`, `client-fallback`, `metadata-only` or `not-applicable`. | M |
| FR-PAT-11 | If a rule cannot be translated or the engine lacks regex support, Pipedex shall fall back to `client` mode where permitted; otherwise it shall mark the binding `metadata-only` or `not-applicable`. It shall never run a silently altered or failing pattern. | M |
| FR-PAT-12 | The LLM prompt shall include the target platform profiles so the LLM can produce platform-appropriate variants (e.g., RE2-safe without lookaheads); LLM output is accepted only after passing validation per binding (FR-PAT-13). | M |
| FR-PAT-13 | Each binding shall be validated against a test corpus in the target's representation (e.g., string, number-as-text, JSON path value, byte string) and checked for dialect compile errors and backtracking risk. Failed bindings remain `draft` and are reported. | M |
| FR-PAT-14 | Definitions shall declare scope: applicable data types, platform categories, and name hints, so the scanner skips meaningless combinations instead of producing noise. | M |
| FR-PAT-15 | Users shall be able to override or supply a binding for a specific platform by hand; such bindings are **manual** and protected (§3.8). Automated regeneration shall only produce suggestions for them. | M |
| FR-PAT-16 | Value normalization (decoding, trimming, type-to-text conversion, Unicode normalization, JSON flattening) shall be defined per platform so that equivalent data matches consistently across platforms. | S |
| FR-PAT-17 | Scan results shall record the **coverage** of each asset × definition: `evaluated (mode, sample size, confidence)`, `metadata-only`, `not-applicable`, `not-evaluated (reason)`. "Not evaluated" must never be reported as "not found". | M |
| FR-PAT-18 | A coverage report shall show, per definition and platform, which bindings exist and where detection gaps are. | S |
