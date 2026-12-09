> Pipedex SRS v0.1 (Draft) · [↑ SRS index](../SRS.md) · [next →](02-overall-description.md)

## 1. Introduction

### 1.1 Purpose
This document specifies the requirements for **Pipedex**, a system that discovers where an organization's internal data lives, inventories it, maps how it is connected, and produces data lineage. The process runs automatically on a schedule and never overwrites configuration that people have set by hand.

### 1.2 Scope
Pipedex will:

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
| Pipedex Agent | A lightweight process deployed near a data source that scans locally and reports results to the Pipedex server |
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

Pipedex sits between two product categories and deliberately combines their strengths.

| | DSPM (Data Security Posture Management) | Data lineage tools | **Pipedex** |
|---|---|---|---|
| Core question | *Where is sensitive data and how exposed is it?* | *Where does data come from and where does it go?* | ***Where is sensitive data, how is it kept, and how does it flow, so what is the impact?*** |
| Strength | Discovery, classification, posture checks (encryption, exposure, access) | Dependencies, pipelines, impact analysis | Both, in one model |
| Typical weakness | Assets are isolated: no view of flow, copies or downstream impact | Little knowledge of what the data *is* or how sensitive it is | Not a remediation, DLP, access-control or full BI-lineage product |

What this means for Pipedex:

1. **Sensitivity-aware lineage:** lineage edges and paths carry the data items (Data IDs) found at their endpoints, so users see how sensitive data travels.
2. **Lineage-aware posture:** security and retention findings are shown with their context: where the data came from, what copies exist downstream, and what else is affected (blast radius).
3. **Definition-driven:** classification starts from the organization's own three-level data definitions, with retention periods and regulations (§3.1), not only generic built-in classifiers.
4. **Read-only and inventory-first:** Pipedex observes, maps and reports; it does not modify systems (§2.3, NFR-SEC-09), enforce access, or remediate. It hands findings to the owners and tools that do.
5. **Human-curated:** automatic discovery is combined with manual metadata and links that automation never overwrites (§3.8).

Out of scope as a consequence: real-time monitoring of data access (DAM/DLP), automated remediation or masking, identity/entitlement governance beyond recorded access attributes, and BI-dashboard-level lineage in v1.
