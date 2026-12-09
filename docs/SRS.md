# Pipedex — Software Requirements Specification

| Item | Value |
|---|---|
| Version | 0.1 (Draft) |
| Date | 2026-12-10 |
| Status | For review |

**Pipedex** discovers where an organization's internal data lives, inventories it, maps how it is connected, and generates data lineage, positioned between DSPM (data security posture) and data lineage tools. It runs on a schedule, scans read-only by random sampling, and never overwrites manual configuration.

The specification is split into several files so each can be read, reviewed and changed on its own. **Section numbers (§) are the same as in the original single document**, so references such as "§3.8" or "FR-MAN-02" are unchanged. Use the map below to find them.

## Contents

| File | Sections | What it covers |
|---|---|---|
| [01-introduction.md](srs/01-introduction.md) | §1 | Purpose, scope, definitions, workflow, **product positioning (DSPM ↔ lineage)** |
| [02-overall-description.md](srs/02-overall-description.md) | §2.1–2.3 | Users, operating environment, assumptions and constraints (including the read-only principle) |
| [03-architecture.md](srs/03-architecture.md) | §2.4 | Logical view, components, architectural decisions AD-1…13, run data flow, trust zones, deployment profiles |
| [04-functional-definitions-patterns.md](srs/04-functional-definitions-patterns.md) | §3.1–3.2 | Three-level data definitions, concurrent editing, scope change; research-grounded regex generation; platform-specific bindings |
| [05-functional-sources-scanning.md](srs/05-functional-sources-scanning.md) | §3.3–3.5 | Source registration; ID/PW, Vault and IAM authentication; scanning; **random sampling and load safety**; supported platforms; agents |
| [06-functional-inventory-lineage.md](srs/06-functional-inventory-lineage.md) | §3.6–3.8 | Inventory; metadata and configuration attributes; interconnections and lineage; **preservation of manual configuration** |
| [07-functional-operations-interfaces.md](srs/07-functional-operations-interfaces.md) | §3.9–3.11 | Scheduling; CLI/API/UI including the lineage-linking UI; metadata store (PostgreSQL or SQLite) |
| [08-functional-security-governance.md](srs/08-functional-security-governance.md) | §3.12–3.13 | User roles and permission matrix; audit and logging |
| [09-functional-retention-posture.md](srs/09-functional-retention-posture.md) | §3.14–3.15 | Retention and deletion handling; posture-aware lineage |
| [10-non-functional-requirements.md](srs/10-non-functional-requirements.md) | §4 | Security, performance, reliability, scalability, availability, practicality |
| [11-data-model.md](srs/11-data-model.md) | §5 | Entities, overlay model, identifiers, lifecycles, storage rules |
| [12-processing-rules.md](srs/12-processing-rules.md) | §6 | Run order, merge, deletion and rejection rules |
| [13-acceptance-criteria.md](srs/13-acceptance-criteria.md) | §7 | Scenario-level acceptance criteria |
| [14-open-questions.md](srs/14-open-questions.md) | §8 | Decisions still needed |

## Reading paths

| If you are… | Start with |
|---|---|
| Deciding scope or reviewing the product idea | 01 → 03 → 14 |
| A data steward defining data | 04 → 08 (roles) → 09 (retention) |
| An engineer building connectors or scanners | 05 → 03 → 11 → 10 |
| A security or compliance reviewer | 02 (read-only) → 05 (§3.3.1, §3.4.1) → 08 → 09 → 10 |
| A tester | 13 → the requirement files they reference |

## Conventions

- **Priority:** M = must, S = should, C = could.
- **Requirement IDs** are stable and unique across all files:

| Prefix | Topic | File |
|---|---|---|
| `FR-DEF`, `FR-PAT` | Definitions, pattern generation and bindings | 04 |
| `FR-SRC`, `FR-AUTH`, `FR-SCN`, `FR-SMP`, `FR-AGT` | Sources, authentication, scanning, sampling, agents | 05 |
| `FR-INV`, `FR-MET`, `FR-LIN`, `FR-MAN` | Inventory, attributes, lineage, manual preservation | 06 |
| `FR-SCH`, `FR-IF`, `FR-UI-LIN`, `FR-DB` | Scheduling, interfaces, lineage UI, metadata store | 07 |
| `FR-ROL`, `FR-AUD`, `FR-LOG` | Roles, audit, logging | 08 |
| `FR-RET`, `FR-DEL`, `FR-POS` | Retention, deletion, posture | 09 |
| `NFR-SEC`, `NFR-PERF`, `NFR-REL`, `NFR-MNT`, `NFR-QUA`, `NFR-USE`, `NFR-SCA`, `NFR-AVL`, `NFR-PRA` | Non-functional | 10 |
| `AD-` / `DM-` | Architectural decisions / data model rules | 03 / 11 |

- **Key terms** (Data ID, Detection Rule, Pattern Binding, Coverage, Research Record, Pipedex Agent, …) are defined in the glossary in §1.3 ([01-introduction.md](srs/01-introduction.md)).
- Each file starts with a navigation line linking to the index and to the previous and next file.
