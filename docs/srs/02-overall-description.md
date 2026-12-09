> Pipedex SRS v0.1 (Draft) · [↑ SRS index](../SRS.md) · [← previous](01-introduction.md) · [next →](03-architecture.md)

## 2. Overall Description

### 2.1 Users
- **Data steward / governance owner** — defines data definitions, reviews patterns, curates inventory and connections (role: Reviewer, or Manager when also administering users).
- **Platform / data engineer** — registers data sources and credentials, operates the scheduler (role: Admin).
- **Security / compliance analyst** — consumes inventory and lineage for audits and impact analysis (role: User).

### 2.2 Operating environment
- Linux/macOS server or container; runs as CLI, long-lived service, or one-shot job invoked by cron/Kubernetes CronJob.
- Metadata store: **PostgreSQL or SQLite**, selected by configuration (§3.11). Both are supported options; neither is required.
- Network read access to the target systems, either from central scan workers or from Pipedex Agents deployed inside the source's network (§3.5.1). The server and agents communicate over outbound-only TLS connections.

### 2.3 Assumptions and constraints
- **Read-only principle:** Pipedex never modifies, deletes, masks, moves or writes anything in the storage systems and data pipelines it scans. Every access is read-only (metadata reads, bounded sampling and in-source aggregates). The only data Pipedex writes is its own (metadata store, logs, agent buffers). Any change to a scanned system is made by its owners, outside Pipedex. See §4.1 (NFR-SEC-01, 09–11).
- Raw data values are not persisted by default; only metadata, match counts and masked samples (see NFR-SEC).
- The LLM provider is pluggable and optional; Pipedex must work with hand-written patterns when no LLM is configured.
