# Pipedex

Data scan, inventory and lineage: where sensitive data lives, how it is kept, and how it flows.
Pipedex scans **read-only by bounded random sampling**, builds an inventory and a lineage graph, and
**never overwrites what people have entered by hand**. The requirements are in [docs/SRS.md](docs/SRS.md).

## Quick start

Python 3.9+, no third-party dependencies.

```bash
pip install -e .            # or: export PYTHONPATH=src and use `python -m pipedex`
export PIPEDEX_DB=pipedex.db

pipedex init                                   # create the store + first admin ("admin")
pipedex def load-starter                       # sample definitions + detection rules (review them!)
pipedex source add app sqlite --conn path=/path/to/app.db
pipedex source test app                        # reachability, auth, privileges
pipedex run --dry-run                          # what a run would touch, nothing is written
pipedex run                                    # scan -> inventory -> lineage -> posture (cron-friendly)

pipedex inventory list --data-id PII.          # where is personal data?
pipedex lineage downstream main/users --source app
pipedex lineage impact pipedex:sqlite:app:main:users
pipedex findings list
pipedex audit verify
```

`pipedex run` exit codes: `0` ok · `1` every source failed · `3` partial failure (other sources completed) ·
`4` another run is active. Other commands: `2` usage/validation error · `5` refused (permission or edit conflict).

## What works

| Area (SRS) | Implemented |
|---|---|
| Definitions (§3.1) | 3-level categories, stable Data IDs, required-field gate, versions + restore, field-level merge on concurrent edits, lifecycle (draft → in_review → active → deprecated → retired → purged), impact view, inherited retention, JSON/CSV import and export |
| Patterns (§3.2) | Rules with validators (Luhn, IBAN, KR RRN, US SSN, IPv4…), example/mismatch corpus gate, ReDoS and RE2-compatibility checks, per-platform bindings (`pushdown` / `client` / `metadata_only`), `unresearched` flag |
| Sources & scanning (§3.3–3.5) | SQLite and CSV-directory connectors, plug-in connectors via entry points, secrets only as `env:`/`file:` references, test-connection, include/exclude scope, **allowlist read-only guard**, rowid random sampling with hard row/byte caps (no full-scan setting exists), latency back-off and time budget, per-asset failure isolation |
| Inventory (§3.6) | Stable asset IDs and URNs, missing → deleted → purged lifecycle (only after a complete scan), re-attachment of annotations when an asset reappears, rename suggestions, manual assets, detection overrides, coverage per field (`evaluated` / `not_applicable` / `not_evaluated` / `partial_budget`), "not detected in sample (min. detectable prevalence x%)" wording |
| Attributes (§3.6.1) | Typed built-in and custom attributes, manual vs collected side by side, effective value + origin, drift suggestions, `not collected (reason)`, history and change events, CSV bulk import |
| Lineage (§3.7) | Declared (FK), parsed (view SQL, column level) and inferred (name similarity, opt-in) links; evidence; manual add/confirm/reject/edit with optimistic conflicts; rejection memory; recursive-CTE traversal; impact and propagated indicators; sensitivity propagation (`inherited`, verification candidates); per-run snapshots; JSON / DOT / GraphML / OpenLineage export |
| Manual config (§3.8) | Overlay model (`auto_*` vs `manual_*`), automation writes only the auto layer |
| Governance (§3.12–3.13) | Roles user/reviewer/manager/admin, last-admin protection, hash-chained append-only audit written in the same transaction as the change (fail closed), `audit verify`, pseudonymization |
| Retention & posture (§3.14–3.15) | Retention job with dry-run, batches, legal holds, masked-sample retention; retention findings (`exceeds`, `no mechanism`, `unknown` never reads as consistent); posture rules; finding lifecycle with expiring exceptions and scan-verification; transparent risk score (`unknown` when not evaluated) |
| Store (§3.11) | One schema/migration set, `pipedex db migrate/export/import/backup` (SQLite online backup API) |

Tests: `PYTHONPATH=src:tests python3 -m unittest discover -s tests` (74 tests; many map to SRS §7 acceptance criteria).

## Not implemented (yet)

These parts of the SRS are **not** in this build:

- **PostgreSQL backend** (a `postgresql://` URL is rejected with a clear message); SQLite only.
- **Server, REST API, web UI, SSO/MFA/API tokens.** The CLI trusts `--as <login>` / `PIPEDEX_USER`; it is *not* authenticated, so do not expose the store to untrusted users.
- **Agents** for private networks and the central job queue / multi-worker scheduling, leader election, high availability. A lease lock only prevents two runs at once.
- **Vault and IAM authentication** (references are accepted; a run reports `not-evaluated (auth failed)` for them). ID/PW works via `env:`/`file:`.
- **LLM/web-research pattern generation**, research records, translation to platform regex dialects; rules are authored by people.
- **Other connectors** (PostgreSQL, MySQL, Oracle, MongoDB, Snowflake, S3, Kafka, dbt, orchestrators…), query-history and pipeline lineage.
- Column-level encryption of masked samples (they are irreversibly masked, but stored unencrypted), log/SIEM streaming, notifications and ticket webhooks, review/comment workflow, SQL parsing beyond simple `SELECT … FROM … JOIN` views.
- Audit entries are never purged by the retention job (the SRS minimum is 7 years).

See [docs/srs/](docs/srs/) for the full specification.
