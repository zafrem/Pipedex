> Pipedex SRS v0.1 (Draft) · [↑ SRS index](../SRS.md) · [← previous](13-acceptance-criteria.md)

## 8. Open Questions

1. Primary deployment model (self-hosted only, or also SaaS)?
2. Must new LLM-generated patterns require human approval before use (default), or auto-activate?
3. Is column-level lineage required for all platforms in v1, or SQL/warehouse only?
4. Which connectors are the highest priority for the first release?
5. Preferred language/runtime (Python assumed; the metadata store may be PostgreSQL or SQLite, see §3.11)?
6. Regulatory drivers (GDPR, PIPA, HIPAA, PCI) that influence default definitions and retention?
7. Should lineage be pushed to an external catalog (DataHub, OpenMetadata, Atlan) in addition to the built-in view?
8. Are Level 1–2 category names fixed by a company standard, or defined freely by stewards? Should Data IDs be mnemonic (`PII.CONTACT.EMAIL`) or numeric?
9. Which regulations must the controlled vocabulary include at launch (e.g., GDPR, PIPA, HIPAA, PCI DSS, CCPA)?
10. Is the review workflow (FR-DEF-16) mandatory for all categories, or only for sensitive ones?
11. Is real-time collaborative editing (presence, live cursors) needed, or is optimistic versioning with conflict resolution enough?
12. Should pushdown matching be preferred (less data movement, dialect risk) or client-side matching by default (consistent behavior, more data transfer)?
13. For platforms with no content access (e.g., vectors), is metadata-only detection acceptable, or must payload sampling be mandatory?
14. Which canonical regex dialect should the Detection Rule use (RE2 recommended for safety and portability)?
15. Should the agent also run lineage/relation extraction locally (e.g., parsing SQL), or only report raw metadata for the server to process?
16. What agent runtime and footprint is acceptable (single static binary vs. container only)?
17. Which sources count as authoritative for research (standards bodies, regulators, vendor docs), and may the LLM use open web search or only a curated knowledge base?
18. How long before a Research Record is considered stale (e.g., 12 months), and should staleness trigger automatic re-research as a suggestion?
19. Should Reviewers be allowed to deprecate or delete data items and perform bulk category moves/merges, or should those be limited to Managers?
20. May Managers trigger on-demand scan runs, or only Admins?
21. Should Managers be able to manage other Managers, or only Admins (current draft: only Admins)?
22. Is SSO (OIDC/SAML) required at launch?
23. What audit retention period do legal or regulatory requirements demand (draft: 7 years)?
24. Is streaming of audit events to a SIEM required at launch, and which formats (syslog, webhook, OTLP)?
25. Is cryptographic tamper evidence (hash chaining/signing) mandatory, or is database-level protection enough?
26. Which platforms must have IAM-based authentication at launch, and which clouds (AWS, GCP, Azure) are in scope? Are Kerberos/LDAP and mTLS acceptable as the "IAM-equivalent" method on self-hosted systems?
27. Which Vault auth methods and secret engines must be supported first (AppRole, Kubernetes, dynamic database secrets), and is Vault Enterprise (namespaces) in scope?
28. Are the availability targets (99.9% service, RPO 5 min, RTO 30 min) and capacity figures in §4.7 and §4.8 right for the expected deployment, or should they be lowered or raised?
29. Is an active/passive multi-region disaster-recovery setup required, or is backup-and-restore enough?
30. Is a graphical drag-and-drop link editor required for v1, or is a form-based "add upstream/downstream" flow sufficient at first?
31. Is field-level (column) mapping editing required in the UI for v1, or only asset-level links?
32. Should manually created links take effect immediately, or require review/approval like definition changes (FR-DEF-16)?
33. Should Pipedex's own retention defaults (§3.14.1) follow a specific legal requirement, e.g., 7 years for audit logs, 13 months for run history?
34. How long should the grace period be before a missing asset becomes `deleted` (draft: 14 days), and is the recovery window (draft: 90 days) right?
35. Is retention evidence collection (TTL, lifecycle rules, timestamp ranges) required for v1, or only displaying the policy per asset?
36. Is integration with a ticketing system (Jira, ServiceNow) wanted for retention findings and deletion requests?
37. Are data subject requests (access, erasure) in scope for Pipedex beyond its own user data, given that it stores only masked samples?
38. Which metadata attributes matter most for v1 (draft list: last write timestamp, retention, size/row count, encryption, region, owner)? Which are optional?
39. May Pipedex run the opt-in bounded newest-value lookup (index/partition based, FR-MET-04) to determine last write time, or must it rely on catalog metadata and sampling only?
40. Should attribute history be kept for every run, or only changes plus periodic snapshots (storage cost)?
41. Which attribute-based rules/findings should be shipped as defaults (e.g., unencrypted restricted data, stale data, retention above policy)?
42. Which DSPM capabilities are essential for v1 (posture rules, risk scoring, compliance views), and which can wait?
43. Should sensitivity inheritance along lineage (FR-POS-01) be shown by default in views, or only on request?
44. Which external tools should Pipedex integrate with first (SIEM, ticketing, GRC, data catalog)?
45. What are the default sample sizes and ceiling per asset (draft: 1,000 values per field, 10,000 rows per object), and what minimum detectable prevalence and confidence level (draft: 1% at 95%) are acceptable?
46. Is it acceptable that rare sensitive data may be missed by sampling (reported with confidence), or does any source or definition require a stricter approach, e.g., exhaustive checking by the system owner outside Pipedex?
47. Should scans prefer read replicas or snapshots by default where available, and may Pipedex require a replica for large production databases?
48. Which languages must the UI and data definitions support at launch?
49. Should the job queue be built on the metadata store for all profiles, or should an external broker (e.g., Redis, RabbitMQ, a cloud queue) be supported for large deployments?
50. Is a monolithic deployable (one codebase, several roles) preferred over separately deployed microservices for the control plane?
51. Should asset identity rely only on native identifiers where available (more stable, platform-specific) or on path-based URNs (portable, but renames break identity)? Draft: native first, path as fallback.
52. Should masked samples be stored at all by default, or should they be opt-in per source and definition (strongest privacy), keeping only counts and ratios by default?
