"""Metadata-store schema (SRS §5). One migration list, portable column types (DM-R1)."""
from __future__ import annotations

MIGRATIONS: list[tuple[int, str]] = []

MIGRATIONS.append((1, """
CREATE TABLE user (
  id INTEGER PRIMARY KEY,
  login TEXT NOT NULL UNIQUE,
  display_name TEXT,
  email TEXT,
  role TEXT NOT NULL CHECK (role IN ('user','reviewer','manager','admin')),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','deactivated','pseudonymized')),
  created_at TEXT NOT NULL
);

CREATE TABLE category (
  id INTEGER PRIMARY KEY,
  level INTEGER NOT NULL CHECK (level IN (1,2)),
  parent_id INTEGER REFERENCES category(id),
  code TEXT NOT NULL,
  name TEXT NOT NULL,
  retention TEXT,
  regulations TEXT,
  status TEXT NOT NULL DEFAULT 'active',
  version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  UNIQUE (parent_id, code)
);
CREATE UNIQUE INDEX category_l1_code ON category(code) WHERE level = 1;

CREATE TABLE regulation (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  jurisdiction TEXT NOT NULL,
  clause_ref TEXT NOT NULL DEFAULT '',
  requirement_text TEXT,
  url TEXT,
  UNIQUE (name, jurisdiction, clause_ref)
);

CREATE TABLE data_definition (
  data_id TEXT PRIMARY KEY,
  category_id INTEGER NOT NULL REFERENCES category(id),
  code TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('draft','in_review','active','deprecated','retired','purged')),
  fields TEXT NOT NULL,
  current_version INTEGER NOT NULL,
  deprecated_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE definition_version (
  data_id TEXT NOT NULL REFERENCES data_definition(data_id),
  version_no INTEGER NOT NULL,
  snapshot TEXT NOT NULL,
  change_reason TEXT,
  author TEXT,
  state TEXT,
  created_at TEXT NOT NULL,
  PRIMARY KEY (data_id, version_no)
);

CREATE TABLE detection_rule (
  id INTEGER PRIMARY KEY,
  data_id TEXT NOT NULL REFERENCES data_definition(data_id),
  version_no INTEGER NOT NULL,
  canonical_regex TEXT NOT NULL,
  dialect TEXT NOT NULL DEFAULT 'python',
  validators TEXT NOT NULL DEFAULT '[]',
  name_hints TEXT NOT NULL DEFAULT '[]',
  scope TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL CHECK (status IN ('draft','unresearched','approved','disabled')),
  origin TEXT NOT NULL DEFAULT 'manual',
  validation_result TEXT,
  research_note TEXT,
  created_at TEXT NOT NULL,
  UNIQUE (data_id, version_no)
);

CREATE TABLE pattern_binding (
  id INTEGER PRIMARY KEY,
  rule_id INTEGER NOT NULL REFERENCES detection_rule(id),
  platform TEXT NOT NULL,
  dialect TEXT NOT NULL,
  compiled_pattern TEXT NOT NULL,
  mode TEXT NOT NULL CHECK (mode IN ('pushdown','client','metadata_only','not_applicable')),
  applicability TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'approved',
  UNIQUE (rule_id, platform)
);

CREATE TABLE source (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  platform TEXT NOT NULL,
  connection TEXT NOT NULL,
  scan_mode TEXT NOT NULL DEFAULT 'central',
  scope_rules TEXT NOT NULL DEFAULT '{}',
  sampling_policy TEXT NOT NULL DEFAULT '{}',
  load_budget TEXT NOT NULL DEFAULT '{}',
  schedule TEXT,
  auth TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('registered','active','paused','removed')),
  last_result TEXT,
  version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);

CREATE TABLE run (
  id INTEGER PRIMARY KEY,
  trigger TEXT NOT NULL CHECK (trigger IN ('schedule','manual','dry_run')),
  started_at TEXT NOT NULL,
  finished_at TEXT,
  status TEXT NOT NULL CHECK (status IN ('queued','running','succeeded','partial','failed','cancelled')),
  snapshot_id INTEGER,
  stats TEXT,
  report TEXT
);

CREATE TABLE definition_snapshot (
  id INTEGER PRIMARY KEY,
  run_id INTEGER NOT NULL,
  items TEXT NOT NULL
);

CREATE TABLE run_lock (
  name TEXT PRIMARY KEY,
  holder TEXT NOT NULL,
  lease_until TEXT NOT NULL
);

CREATE TABLE asset (
  id INTEGER PRIMARY KEY,
  source_id INTEGER NOT NULL REFERENCES source(id),
  parent_id INTEGER REFERENCES asset(id),
  kind TEXT NOT NULL,
  native_type TEXT,
  name TEXT NOT NULL,
  path TEXT NOT NULL,
  urn TEXT NOT NULL,
  native_ids TEXT,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','missing','deleted','purged')),
  origin TEXT NOT NULL DEFAULT 'auto',
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  missing_since TEXT,
  platform_attrs TEXT,
  UNIQUE (source_id, path)
);
CREATE INDEX asset_by_source ON asset(source_id, status, path);
CREATE INDEX asset_by_parent ON asset(parent_id);

CREATE TABLE asset_version (
  id INTEGER PRIMARY KEY,
  asset_id INTEGER NOT NULL REFERENCES asset(id),
  valid_from TEXT NOT NULL,
  valid_to TEXT,
  snapshot TEXT NOT NULL,
  change_type TEXT NOT NULL
);

CREATE TABLE overlay (
  entity_type TEXT NOT NULL,
  entity_id INTEGER NOT NULL,
  key TEXT NOT NULL,
  auto_value TEXT,
  auto_meta TEXT,
  auto_at TEXT,
  auto_run INTEGER,
  manual_value TEXT,
  manual_set INTEGER NOT NULL DEFAULT 0,
  manual_actor TEXT,
  manual_at TEXT,
  manual_note TEXT,
  review_by TEXT,
  PRIMARY KEY (entity_type, entity_id, key)
);

CREATE TABLE attribute_definition (
  key TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  grp TEXT NOT NULL DEFAULT 'general',
  type TEXT NOT NULL CHECK (type IN ('string','int','float','bool','timestamp','enum','duration','bytes')),
  unit TEXT,
  allowed_values TEXT,
  levels TEXT NOT NULL DEFAULT '["object"]',
  collectable INTEGER NOT NULL DEFAULT 0,
  manual_allowed INTEGER NOT NULL DEFAULT 1,
  inheritable INTEGER NOT NULL DEFAULT 0,
  built_in INTEGER NOT NULL DEFAULT 0,
  retired INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE attribute_history (
  id INTEGER PRIMARY KEY,
  asset_id INTEGER NOT NULL,
  key TEXT NOT NULL,
  run_id INTEGER,
  value TEXT,
  as_of TEXT NOT NULL,
  change_event INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX attr_hist_asset ON attribute_history(asset_id, key);

CREATE TABLE detection (
  id INTEGER PRIMARY KEY,
  run_id INTEGER NOT NULL,
  asset_id INTEGER NOT NULL REFERENCES asset(id),
  data_id TEXT NOT NULL,
  binding_id INTEGER,
  mode TEXT NOT NULL,
  hit_ratio REAL,
  ci_low REAL,
  ci_high REAL,
  sample_size INTEGER,
  hits INTEGER,
  confidence REAL,
  masked_samples TEXT,
  masked_expires_at TEXT,
  sample_method TEXT,
  seed INTEGER,
  status TEXT NOT NULL CHECK (status IN ('detected','inherited','suppressed','false_positive','out_of_scope')),
  origin TEXT NOT NULL DEFAULT 'auto',
  created_at TEXT NOT NULL
);
CREATE INDEX detection_by_data ON detection(data_id, run_id);
CREATE INDEX detection_by_asset ON detection(asset_id, run_id);

CREATE TABLE detection_override (
  asset_id INTEGER NOT NULL,
  data_id TEXT NOT NULL,
  action TEXT NOT NULL CHECK (action IN ('force','suppress','false_positive')),
  reason TEXT,
  actor TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (asset_id, data_id)
);

CREATE TABLE coverage (
  id INTEGER PRIMARY KEY,
  run_id INTEGER NOT NULL,
  asset_id INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('evaluated','metadata_only','not_applicable','not_evaluated','partial_budget','unavailable')),
  mode TEXT,
  reason TEXT,
  sample_size INTEGER,
  sample_method TEXT,
  seed INTEGER,
  min_detectable_prevalence REAL,
  cumulative_samples INTEGER,
  cumulative_min_prevalence REAL
);
CREATE INDEX coverage_by_asset ON coverage(asset_id, run_id);

CREATE TABLE link (
  id INTEGER PRIMARY KEY,
  link_key TEXT NOT NULL UNIQUE,
  source_asset_id INTEGER NOT NULL REFERENCES asset(id),
  target_asset_id INTEGER NOT NULL REFERENCES asset(id),
  relation_type TEXT NOT NULL,
  origin TEXT NOT NULL CHECK (origin IN ('manual','declared','parsed','inferred')),
  confidence REAL NOT NULL DEFAULT 1.0,
  state TEXT NOT NULL CHECK (state IN ('active','confirmed','rejected','stale')),
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  last_run INTEGER,
  comment TEXT,
  version INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX link_by_source ON link(source_asset_id);
CREATE INDEX link_by_target ON link(target_asset_id);

CREATE TABLE link_evidence (
  id INTEGER PRIMARY KEY,
  link_id INTEGER NOT NULL REFERENCES link(id),
  kind TEXT NOT NULL,
  reference TEXT,
  run_id INTEGER,
  excerpt TEXT
);

CREATE TABLE field_mapping (
  id INTEGER PRIMARY KEY,
  link_id INTEGER NOT NULL REFERENCES link(id),
  source_field_asset_id INTEGER NOT NULL,
  target_field_asset_id INTEGER NOT NULL,
  transformation TEXT,
  origin TEXT NOT NULL,
  UNIQUE (link_id, source_field_asset_id, target_field_asset_id)
);

CREATE TABLE lineage_snapshot (
  id INTEGER PRIMARY KEY,
  run_id INTEGER NOT NULL,
  link_delta TEXT NOT NULL,
  counts TEXT NOT NULL
);

CREATE TABLE inherited_classification (
  id INTEGER PRIMARY KEY,
  asset_id INTEGER NOT NULL,
  data_id TEXT NOT NULL,
  via_path TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('proposed','confirmed','rejected','verified')),
  run_id INTEGER,
  UNIQUE (asset_id, data_id)
);

CREATE TABLE suggestion (
  id INTEGER PRIMARY KEY,
  fingerprint TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL,
  target_type TEXT,
  target_id TEXT,
  proposed_value TEXT,
  evidence TEXT,
  run_id INTEGER,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','accepted','rejected','expired')),
  decided_by TEXT,
  decided_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE posture_rule (
  id INTEGER PRIMARY KEY,
  rule_key TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  condition TEXT NOT NULL,
  severity TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  version INTEGER NOT NULL DEFAULT 1,
  owner TEXT
);

CREATE TABLE finding (
  id INTEGER PRIMARY KEY,
  finding_key TEXT NOT NULL UNIQUE,
  type TEXT NOT NULL,
  rule_key TEXT,
  asset_id INTEGER NOT NULL,
  data_ids TEXT NOT NULL,
  severity TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('open','acknowledged','assigned','accepted_exception','resolved','verified')),
  assignee TEXT,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  evidence TEXT,
  exception_reason TEXT,
  exception_by TEXT,
  exception_expires TEXT
);
CREATE INDEX finding_by_status ON finding(status, severity);

CREATE TABLE finding_event (
  id INTEGER PRIMARY KEY,
  finding_id INTEGER NOT NULL,
  event TEXT NOT NULL,
  actor TEXT NOT NULL,
  time TEXT NOT NULL,
  note TEXT
);

CREATE TABLE risk_score (
  id INTEGER PRIMARY KEY,
  asset_id INTEGER NOT NULL,
  run_id INTEGER NOT NULL,
  score REAL,
  factors TEXT NOT NULL,
  coverage_pct REAL
);

CREATE TABLE retention_policy (
  data_class TEXT PRIMARY KEY,
  period_days INTEGER,
  action TEXT NOT NULL DEFAULT 'purge' CHECK (action IN ('archive','purge','summarize')),
  enabled INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE legal_hold (
  id INTEGER PRIMARY KEY,
  scope_type TEXT NOT NULL CHECK (scope_type IN ('system','source','asset','definition')),
  scope_ref TEXT,
  reason TEXT NOT NULL,
  placed_by TEXT NOT NULL,
  placed_at TEXT NOT NULL,
  released_at TEXT
);

CREATE TABLE retention_run (
  id INTEGER PRIMARY KEY,
  dry_run INTEGER NOT NULL,
  counts TEXT NOT NULL,
  time TEXT NOT NULL
);

CREATE TABLE audit_entry (
  id INTEGER PRIMARY KEY,
  time TEXT NOT NULL,
  actor TEXT NOT NULL,
  role TEXT,
  origin TEXT,
  kind TEXT NOT NULL,
  action TEXT NOT NULL,
  target_type TEXT,
  target_id TEXT,
  data_id TEXT,
  before TEXT,
  after TEXT,
  reason TEXT,
  correlation_id TEXT,
  result TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL
);
CREATE INDEX audit_by_time ON audit_entry(time, target_type, actor);

CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_entry
BEGIN SELECT RAISE(ABORT, 'audit_entry is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_entry
BEGIN SELECT RAISE(ABORT, 'audit_entry is append-only'); END;
"""))
