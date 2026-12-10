"""Backend-neutral export/import and consistent backup of the metadata store (FR-DB-08, FR-DB-09)."""
from __future__ import annotations

import json
import sqlite3

from .errors import ValidationError
from .store import Actor, Store

FORMAT = "pipedex-store/1"


def tables(store: Store) -> list[str]:
    return [r[0] for r in store.all("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' "
                                    "AND name NOT IN ('meta') ORDER BY name")]


def export_store(store: Store, actor: Actor) -> dict:
    store.authorize(actor, "db.admin")
    with store.tx():
        doc = {"format": FORMAT, "schema_version": store.schema_version(), "tables": {}}
        for t in tables(store):
            doc["tables"][t] = [dict(r) for r in store.all(f"SELECT * FROM {t}")]
        store.audit(actor, "db.export", "store", None, after={"tables": len(doc["tables"])})
    return doc


def import_store(store: Store, actor: Actor, doc: dict) -> dict:
    """Load an export into an empty (freshly migrated) store, keeping ids, provenance, manual layers and the
    audit chain intact."""
    if doc.get("format") != FORMAT:
        raise ValidationError("not a pipedex-store export")
    if doc["schema_version"] != store.schema_version():
        raise ValidationError(f"schema version mismatch: export {doc['schema_version']}, store {store.schema_version()}")
    # the freshly bootstrapped store has only its bootstrap rows; refuse if anything real exists
    if store.val("SELECT count(*) FROM source", default=0) or store.val("SELECT count(*) FROM data_definition", default=0):
        raise ValidationError("target store is not empty")
    counts = {}
    store.conn.execute("PRAGMA foreign_keys=OFF")
    try:
        with store.tx():
            # drop bootstrap rows; the import brings its own users, attributes, rules and audit chain
            for t in ("posture_rule", "attribute_definition", "user"):
                store.q(f"DELETE FROM {t}")
            store.conn.execute("DROP TRIGGER audit_no_delete")
            store.q("DELETE FROM audit_entry")
            store.conn.execute("CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_entry "
                               "BEGIN SELECT RAISE(ABORT, 'audit_entry is append-only'); END")
            for t, rows in doc["tables"].items():
                if t not in tables(store):
                    continue
                for r in rows:
                    cols = list(r)
                    store.q(f"INSERT INTO {t}({','.join(cols)}) VALUES({','.join('?' * len(cols))})", [r[c] for c in cols])
                counts[t] = len(rows)
    finally:
        store.conn.execute("PRAGMA foreign_keys=ON")
    problems = store.verify_audit()
    if problems:
        raise ValidationError("imported audit chain does not verify: " + "; ".join(problems[:3]))
    return counts


def backup(store: Store, actor: Actor, dest: str) -> None:
    """Consistent online backup via SQLite's backup API, never a plain file copy of a live database."""
    store.authorize(actor, "db.admin")
    out = sqlite3.connect(dest)
    try:
        store.conn.backup(out)
    finally:
        out.close()
    with store.tx():
        store.audit(actor, "db.backup", "store", None, after={"dest": "<file>"})
