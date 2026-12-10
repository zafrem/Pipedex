"""Metadata and configuration attributes (§3.6.1): typed, overlay-aware (manual vs collected)."""
from __future__ import annotations

import csv
import io
import re
from typing import Any

from .errors import NotFound, ValidationError
from .store import Actor, Store
from .util import duration_days, jdump, jload, parse_iso

BUILT_IN = [
    # key, label, group, type, unit, levels, collectable, inheritable
    ("row_count", "Row / object count", "volume", "int", "rows", ["object"], 1, 0),
    ("column_count", "Column count", "volume", "int", "columns", ["object"], 1, 0),
    ("size_bytes", "Size", "volume", "bytes", "bytes", ["container", "object"], 1, 0),
    ("last_write", "Last write time", "freshness", "timestamp", None, ["container", "object"], 1, 1),
    ("encryption_at_rest", "Encryption at rest", "protection", "bool", None, ["container", "object"], 1, 1),
    ("retention", "Configured retention", "retention", "duration", None, ["container", "object"], 1, 1),
]
NUMERIC_TYPES = ("int", "float", "bytes", "timestamp")


def ensure_builtin(store: Store) -> None:
    for key, label, grp, typ, unit, levels, coll, inh in BUILT_IN:
        if not store.one("SELECT 1 FROM attribute_definition WHERE key=?", (key,)):
            store.q("INSERT INTO attribute_definition(key,label,grp,type,unit,levels,collectable,manual_allowed,"
                    "inheritable,built_in) VALUES(?,?,?,?,?,?,?,1,?,1)",
                    (key, label, grp, typ, unit, jdump(levels), coll, inh))


def definition(store: Store, key: str):
    r = store.one("SELECT * FROM attribute_definition WHERE key=? AND retired=0", (key,))
    if r is None:
        raise NotFound(f"unknown attribute {key!r}")
    return r


def define_attribute(store: Store, actor: Actor, key: str, label: str, type_: str, levels: list[str] | None = None,
                     allowed_values: list[str] | None = None, unit: str | None = None, group: str = "custom",
                     inheritable: bool = False) -> None:
    store.authorize(actor, "attribute.define", ("attribute", key))
    if not re.fullmatch(r"[a-z][a-z0-9_]{1,40}", key):
        raise ValidationError("attribute key must be lower_snake_case")
    if type_ == "enum" and not allowed_values:
        raise ValidationError("enum attributes need allowed values")
    with store.tx():
        if store.one("SELECT 1 FROM attribute_definition WHERE key=?", (key,)):
            raise ValidationError(f"attribute {key!r} already exists")
        store.q("INSERT INTO attribute_definition(key,label,grp,type,unit,allowed_values,levels,collectable,"
                "manual_allowed,inheritable,built_in) VALUES(?,?,?,?,?,?,?,0,1,?,0)",
                (key, label, group, type_, unit, jdump(allowed_values) if allowed_values else None,
                 jdump(levels or ["object", "container"]), int(inheritable)))
        store.audit(actor, "attribute.define", "attribute", key,
                    after={"label": label, "type": type_, "levels": levels, "allowed": allowed_values})


def validate_value(defn, value: Any) -> Any:
    t = defn["type"]
    try:
        if t == "int" or t == "bytes":
            if isinstance(value, bool):
                raise ValueError
            return int(value)
        if t == "float":
            return float(value)
        if t == "bool":
            if isinstance(value, bool):
                return value
            s = str(value).strip().lower()
            if s in ("true", "yes", "1"):
                return True
            if s in ("false", "no", "0"):
                return False
            raise ValueError
        if t == "timestamp":
            parse_iso(str(value))
            return str(value)
        if t == "duration":
            duration_days(str(value))
            return str(value)
        if t == "enum":
            allowed = jload(defn["allowed_values"], [])
            if str(value) not in allowed:
                raise ValidationError(f"{defn['key']}: value must be one of {allowed}")
            return str(value)
        return str(value)
    except ValidationError:
        raise
    except (ValueError, TypeError):
        raise ValidationError(f"{defn['key']}: {value!r} is not a valid {t}")


def set_manual(store: Store, actor: Actor, asset_id: int, key: str, value: Any, note: str | None = None,
               review_by: str | None = None) -> None:
    store.authorize(actor, "attribute.set", ("asset", str(asset_id)))
    d = definition(store, key)
    if not d["manual_allowed"]:
        raise ValidationError(f"{key} cannot be set manually")
    v = validate_value(d, value)
    kind = store.val("SELECT kind FROM asset WHERE id=?", (asset_id,))
    if kind is None:
        raise NotFound(f"asset {asset_id}")
    if kind not in jload(d["levels"], []) and kind != "field":
        raise ValidationError(f"attribute {key} applies to {jload(d['levels'])}, not {kind}")
    store.ov_set_manual(actor, "asset", asset_id, key, v, note, review_by)


def effective(store: Store, asset_id: int, key: str) -> dict:
    d = definition(store, key)

    def inherited():
        if not d["inheritable"]:
            return None
        pid = store.val("SELECT parent_id FROM asset WHERE id=?", (asset_id,))
        reason = None
        while pid is not None:
            e = store.ov_effective("asset", pid, key)
            if e["origin"] != "unknown":
                return {**e, "origin": "inherited", "inherited_from": pid}
            reason = reason or e.get("reason")
            pid = store.val("SELECT parent_id FROM asset WHERE id=?", (pid,))
        if reason:   # an ancestor tried and could not collect it: say why instead of a bare 'unknown'
            return {"value": None, "origin": "unknown", "stale": False, "reason": reason}
        return None

    return store.ov_effective("asset", asset_id, key, inherited)


def all_effective(store: Store, asset_id: int) -> dict[str, dict]:
    return {r["key"]: effective(store, asset_id, r["key"])
            for r in store.all("SELECT key FROM attribute_definition WHERE retired=0 ORDER BY key")}


def record_collected(store: Store, asset_id: int, key: str, value: Any, run_id: int,
                     confidence: str, method: str) -> None:
    d = store.one("SELECT * FROM attribute_definition WHERE key=?", (key,))
    if d is None:
        return
    prev = store.ov_row("asset", asset_id, key)
    prev_val = jload(prev["auto_value"]) if prev is not None and prev["auto_value"] is not None else None
    store.ov_set_auto("asset", asset_id, key, value, run_id, {"confidence": confidence, "method": method})
    if d["type"] in NUMERIC_TYPES:
        store.q("INSERT INTO attribute_history(asset_id,key,run_id,value,as_of,change_event) VALUES(?,?,?,?,?,0)",
                (asset_id, key, run_id, jdump(value), store.now()))
    elif prev_val is not None and prev_val != value:   # configuration change event (FR-MET-11)
        store.q("INSERT INTO attribute_history(asset_id,key,run_id,value,as_of,change_event) VALUES(?,?,?,?,?,1)",
                (asset_id, key, run_id, jdump({"from": prev_val, "to": value}), store.now()))


def record_not_collected(store: Store, asset_id: int, key: str, run_id: int, reason: str) -> None:
    store.ov_set_auto("asset", asset_id, key, None, run_id, {"not_collected": reason})


def import_csv(store: Store, actor: Actor, text: str, source: str | None = None) -> int:
    """Bulk manual values: columns asset (urn or path), key, value[, note]. Imported values are manual."""
    from .inventory import resolve_asset
    n = 0
    for row in csv.DictReader(io.StringIO(text)):
        a = resolve_asset(store, row["asset"], source)
        set_manual(store, actor, a["id"], row["key"].strip(), row["value"], row.get("note") or "csv import")
        n += 1
    return n
