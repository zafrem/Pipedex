"""Inventory (§3.6): stable asset identity, lifecycle, manual overlay, search and export."""
from __future__ import annotations

import csv
import io
import json
from datetime import timedelta
from typing import Any

from . import attributes as A
from .errors import NotFound, ValidationError
from .store import Actor, Store
from .util import jdump, jload, parse_iso, iso

OVERLAY_FIELDS = ("owner", "description", "tags", "ignore", "classification")
GRACE_DAYS_DEFAULT = 30   # missing -> deleted (FR-DEL-04)


def make_urn(platform: str, source: str, path: str) -> str:
    return f"pipedex:{platform}:{source}:" + ":".join(path.split("/"))


class Counters(dict):
    def bump(self, k: str, n: int = 1) -> None:
        self[k] = self.get(k, 0) + n


def upsert_asset(store: Store, src, kind: str, name: str, path: str, native_type: str | None,
                 native_ids: dict | None, parent_id: int | None, counters: Counters) -> int:
    """Insert or refresh an asset. Identity = (source, path); a vanished asset that reappears keeps its
    id and therefore its manual annotations (FR-DEL-06). Returns asset id."""
    now = store.now()
    row = store.one("SELECT * FROM asset WHERE source_id=? AND path=?", (src["id"], path))
    if row is None:
        cur = store.q("INSERT INTO asset(source_id,parent_id,kind,native_type,name,path,urn,native_ids,status,origin,"
                      "first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?, 'active','auto',?,?)",
                      (src["id"], parent_id, kind, native_type, name, path,
                       make_urn(src["platform"], src["name"], path), jdump(native_ids or {}), now, now))
        store.q("INSERT INTO asset_version(asset_id,valid_from,snapshot,change_type) VALUES(?,?,?,'created')",
                (cur.lastrowid, now, jdump({"name": name, "type": native_type, "path": path})))
        counters.bump("created_" + kind)
        return cur.lastrowid
    changes = []
    if row["status"] != "active":
        changes.append("reappeared")
        counters.bump("reappeared")
    if row["native_type"] != native_type:
        changes.append("type_changed")
        counters.bump("type_changed")
    if changes:
        store.q("UPDATE asset_version SET valid_to=? WHERE asset_id=? AND valid_to IS NULL", (now, row["id"]))
        store.q("INSERT INTO asset_version(asset_id,valid_from,snapshot,change_type) VALUES(?,?,?,?)",
                (row["id"], now, jdump({"name": name, "type": native_type, "path": path}), changes[0]))
    store.q("UPDATE asset SET status='active',missing_since=NULL,last_seen=?,native_type=?,native_ids=?,parent_id=? "
            "WHERE id=?", (now, native_type, jdump(native_ids or {}), parent_id, row["id"]))
    return row["id"]


def apply_lifecycle(store: Store, src, seen: set[int], scope_object_ids: set[int] | None,
                    grace_days: int, counters: Counters) -> None:
    """Mark unseen assets missing/deleted. Called only after a *complete* evaluation of the source
    (FR-DEL-04): partial, failed or not-evaluated scans never mark anything missing (AC 13, 27).

    scope_object_ids: objects whose fields were fully described this run; fields of other objects are left
    alone. Manual assets are never touched (FR-MAN-04)."""
    now = store.now()
    rows = store.all("SELECT id,kind,parent_id,status,missing_since FROM asset WHERE source_id=? AND origin='auto' "
                     "AND status IN ('active','missing')", (src["id"],))
    for r in rows:
        if r["id"] in seen:
            continue
        if r["kind"] == "field" and (scope_object_ids is None or r["parent_id"] not in scope_object_ids):
            continue
        if r["status"] == "active":
            store.q("UPDATE asset SET status='missing',missing_since=? WHERE id=?", (now, r["id"]))
            store.q("UPDATE asset_version SET valid_to=? WHERE asset_id=? AND valid_to IS NULL", (now, r["id"]))
            counters.bump("missing")
        else:
            since = parse_iso(r["missing_since"] or now)
            if parse_iso(now) - since >= timedelta(days=grace_days):
                store.q("UPDATE asset SET status='deleted' WHERE id=?", (r["id"],))
                counters.bump("deleted")


def detect_renames(store: Store, src, run_id: int) -> int:
    """Suggest renames: a missing object and a newly created object with the same native id or the same
    field signature (FR-INV-04). Never applied automatically."""
    n = 0
    missing = store.all("SELECT * FROM asset WHERE source_id=? AND kind='object' AND status='missing' "
                        "AND origin='auto'", (src["id"],))
    fresh = store.all("SELECT * FROM asset WHERE source_id=? AND kind='object' AND status='active' AND first_seen>=?"
                      " AND origin='auto'", (src["id"], store.val("SELECT started_at FROM run WHERE id=?", (run_id,), "")))

    def signature(a):
        return sorted((f["name"], f["native_type"] or "") for f in
                      store.all("SELECT name,native_type FROM asset WHERE parent_id=? AND kind='field'", (a["id"],)))
    for m in missing:
        for f in fresh:
            same_id = jload(m["native_ids"], {}) and jload(m["native_ids"], {}) == jload(f["native_ids"], {})
            sig = signature(m)
            if same_id or (sig and sig == signature(f)):
                store.add_suggestion("rename", "asset", str(m["id"]),
                                     {"from": m["path"], "to": f["path"], "new_asset_id": f["id"]},
                                     {"signal": "native_id" if same_id else "field_signature"}, run_id)
                n += 1
    return n


# --------------------------------------------------------------------- queries
def resolve_asset(store: Store, ref: str | int, source: str | None = None) -> dict:
    r = None
    if isinstance(ref, int) or str(ref).isdigit():
        r = store.one("SELECT * FROM asset WHERE id=?", (int(ref),))
    elif str(ref).startswith("pipedex:"):
        r = store.one("SELECT * FROM asset WHERE urn=?", (ref,))
    elif source:
        r = store.one("SELECT a.* FROM asset a JOIN source s ON s.id=a.source_id WHERE s.name=? AND a.path=?",
                      (source, ref))
    else:
        rows = store.all("SELECT * FROM asset WHERE path=?", (ref,))
        if len(rows) > 1:
            raise ValidationError(f"{ref!r} is ambiguous across sources; give --source or the URN")
        r = rows[0] if rows else None
    if r is None:
        raise NotFound(f"asset {ref!r}")
    return dict(r)


def effective_field(store: Store, asset_id: int, key: str) -> dict:
    return store.ov_effective("asset", asset_id, key)


def latest_evaluated_run(store: Store, asset_id: int) -> int | None:
    return store.val("SELECT max(run_id) FROM coverage WHERE asset_id=? AND status='evaluated'", (asset_id,))


def current_detections(store: Store, asset_id: int) -> list[dict]:
    """Detections from the asset's latest *evaluated* run (not-evaluated runs never read as 'clean')."""
    run = latest_evaluated_run(store, asset_id)
    if run is None:
        return []
    return [dict(r) for r in store.all(
        "SELECT * FROM detection WHERE asset_id=? AND run_id=? AND status IN ('detected','inherited') "
        "ORDER BY data_id", (asset_id, run))]


def coverage_of(store: Store, asset_id: int) -> dict | None:
    r = store.one("SELECT * FROM coverage WHERE asset_id=? ORDER BY run_id DESC LIMIT 1", (asset_id,))
    if r is None:
        return None
    c = dict(r)
    if c["status"] == "evaluated" and c["sample_size"] is not None and c["min_detectable_prevalence"]:
        c["statement"] = (f"evaluated on {c['sample_size']} sampled values; anything not listed was "
                          f"not detected in sample (min. detectable prevalence "
                          f"{c['min_detectable_prevalence'] * 100:.1f}% at 95%)")
    elif c["status"] != "evaluated":
        c["statement"] = f"{c['status'].replace('_', ' ')}" + (f" ({c['reason']})" if c["reason"] else "")
    return c


def show_asset(store: Store, asset_id: int) -> dict:
    a = dict(store.one("SELECT * FROM asset WHERE id=?", (asset_id,)) or {})
    if not a:
        raise NotFound(f"asset {asset_id}")
    src = store.one("SELECT name,platform FROM source WHERE id=?", (a["source_id"],))
    a["source"], a["platform"] = src["name"], src["platform"]
    for k in OVERLAY_FIELDS:
        a[k] = store.ov_effective("asset", asset_id, k)
    a["attributes"] = {k: v for k, v in A.all_effective(store, asset_id).items()}
    a["detections"] = current_detections(store, asset_id)
    a["coverage"] = coverage_of(store, asset_id)
    for d in a["detections"]:
        d["retention"] = retention_for(store, d["data_id"])
    return a


def retention_for(store: Store, data_id: str) -> dict | None:
    from .definitions import get_definition
    try:
        d = get_definition(store, data_id)
    except NotFound:
        return None
    return {"period": (d["effective_retention"] or {}).get("duration"),
            "disposal": (d["effective_retention"] or {}).get("disposal_action"),
            "origin": d["retention_origin"], "regulations": d["regulations"]}


def search(store: Store, *, data_id: str | None = None, sensitivity: str | None = None,
           platform: str | None = None, source: str | None = None, owner: str | None = None,
           tag: str | None = None, kind: str | None = None, status: str | None = "active",
           name: str | None = None, last_write_older_than_days: int | None = None,
           attr_unknown: str | None = None, columns: list[str] | None = None) -> list[dict]:
    """Search/filter inventory (FR-INV-05, FR-MET-12)."""
    sql = ("SELECT a.id FROM asset a JOIN source s ON s.id=a.source_id WHERE 1=1")
    params: list[Any] = []
    if kind:
        sql += " AND a.kind=?"
        params.append(kind)
    if status:
        sql += " AND a.status=?"
        params.append(status)
    if platform:
        sql += " AND s.platform=?"
        params.append(platform)
    if source:
        sql += " AND s.name=?"
        params.append(source)
    if name:
        sql += " AND a.name LIKE ?"
        params.append(f"%{name}%")
    out = []
    from .definitions import get_definition
    for r in store.all(sql + " ORDER BY a.path", params):
        a = show_asset(store, r["id"])
        dets = a["detections"]
        # object-level view includes the detections of its fields
        if a["kind"] == "object":
            for f in store.all("SELECT id FROM asset WHERE parent_id=? AND kind='field' AND status='active'", (a["id"],)):
                dets = dets + current_detections(store, f["id"])
        if data_id and not any(d["data_id"].startswith(data_id.upper().rstrip("*")) for d in dets):
            continue
        if sensitivity:
            ok = False
            for d in dets:
                try:
                    if get_definition(store, d["data_id"])["sensitivity"] == sensitivity:
                        ok = True
                except NotFound:
                    pass
            if not ok:
                continue
        if owner and a["owner"]["value"] != owner:
            continue
        if tag and tag not in (a["tags"]["value"] or []):
            continue
        if last_write_older_than_days is not None:
            lw = a["attributes"]["last_write"]
            if lw["value"] is None:
                continue
            if parse_iso(lw["value"]) > parse_iso(store.now()) - timedelta(days=last_write_older_than_days):
                continue
        if attr_unknown and a["attributes"].get(attr_unknown, {}).get("origin") != "unknown":
            continue
        a["data_ids"] = sorted({d["data_id"] for d in dets})
        out.append(a)
    return out


def export(rows: list[dict], fmt: str, columns: list[str] | None = None) -> str:
    cols = ["id", "urn", "kind", "status", "owner", "data_ids"] + [c for c in (columns or [])]
    flat = []
    for a in rows:
        r = {"id": a["id"], "urn": a["urn"], "kind": a["kind"], "status": a["status"],
             "owner": a["owner"]["value"], "data_ids": ";".join(a.get("data_ids", []))}
        for c in columns or []:
            e = a["attributes"].get(c)
            r[c] = None if e is None else (e["value"] if e["origin"] != "unknown" else "unknown")
        flat.append(r)
    if fmt == "json":
        return json.dumps(flat, indent=2, default=str)
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=cols)
    w.writeheader()
    w.writerows(flat)
    return buf.getvalue()


# ----------------------------------------------------------- manual overlay API
def set_overlay(store: Store, actor: Actor, asset_id: int, key: str, value: Any, note: str | None = None) -> None:
    store.authorize(actor, "asset.edit", ("asset", str(asset_id)))
    if key not in OVERLAY_FIELDS:
        raise ValidationError(f"manual field must be one of {OVERLAY_FIELDS}")
    if not store.one("SELECT 1 FROM asset WHERE id=?", (asset_id,)):
        raise NotFound(f"asset {asset_id}")
    if key == "tags" and not isinstance(value, list):
        value = [v for v in str(value).split(",") if v]
    if key == "ignore":
        value = str(value).lower() in ("1", "true", "yes") if not isinstance(value, bool) else value
    store.ov_set_manual(actor, "asset", asset_id, key, value, note)


def release_overlay(store: Store, actor: Actor, asset_id: int, key: str) -> None:
    store.authorize(actor, "asset.edit", ("asset", str(asset_id)))
    store.ov_release(actor, "asset", asset_id, key)


def add_manual_asset(store: Store, actor: Actor, source: str, path: str, kind: str = "object",
                     description: str | None = None) -> int:
    """Register an asset that cannot be scanned (FR-INV-06). Never marked missing by scans."""
    store.authorize(actor, "asset.edit", ("asset", path))
    from .sources import get_source
    src = get_source(store, source)
    with store.tx():
        if store.one("SELECT 1 FROM asset WHERE source_id=? AND path=?", (src["id"], path)):
            raise ValidationError(f"asset {path!r} already exists")
        now = store.now()
        cur = store.q("INSERT INTO asset(source_id,kind,name,path,urn,status,origin,first_seen,last_seen) "
                      "VALUES(?,?,?,?,?,'active','manual',?,?)",
                      (src["id"], kind, path.split("/")[-1], path, make_urn(src["platform"], src["name"], path), now, now))
        store.audit(actor, "asset.add_manual", "asset", cur.lastrowid, after={"path": path, "kind": kind})
        if description:
            store.ov_set_manual(actor, "asset", cur.lastrowid, "description", description)
        return cur.lastrowid


def set_detection_override(store: Store, actor: Actor, asset_id: int, data_id: str, action: str,
                           reason: str) -> None:
    """Force or suppress a data item on a field; protected from automation (FR-MAN-08)."""
    store.authorize(actor, "asset.edit", ("asset", str(asset_id)))
    if action not in ("force", "suppress", "false_positive"):
        raise ValidationError("action must be force, suppress or false_positive")
    if not reason:
        raise ValidationError("a reason is required")
    with store.tx():
        store.q("INSERT INTO detection_override(asset_id,data_id,action,reason,actor,created_at) VALUES(?,?,?,?,?,?) "
                "ON CONFLICT(asset_id,data_id) DO UPDATE SET action=excluded.action,reason=excluded.reason,"
                "actor=excluded.actor,created_at=excluded.created_at",
                (asset_id, data_id.upper(), action, reason, actor.principal, store.now()))
        store.audit(actor, "detection.override", "asset", asset_id, after={"data_id": data_id, "action": action},
                    reason=reason, data_id=data_id.upper())


def unlinked_assets(store: Store, source: str | None = None) -> list[dict]:
    """Objects with no active lineage link (FR-UI-LIN-09 / AC 26)."""
    sql = ("SELECT a.id,a.urn,a.path FROM asset a JOIN source s ON s.id=a.source_id "
           "WHERE a.kind='object' AND a.status='active' AND NOT EXISTS (SELECT 1 FROM link l WHERE "
           "l.state IN ('active','confirmed') AND (l.source_asset_id=a.id OR l.target_asset_id=a.id))")
    params: list = []
    if source:
        sql += " AND s.name=?"
        params.append(source)
    return [dict(r) for r in store.all(sql + " ORDER BY a.path", params)]
