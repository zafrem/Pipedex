"""Data definition management (§3.1): three-level categories, Data IDs, versions, lifecycle,
concurrent (field-level merge) editing, impact analysis, import/export."""
from __future__ import annotations

import csv
import io
import re
from typing import Any

from .errors import ConflictError, Forbidden, NotFound, ValidationError
from .store import Actor, Store
from .util import add_days, duration_days, jdump, jload, parse_iso

SENSITIVITY = ["public", "internal", "confidential", "restricted"]
DISPOSAL = ["delete", "anonymize", "archive"]
STATUSES = ["draft", "in_review", "active", "deprecated", "retired", "purged"]
RECOVERY_DAYS = 90  # FR-DEL-10

TRANSITIONS = {
    "draft": {"in_review"},
    "in_review": {"draft", "active"},
    "active": {"in_review", "deprecated"},
    "deprecated": {"active", "retired"},
    "retired": set(),
    "purged": set(),
}

_CODE = re.compile(r"^[A-Za-z0-9_]+$")

FIELD_DEFAULTS: dict[str, Any] = {
    "name": "", "definition": "", "description": "", "examples": [], "potential_mismatches": [],
    "retention": None, "regulations": [], "sensitivity": None, "owner": None, "name_hints": [],
    "applicable_types": [], "locale": None, "tags": [],
}
REQUIRED_FOR_ACTIVE = ["definition", "description", "examples", "potential_mismatches",
                       "retention", "regulations", "sensitivity", "owner"]


# --------------------------------------------------------------------- helpers
def norm_code(code: str) -> str:
    if not _CODE.match(code or ""):
        raise ValidationError(f"invalid code {code!r}: use letters, digits and underscore")
    return code.upper()


def split_data_id(data_id: str) -> list[str]:
    parts = data_id.split(".")
    if len(parts) != 3:
        raise ValidationError(f"Data ID must have exactly three levels (L1.L2.L3), got {len(parts)}: {data_id!r}")
    return [norm_code(p) for p in parts]


def _normalize_fields(store: Store, fields: dict) -> dict:
    out = dict(fields)
    unknown = set(out) - set(FIELD_DEFAULTS)
    if unknown:
        raise ValidationError(f"unknown definition fields: {sorted(unknown)}")
    if "examples" in out:
        out["examples"] = [({"value": e} if isinstance(e, str) else dict(e)) for e in out["examples"] or []]
        for e in out["examples"]:
            if "value" not in e:
                raise ValidationError("each example needs a 'value'")
    if "potential_mismatches" in out:
        out["potential_mismatches"] = [({"value": e} if isinstance(e, str) else dict(e))
                                       for e in out["potential_mismatches"] or []]
    if out.get("sensitivity") is not None and out["sensitivity"] not in SENSITIVITY:
        raise ValidationError(f"sensitivity must be one of {SENSITIVITY}")
    ret = out.get("retention")
    if ret is not None:
        if not isinstance(ret, dict) or "duration" not in ret:
            raise ValidationError("retention must be {duration, start_event, disposal_action}")
        duration_days(ret["duration"])
        if ret.get("disposal_action", "delete") not in DISPOSAL:
            raise ValidationError(f"disposal_action must be one of {DISPOSAL}")
        out["retention"] = {"duration": ret["duration"], "start_event": ret.get("start_event", "creation"),
                            "disposal_action": ret.get("disposal_action", "delete")}
    if "regulations" in out:
        ids = []
        for r in out["regulations"] or []:
            if isinstance(r, dict):
                r = ensure_regulation(store, **r)
            if not store.one("SELECT 1 FROM regulation WHERE id=?", (r,)):
                raise ValidationError(f"unknown regulation id {r}")
            ids.append(int(r))
        out["regulations"] = ids
    return out


def ensure_regulation(store: Store, name: str, jurisdiction: str, clause_ref: str = "",
                      requirement_text: str | None = None, url: str | None = None) -> int:
    r = store.one("SELECT id FROM regulation WHERE name=? AND jurisdiction=? AND clause_ref=?",
                  (name, jurisdiction, clause_ref))
    if r:
        return r["id"]
    cur = store.q("INSERT INTO regulation(name,jurisdiction,clause_ref,requirement_text,url) VALUES(?,?,?,?,?)",
                  (name, jurisdiction, clause_ref, requirement_text, url))
    return cur.lastrowid


def category_path(store: Store, category_id: int) -> list:
    path = []
    cid = category_id
    while cid is not None:
        c = store.one("SELECT * FROM category WHERE id=?", (cid,))
        path.append(c)
        cid = c["parent_id"]
    return list(reversed(path))



# ------------------------------------------------------------------ categories
def create_category(store: Store, actor: Actor, code: str, name: str | None = None,
                    parent: str | None = None, retention: dict | None = None,
                    regulations: list | None = None) -> int:
    store.authorize(actor, "definition.write", ("category", code))
    code = norm_code(code)
    with store.tx():
        parent_id, level = None, 1
        if parent:
            parts = [norm_code(p) for p in parent.split(".")]
            if len(parts) > 2:
                raise ValidationError("exactly three levels are allowed; Level 3 items are data definitions")
            p = store.one("SELECT * FROM category WHERE level=1 AND code=?", (parts[0],))
            if p is None:
                raise NotFound(f"category {parts[0]} not found")
            if len(parts) == 2:
                p = store.one("SELECT * FROM category WHERE level=2 AND parent_id=? AND code=?", (p["id"], parts[1]))
                if p is None:
                    raise NotFound(f"category {parent} not found")
                raise ValidationError("a fourth level is not allowed: Level 3 items are data definitions, not categories")
            parent_id, level = p["id"], 2
        if store.one("SELECT 1 FROM category WHERE level=? AND code=? AND parent_id IS ?", (level, code, parent_id)):
            raise ValidationError(f"category {code} already exists")
        if retention:
            duration_days(retention.get("duration"))
        regs = [ensure_regulation(store, **r) if isinstance(r, dict) else int(r) for r in (regulations or [])]
        cur = store.q("INSERT INTO category(level,parent_id,code,name,retention,regulations,created_at) VALUES(?,?,?,?,?,?,?)",
                      (level, parent_id, code, name or code, jdump(retention) if retention else None,
                       jdump(regs), store.now()))
        store.audit(actor, "category.create", "category", cur.lastrowid,
                    after={"code": code, "parent": parent, "level": level})
        return cur.lastrowid


def ensure_category_path(store: Store, actor: Actor, l1: str, l2: str) -> int:
    c1 = store.one("SELECT id FROM category WHERE level=1 AND code=?", (l1,))
    if c1 is None:
        create_category(store, actor, l1)
        c1 = store.one("SELECT id FROM category WHERE level=1 AND code=?", (l1,))
    c2 = store.one("SELECT id FROM category WHERE level=2 AND parent_id=? AND code=?", (c1["id"], l2))
    if c2 is None:
        create_category(store, actor, l2, parent=l1)
        c2 = store.one("SELECT id FROM category WHERE level=2 AND parent_id=? AND code=?", (c1["id"], l2))
    return c2["id"]


def list_categories(store: Store) -> list[dict]:
    out = []
    for r in store.all("SELECT * FROM category ORDER BY level, code"):
        path = ".".join(c["code"] for c in category_path(store, r["id"]))
        out.append({"path": path, "name": r["name"], "level": r["level"],
                    "retention": jload(r["retention"])})
    return out


# ------------------------------------------------------------------ definitions
def get_definition(store: Store, data_id: str) -> dict:
    data_id = ".".join(norm_code(p) for p in data_id.split("."))
    r = store.one("SELECT * FROM data_definition WHERE data_id=?", (data_id,))
    if r is None:
        raise NotFound(f"data definition {data_id} not found")
    fields = {**FIELD_DEFAULTS, **jload(r["fields"], {})}
    path = [c["code"] for c in category_path(store, r["category_id"])] + [r["code"]]
    ret, origin = effective_retention(store, r)
    return {"data_id": r["data_id"], "status": r["status"], "version": r["current_version"],
            "category_path": path, **fields, "effective_retention": ret, "retention_origin": origin,
            "deprecated_at": r["deprecated_at"]}


def effective_retention(store: Store, row) -> tuple[dict | None, str]:
    fields = jload(row["fields"], {})
    if fields.get("retention"):
        return fields["retention"], "own"
    for c in reversed(category_path(store, row["category_id"])):
        if c["retention"]:
            return jload(c["retention"]), f"inherited:{c['code']}"
    return None, "none"


def effective_regulations(store: Store, row) -> list[int]:
    fields = jload(row["fields"], {})
    if fields.get("regulations"):
        return fields["regulations"]
    for c in reversed(category_path(store, row["category_id"])):
        regs = jload(c["regulations"], [])
        if regs:
            return regs
    return []


def missing_required(store: Store, data_id: str) -> list[str]:
    row = store.one("SELECT * FROM data_definition WHERE data_id=?", (data_id,))
    fields = jload(row["fields"], {})
    ret, _ = effective_retention(store, row)
    regs = effective_regulations(store, row)
    missing = []
    for f in REQUIRED_FOR_ACTIVE:
        v = fields.get(f)
        if f == "retention":
            v = ret
        elif f == "regulations":
            v = regs
        if v in (None, "", [], {}):
            missing.append(f)
    return missing


def _write_version(store: Store, actor: Actor, data_id: str, version_no: int, fields: dict,
                   status: str, reason: str | None) -> None:
    store.q("INSERT INTO definition_version(data_id,version_no,snapshot,change_reason,author,state,created_at) "
            "VALUES(?,?,?,?,?,?,?)",
            (data_id, version_no, jdump({"fields": fields, "status": status}), reason, actor.principal,
             status, store.now()))


def create_definition(store: Store, actor: Actor, data_id: str, fields: dict, reason: str | None = None,
                      create_categories: bool = False) -> str:
    store.authorize(actor, "definition.write", ("definition", data_id))
    l1, l2, l3 = split_data_id(data_id)
    data_id = f"{l1}.{l2}.{l3}"
    with store.tx():
        if store.one("SELECT 1 FROM data_definition WHERE data_id=?", (data_id,)):
            raise ValidationError(f"Data ID {data_id} already exists or is reserved (IDs are never reused)")
        c1 = store.one("SELECT id FROM category WHERE level=1 AND code=?", (l1,))
        c2 = c1 and store.one("SELECT id FROM category WHERE level=2 AND parent_id=? AND code=?", (c1["id"], l2))
        if c2 is None:
            if not create_categories:
                raise NotFound(f"category {l1}.{l2} does not exist (create it first)")
            cat_id = ensure_category_path(store, actor, l1, l2)
        else:
            cat_id = c2["id"]
        f = _normalize_fields(store, fields)
        f.setdefault("name", l3.title())
        now = store.now()
        store.q("INSERT INTO data_definition(data_id,category_id,code,status,fields,current_version,created_at,updated_at) "
                "VALUES(?,?,?,'draft',?,1,?,?)", (data_id, cat_id, l3, jdump(f), now, now))
        _write_version(store, actor, data_id, 1, f, "draft", reason or "created")
        store.audit(actor, "definition.create", "definition", data_id, after=f, reason=reason, data_id=data_id)
    return data_id


def update_definition(store: Store, actor: Actor, data_id: str, changes: dict, base_version: int | None = None,
                      reason: str | None = None) -> int:
    """Optimistic concurrency with field-level merge (FR-DEF-13, AC 2).

    If someone else saved since `base_version`, changes to *different* fields merge automatically;
    a change to a field that the other writer also changed (to a different value) raises ConflictError.
    """
    store.authorize(actor, "definition.write", ("definition", data_id))
    data_id = ".".join(norm_code(p) for p in data_id.split("."))
    with store.tx():
        row = store.one("SELECT * FROM data_definition WHERE data_id=?", (data_id,))
        if row is None:
            raise NotFound(data_id)
        if row["status"] in ("retired", "purged"):
            raise ValidationError(f"{data_id} is {row['status']} and cannot be edited")
        current = jload(row["fields"], {})
        changes = _normalize_fields(store, changes)
        if base_version is not None and base_version != row["current_version"]:
            base_row = store.one("SELECT snapshot FROM definition_version WHERE data_id=? AND version_no=?",
                                 (data_id, base_version))
            if base_row is None:
                raise NotFound(f"version {base_version} of {data_id}")
            base = jload(base_row["snapshot"])["fields"]
            conflicts = [k for k, v in changes.items()
                         if current.get(k) != base.get(k) and current.get(k) != v]
            if conflicts:
                raise ConflictError(
                    f"{data_id} was changed by someone else since version {base_version}; "
                    f"conflicting fields: {', '.join(sorted(conflicts))}", conflicts)
        new = {**current, **changes}
        if new == current:
            return row["current_version"]
        status = row["status"]
        if status == "active":
            status = "in_review"  # edits to active items go back through review (§5.6)
        ver = row["current_version"] + 1
        store.q("UPDATE data_definition SET fields=?,current_version=?,status=?,updated_at=? WHERE data_id=?",
                (jdump(new), ver, status, store.now(), data_id))
        _write_version(store, actor, data_id, ver, new, status, reason)
        diff = {k: {"before": current.get(k), "after": new.get(k)} for k in new if new.get(k) != current.get(k)}
        store.audit(actor, "definition.update", "definition", data_id,
                    before={k: v["before"] for k, v in diff.items()},
                    after={k: v["after"] for k, v in diff.items()}, reason=reason, data_id=data_id)
        return ver


def set_status(store: Store, actor: Actor, data_id: str, new: str, reason: str | None = None) -> None:
    action = "definition.restore" if new == "active" else "definition.approve"
    data_id = ".".join(norm_code(p) for p in data_id.split("."))
    row0 = store.one("SELECT status FROM data_definition WHERE data_id=?", (data_id,))
    if row0 is None:
        raise NotFound(data_id)
    if row0["status"] == "deprecated" and new == "active":
        action = "definition.restore"   # Manager+ (FR-DEL-10)
    elif new in ("in_review", "draft"):
        action = "definition.write"
    elif new in ("deprecated", "retired", "active"):
        action = "definition.approve"
    store.authorize(actor, action, ("definition", data_id))
    with store.tx():
        row = store.one("SELECT * FROM data_definition WHERE data_id=?", (data_id,))
        old = row["status"]
        if new not in TRANSITIONS.get(old, set()):
            raise ValidationError(f"cannot move {data_id} from {old} to {new}")
        if new == "active":
            miss = missing_required(store, data_id)
            if miss:
                raise ValidationError(f"required fields missing before activation: {', '.join(miss)}")
            if old == "deprecated":
                dep = row["deprecated_at"]
                if dep and (parse_iso(store.now()) - parse_iso(dep)).days > RECOVERY_DAYS:
                    raise ValidationError(f"recovery window ({RECOVERY_DAYS} days) has passed")
        ver = row["current_version"] + 1
        store.q("UPDATE data_definition SET status=?,current_version=?,updated_at=?,deprecated_at=? WHERE data_id=?",
                (new, ver, store.now(), store.now() if new == "deprecated" else (None if new == "active" else row["deprecated_at"]),
                 data_id))
        _write_version(store, actor, data_id, ver, jload(row["fields"], {}), new, reason)
        if new == "deprecated":
            # past detections stay but are marked out of scope (AC 29)
            store.q("UPDATE detection SET status='out_of_scope' WHERE data_id=? AND status='detected'", (data_id,))
        if old == "deprecated" and new == "active":
            store.q("UPDATE detection SET status='detected' WHERE data_id=? AND status='out_of_scope'", (data_id,))
        store.audit(actor, "definition.status", "definition", data_id, before={"status": old},
                    after={"status": new}, reason=reason, data_id=data_id)


def move_definition(store: Store, actor: Actor, data_id: str, new_category: str, reason: str | None = None) -> None:
    """Move to another Level-2 category. The Data ID does not change (FR-DEF-02, FR-DEF-04)."""
    store.authorize(actor, "definition.write", ("definition", data_id))
    data_id = ".".join(norm_code(p) for p in data_id.split("."))
    l1, l2 = [norm_code(p) for p in new_category.split(".")]
    with store.tx():
        row = store.one("SELECT * FROM data_definition WHERE data_id=?", (data_id,))
        if row is None:
            raise NotFound(data_id)
        cat = ensure_category_path(store, actor, l1, l2)
        ver = row["current_version"] + 1
        old_path = ".".join(c["code"] for c in category_path(store, row["category_id"]))
        store.q("UPDATE data_definition SET category_id=?,current_version=?,updated_at=? WHERE data_id=?",
                (cat, ver, store.now(), data_id))
        _write_version(store, actor, data_id, ver, jload(row["fields"], {}), row["status"],
                       reason or f"moved {old_path} -> {l1}.{l2} (Data ID unchanged)")
        store.audit(actor, "definition.move", "definition", data_id, before={"category": old_path},
                    after={"category": f"{l1}.{l2}"}, reason=reason, data_id=data_id)


def impact(store: Store, data_id: str) -> dict:
    """What a delete/move/deprecate would touch (FR-DEL-02)."""
    data_id = ".".join(norm_code(p) for p in data_id.split("."))
    g = lambda sql, p=(data_id,): store.val(sql, p, 0)  # noqa: E731
    return {
        "data_id": data_id,
        "rules": g("SELECT count(*) FROM detection_rule WHERE data_id=?"),
        "detections": g("SELECT count(*) FROM detection WHERE data_id=?"),
        "assets_with_detections": g("SELECT count(DISTINCT asset_id) FROM detection WHERE data_id=?"),
        "inherited_classifications": g("SELECT count(*) FROM inherited_classification WHERE data_id=?"),
        "open_findings": g("SELECT count(*) FROM finding WHERE status NOT IN ('verified') AND data_ids LIKE ?",
                           (f'%"{data_id}"%',)),
        "overrides": g("SELECT count(*) FROM detection_override WHERE data_id=?"),
    }


def purge_definition(store: Store, actor: Actor, data_id: str, reason: str) -> None:
    """Admin-only, requires a reason. The Data ID stays reserved as a tombstone (FR-DEL-03)."""
    store.authorize(actor, "definition.purge", ("definition", data_id))
    if not reason:
        raise ValidationError("a reason is required to purge")
    data_id = ".".join(norm_code(p) for p in data_id.split("."))
    with store.tx():
        row = store.one("SELECT * FROM data_definition WHERE data_id=?", (data_id,))
        if row is None:
            raise NotFound(data_id)
        if row["status"] not in ("deprecated", "retired"):
            raise ValidationError("only deprecated or retired items can be purged")
        hold = store.val("SELECT count(*) FROM legal_hold WHERE released_at IS NULL AND "
                         "(scope_type='system' OR (scope_type='definition' AND scope_ref=?))", (data_id,), 0)
        if hold:
            raise Forbidden("blocked by legal hold (FR-DEL-12)")
        ver = row["current_version"] + 1
        store.q("UPDATE data_definition SET status='purged',fields='{}',current_version=?,updated_at=? WHERE data_id=?",
                (ver, store.now(), data_id))
        _write_version(store, actor, data_id, ver, {}, "purged", reason)
        store.audit(actor, "definition.purge", "definition", data_id, reason=reason, data_id=data_id)


def history(store: Store, data_id: str) -> list[dict]:
    return [{"version": r["version_no"], "state": r["state"], "author": r["author"], "time": r["created_at"],
             "reason": r["change_reason"], "snapshot": jload(r["snapshot"])}
            for r in store.all("SELECT * FROM definition_version WHERE data_id=? ORDER BY version_no", (data_id,))]


def restore_version(store: Store, actor: Actor, data_id: str, version_no: int) -> int:
    snap = next((h for h in history(store, data_id) if h["version"] == version_no), None)
    if snap is None:
        raise NotFound(f"version {version_no}")
    return update_definition(store, actor, data_id, snap["snapshot"]["fields"],
                             reason=f"restore of version {version_no}")


def list_definitions(store: Store, status: str | None = None, prefix: str | None = None) -> list[dict]:
    sql, params = "SELECT data_id FROM data_definition", []
    cl = []
    if status:
        cl.append("status=?")
        params.append(status)
    if prefix:
        cl.append("data_id LIKE ?")
        params.append(prefix.upper() + "%")
    if cl:
        sql += " WHERE " + " AND ".join(cl)
    return [get_definition(store, r["data_id"]) for r in store.all(sql + " ORDER BY data_id", params)]


# --------------------------------------------------------------- import/export
def export_definitions(store: Store) -> dict:
    regs = {r["id"]: {"name": r["name"], "jurisdiction": r["jurisdiction"], "clause_ref": r["clause_ref"],
                      "requirement_text": r["requirement_text"], "url": r["url"]}
            for r in store.all("SELECT * FROM regulation")}
    cats = [{"code": c["code"], "name": c["name"], "retention": jload(c["retention"]),
             "parent": None if c["parent_id"] is None else
             store.val("SELECT code FROM category WHERE id=?", (c["parent_id"],))}
            for c in store.all("SELECT * FROM category ORDER BY level, id")]
    defs = []
    for d in list_definitions(store):
        if d["status"] == "purged":
            continue
        f = {k: d[k] for k in FIELD_DEFAULTS}
        f["regulations"] = [regs[i] for i in f["regulations"] if i in regs]
        defs.append({"data_id": d["data_id"], "status": d["status"], "fields": f})
    return {"format": "pipedex-definitions/1", "categories": cats, "definitions": defs}


def import_definitions(store: Store, actor: Actor, doc: dict, activate: bool = False) -> dict:
    """Declarative import (FR-DEF-11). Existing items are updated, new ones created as draft."""
    if doc.get("format") != "pipedex-definitions/1":
        raise ValidationError("unsupported definitions file (expected format pipedex-definitions/1)")
    created = updated = 0
    for c in doc.get("categories", []):
        parent = c.get("parent")
        if parent and "." not in parent:
            pass
        exists = store.one("SELECT 1 FROM category WHERE code=? AND level=?", (norm_code(c["code"]), 2 if parent else 1))
        if not exists:
            create_category(store, actor, c["code"], c.get("name"), parent, c.get("retention"))
    for d in doc.get("definitions", []):
        data_id = d["data_id"]
        if store.one("SELECT 1 FROM data_definition WHERE data_id=?", (data_id.upper(),)):
            update_definition(store, actor, data_id, d["fields"], reason="import")
            updated += 1
        else:
            create_definition(store, actor, data_id, d["fields"], reason="import", create_categories=True)
            created += 1
        if activate and d.get("status") == "active":
            for step in ("in_review", "active"):
                cur = get_definition(store, data_id)["status"]
                if cur != "active" and step in TRANSITIONS[cur]:
                    set_status(store, actor, data_id, step, "import")
    return {"created": created, "updated": updated}


CSV_COLUMNS = ["data_id", "definition", "description", "examples", "potential_mismatches",
               "retention_duration", "retention_start_event", "retention_action", "sensitivity", "owner",
               "name_hints", "tags"]


def import_csv(store: Store, actor: Actor, text: str) -> dict:
    """Bulk load from spreadsheet CSV. Lists use '|' ; example entries may be 'value~note'."""
    created = updated = 0
    for row in csv.DictReader(io.StringIO(text)):
        def lst(k):
            return [x for x in (row.get(k) or "").split("|") if x.strip()]
        def pairs(k):
            out = []
            for x in lst(k):
                v, _, n = x.partition("~")
                out.append({"value": v.strip(), "note": n.strip()} if n else {"value": v.strip()})
            return out
        fields = {"definition": row.get("definition") or "", "description": row.get("description") or "",
                  "examples": pairs("examples"), "potential_mismatches": pairs("potential_mismatches"),
                  "sensitivity": row.get("sensitivity") or None, "owner": row.get("owner") or None,
                  "name_hints": lst("name_hints"), "tags": lst("tags")}
        if row.get("retention_duration"):
            fields["retention"] = {"duration": row["retention_duration"],
                                   "start_event": row.get("retention_start_event") or "creation",
                                   "disposal_action": row.get("retention_action") or "delete"}
        fields = {k: v for k, v in fields.items() if v not in (None, "", [])}
        data_id = row["data_id"].strip()
        if store.one("SELECT 1 FROM data_definition WHERE data_id=?", (data_id.upper(),)):
            update_definition(store, actor, data_id, fields, reason="csv import")
            updated += 1
        else:
            create_definition(store, actor, data_id, fields, reason="csv import", create_categories=True)
            created += 1
    return {"created": created, "updated": updated}
