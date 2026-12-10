"""Posture and retention findings, risk scores, suggestions (§3.6.1 FR-MET-14, §3.14.3, §3.15).

Coverage honesty (FR-POS-13): an asset that was not evaluated, or whose attribute is unknown, is reported
as `unknown`, never as compliant."""
from __future__ import annotations

import json
from typing import Any

from . import attributes as A
from . import lineage as L
from .definitions import SENSITIVITY, get_definition
from .errors import NotFound, ValidationError
from .inventory import current_detections, resolve_asset
from .store import Actor, Store
from .util import add_days, duration_days, jdump, jload, parse_iso, sha256

SEVERITY_WEIGHT = {"low": 1, "medium": 3, "high": 6, "critical": 10}
SENS_WEIGHT = {"public": 0, "internal": 1, "confidential": 3, "restricted": 5}
LIFECYCLE = {
    "open": {"acknowledged", "assigned", "accepted_exception", "resolved"},
    "acknowledged": {"assigned", "accepted_exception", "resolved", "open"},
    "assigned": {"acknowledged", "accepted_exception", "resolved", "open"},
    "accepted_exception": {"open", "resolved"},
    "resolved": {"open", "verified"},
    "verified": {"open"},
}

DEFAULT_RULES = [
    ("restricted_unencrypted", "Restricted data without encryption at rest", "high",
     {"sensitivity": "restricted", "attr": {"key": "encryption_at_rest", "op": "eq", "value": False}}),
]


def ensure_default_rules(store: Store) -> None:
    for key, name, sev, cond in DEFAULT_RULES:
        if not store.one("SELECT 1 FROM posture_rule WHERE rule_key=?", (key,)):
            store.q("INSERT INTO posture_rule(rule_key,name,condition,severity,enabled,version,owner) VALUES(?,?,?,?,1,1,'system')",
                    (key, name, jdump(cond), sev))


def add_rule(store: Store, actor: Actor, key: str, name: str, condition: dict, severity: str = "medium") -> None:
    store.authorize(actor, "posture.rule", ("posture_rule", key))
    if severity not in SEVERITY_WEIGHT:
        raise ValidationError(f"severity must be one of {list(SEVERITY_WEIGHT)}")
    _validate_condition(condition)
    with store.tx():
        store.q("INSERT INTO posture_rule(rule_key,name,condition,severity,enabled,version,owner) VALUES(?,?,?,?,1,1,?) "
                "ON CONFLICT(rule_key) DO UPDATE SET name=excluded.name,condition=excluded.condition,"
                "severity=excluded.severity,version=version+1", (key, name, jdump(condition), severity, actor.principal))
        store.audit(actor, "posture_rule.upsert", "posture_rule", key, after={"condition": condition, "severity": severity})


def _validate_condition(c: dict) -> None:
    allowed = {"data_id_prefix", "sensitivity", "platform", "attr"}
    if not isinstance(c, dict) or set(c) - allowed:
        raise ValidationError(f"condition keys must be among {sorted(allowed)}")
    a = c.get("attr")
    if a is not None:
        if a.get("op") not in ("eq", "ne", "lt", "gt", "exists", "unknown"):
            raise ValidationError("attr.op must be eq, ne, lt, gt, exists or unknown")


def _eval_attr(store: Store, asset_id: int, cond: dict) -> bool | None:
    """True / False, or None when the attribute is unknown (not evaluated)."""
    e = A.effective(store, asset_id, cond["key"])
    op = cond["op"]
    if op == "unknown":
        return e["origin"] == "unknown"
    if e["origin"] == "unknown":
        return None
    v = e["value"]
    if op == "exists":
        return True
    if op == "eq":
        return v == cond["value"]
    if op == "ne":
        return v != cond["value"]
    try:
        return v < cond["value"] if op == "lt" else v > cond["value"]
    except TypeError:
        return None


def object_data_items(store: Store, object_id: int) -> list[dict]:
    """Detected data items of an object (its fields) with their definitions' sensitivity."""
    out: dict[str, dict] = {}
    rows = [object_id] + [r["id"] for r in store.all(
        "SELECT id FROM asset WHERE parent_id=? AND kind='field' AND status='active'", (object_id,))]
    for aid in rows:
        for d in current_detections(store, aid):
            try:
                df = get_definition(store, d["data_id"])
            except NotFound:
                continue
            out[d["data_id"]] = {"data_id": d["data_id"], "sensitivity": df["sensitivity"],
                                 "retention": df["effective_retention"], "field_asset": aid}
    return list(out.values())


def _finding(store: Store, run_id: int, key_parts: tuple, ftype: str, rule_key: str | None, asset_id: int,
             data_ids: list[str], severity: str, evidence: dict, active: bool, counters: dict) -> None:
    """Upsert a finding; a condition that disappeared is 'verified by scan'; a returning one reopens."""
    fkey = sha256("finding", *[str(p) for p in key_parts])
    now = store.now()
    row = store.one("SELECT * FROM finding WHERE finding_key=?", (fkey,))
    if active:
        if row is None:
            cur = store.q("INSERT INTO finding(finding_key,type,rule_key,asset_id,data_ids,severity,status,first_seen,"
                          "last_seen,evidence) VALUES(?,?,?,?,?,?,'open',?,?,?)",
                          (fkey, ftype, rule_key, asset_id, jdump(sorted(data_ids)), severity, now, now, jdump(evidence)))
            store.q("INSERT INTO finding_event(finding_id,event,actor,time,note) VALUES(?,?,?,?,?)",
                    (cur.lastrowid, "opened", "system:scan", now, f"run {run_id}"))
            counters["opened"] = counters.get("opened", 0) + 1
            return
        status = row["status"]
        if status == "accepted_exception" and row["exception_expires"] and row["exception_expires"] <= now:
            status = "open"
            store.q("INSERT INTO finding_event(finding_id,event,actor,time,note) VALUES(?,?,?,?,?)",
                    (row["id"], "exception_expired", "system:scan", now, None))
        elif status in ("resolved", "verified"):
            status = "open"
            store.q("INSERT INTO finding_event(finding_id,event,actor,time,note) VALUES(?,?,?,?,?)",
                    (row["id"], "reopened", "system:scan", now, "condition observed again"))
            counters["reopened"] = counters.get("reopened", 0) + 1
        store.q("UPDATE finding SET last_seen=?,status=?,evidence=?,severity=? WHERE id=?",
                (now, status, jdump(evidence), severity, row["id"]))
    elif row is not None and row["status"] != "verified":
        if row["status"] == "accepted_exception":
            return
        store.q("UPDATE finding SET status='verified',last_seen=? WHERE id=?", (now, row["id"]))
        store.q("INSERT INTO finding_event(finding_id,event,actor,time,note) VALUES(?,?,?,?,?)",
                (row["id"], "verified", "system:scan", now, "condition no longer observed by read-only scan"))
        counters["verified"] = counters.get("verified", 0) + 1


def retention_status(store: Store, object_id: int, item: dict) -> dict:
    """consistent | exceeds | no_mechanism | unknown (FR-RET-10/11). Unknown is never 'consistent'."""
    policy = (item["retention"] or {}).get("duration")
    if not policy:
        return {"status": "unknown", "reason": "no retention policy on the data item"}
    e = A.effective(store, object_id, "retention")
    if e["origin"] == "unknown":
        return {"status": "unknown", "reason": e.get("reason") or "no retention evidence collected or entered",
                "policy": policy}
    cfg = e["value"]
    if str(cfg).lower() in ("none", "no", "off", "disabled"):
        return {"status": "no_mechanism", "configured": cfg, "policy": policy, "origin": e["origin"]}
    try:
        cfg_days, pol_days = duration_days(cfg), duration_days(policy)
    except ValidationError:
        return {"status": "unknown", "reason": f"unparsable configured retention {cfg!r}", "policy": policy}
    if cfg_days > pol_days:
        return {"status": "exceeds", "configured": cfg, "policy": policy, "origin": e["origin"]}
    return {"status": "consistent", "configured": cfg, "policy": policy, "origin": e["origin"]}


def evaluate(store: Store, run_id: int) -> dict:
    ensure_default_rules(store)
    counters: dict[str, int] = {}
    unknown_assets: list[str] = []
    objects = store.all("SELECT a.id,a.urn,s.platform FROM asset a JOIN source s ON s.id=a.source_id "
                        "WHERE a.kind='object' AND a.status='active'")
    rules = store.all("SELECT * FROM posture_rule WHERE enabled=1")
    for o in objects:
        items = object_data_items(store, o["id"])
        if not items:
            continue
        # --- retention findings (FR-RET-11)
        for it in items:
            rs = retention_status(store, o["id"], it)
            _finding(store, run_id, ("retention", o["id"], it["data_id"], "exceeds"), "retention_exceeds_policy", None,
                     o["id"], [it["data_id"]], "medium", rs, rs["status"] == "exceeds", counters)
            _finding(store, run_id, ("retention", o["id"], it["data_id"], "none"), "no_retention_mechanism", None,
                     o["id"], [it["data_id"]], "medium", rs, rs["status"] == "no_mechanism", counters)
            if rs["status"] == "unknown":
                unknown_assets.append(f"{o['urn']} retention for {it['data_id']}")
        # --- posture rules (FR-MET-14, FR-POS-03)
        for r in rules:
            c = jload(r["condition"], {})
            matched = items
            if c.get("data_id_prefix"):
                matched = [i for i in matched if i["data_id"].startswith(c["data_id_prefix"].upper())]
            if c.get("sensitivity"):
                matched = [i for i in matched if i["sensitivity"] == c["sensitivity"]]
            if c.get("platform") and o["platform"] != c["platform"]:
                matched = []
            if not matched:
                _finding(store, run_id, ("rule", r["rule_key"], o["id"]), "posture", r["rule_key"], o["id"], [],
                         r["severity"], {}, False, counters)
                continue
            result: bool | None = True
            if c.get("attr"):
                result = _eval_attr(store, o["id"], c["attr"])
            if result is None:
                unknown_assets.append(f"{o['urn']} rule {r['rule_key']}: attribute {c['attr']['key']} unknown")
                continue    # not evaluated: neither a finding nor 'compliant'
            ev = {"rule": r["name"], "data_items": [m["data_id"] for m in matched],
                  "attribute": c.get("attr"), "lineage": blast_radius(store, o["id"])}
            _finding(store, run_id, ("rule", r["rule_key"], o["id"]), "posture", r["rule_key"], o["id"],
                     [m["data_id"] for m in matched], r["severity"], ev, bool(result), counters)
    scores = compute_risk(store, run_id)
    counters["unknown_checks"] = len(unknown_assets)
    return {**counters, "risk_scores": scores}


def blast_radius(store: Store, asset_id: int) -> dict:
    up = L.traverse(store, asset_id, "upstream")
    down = L.traverse(store, asset_id, "downstream")
    return {"upstream": [u["urn"] for u in up], "downstream": [d["urn"] for d in down],
            "downstream_count": len(down), "upstream_count": len(up)}


def finding_detail(store: Store, finding_id: int) -> dict:
    r = store.one("SELECT f.*, a.urn FROM finding f JOIN asset a ON a.id=f.asset_id WHERE f.id=?", (finding_id,))
    if r is None:
        raise NotFound(f"finding {finding_id}")
    d = dict(r)
    d["data_ids"] = jload(d["data_ids"], [])
    d["evidence"] = jload(d["evidence"], {})
    d["blast_radius"] = blast_radius(store, r["asset_id"])
    d["owner"] = store.ov_effective("asset", r["asset_id"], "owner")["value"]
    d["events"] = [dict(e) for e in store.all("SELECT * FROM finding_event WHERE finding_id=? ORDER BY id", (finding_id,))]
    return d


def list_findings(store: Store, status: str | None = None, severity: str | None = None, ftype: str | None = None,
                  data_id: str | None = None) -> list[dict]:
    sql, p = "SELECT f.*, a.urn FROM finding f JOIN asset a ON a.id=f.asset_id WHERE 1=1", []
    if status:
        sql += " AND f.status=?"
        p.append(status)
    if severity:
        sql += " AND f.severity=?"
        p.append(severity)
    if ftype:
        sql += " AND f.type=?"
        p.append(ftype)
    if data_id:
        sql += " AND f.data_ids LIKE ?"
        p.append(f'%"{data_id.upper()}"%')
    return [{**dict(r), "data_ids": jload(r["data_ids"], []), "evidence": jload(r["evidence"], {})}
            for r in store.all(sql + " ORDER BY f.id", p)]


def update_finding(store: Store, actor: Actor, finding_id: int, new_status: str, note: str | None = None,
                   assignee: str | None = None, exception_days: int | None = None) -> None:
    store.authorize(actor, "finding.update", ("finding", str(finding_id)))
    with store.tx():
        r = store.one("SELECT * FROM finding WHERE id=?", (finding_id,))
        if r is None:
            raise NotFound(f"finding {finding_id}")
        if new_status not in LIFECYCLE.get(r["status"], set()):
            raise ValidationError(f"cannot move a finding from {r['status']} to {new_status}")
        if new_status == "verified":
            raise ValidationError("'verified' is only set by a later read-only scan")
        if new_status == "assigned" and not assignee:
            raise ValidationError("assignee required")
        if new_status == "accepted_exception":
            if not note or not exception_days:
                raise ValidationError("an exception needs a reason and an expiry (days)")
            store.q("UPDATE finding SET exception_reason=?,exception_by=?,exception_expires=? WHERE id=?",
                    (note, actor.principal, add_days(store.now(), exception_days), finding_id))
        store.q("UPDATE finding SET status=?,assignee=COALESCE(?,assignee) WHERE id=?", (new_status, assignee, finding_id))
        store.q("INSERT INTO finding_event(finding_id,event,actor,time,note) VALUES(?,?,?,?,?)",
                (finding_id, new_status, actor.principal, store.now(), note))
        store.audit(actor, "finding.update", "finding", finding_id, before={"status": r["status"]},
                    after={"status": new_status, "assignee": assignee}, reason=note)


# ---------------------------------------------------------------- risk score
def compute_risk(store: Store, run_id: int) -> int:
    """Transparent score: 10 x highest sensitivity weight + open finding weights, per object (FR-POS-06).
    An object that was not evaluated has score NULL = unknown, never 0."""
    n = 0
    for o in store.all("SELECT id FROM asset WHERE kind='object' AND status='active'"):
        fields = [r["id"] for r in store.all("SELECT id FROM asset WHERE parent_id=? AND kind='field' AND status='active'",
                                             (o["id"],))]
        total = len(fields)
        ev = store.val("SELECT count(DISTINCT asset_id) FROM coverage WHERE run_id=? AND asset_id IN (%s) AND status='evaluated'"
                       % ",".join("?" * len(fields)), [run_id] + fields, 0) if fields else 0
        cov_pct = round(100.0 * ev / total, 1) if total else 0.0
        obj_cov = store.val("SELECT status FROM coverage WHERE run_id=? AND asset_id=? ORDER BY id DESC LIMIT 1", (run_id, o["id"]))
        if obj_cov != "evaluated" and ev == 0:
            score, factors = None, {"state": "unknown", "reason": f"not evaluated ({obj_cov or 'no coverage'})"}
        else:
            items = object_data_items(store, o["id"])
            sens = max([SENS_WEIGHT.get(i["sensitivity"], 0) for i in items], default=0)
            fnd = store.all("SELECT severity FROM finding WHERE asset_id=? AND status IN ('open','acknowledged','assigned')",
                            (o["id"],))
            fscore = sum(SEVERITY_WEIGHT[f["severity"]] for f in fnd)
            score = float(sens * 10 + fscore)
            factors = {"sensitivity_weight": sens, "sensitivity_points": sens * 10, "open_findings": len(fnd),
                       "finding_points": fscore, "data_items": [i["data_id"] for i in items]}
        store.q("INSERT INTO risk_score(asset_id,run_id,score,factors,coverage_pct) VALUES(?,?,?,?,?)",
                (o["id"], run_id, score, jdump(factors), cov_pct))
        n += 1
    return n


def risk_by_source(store: Store) -> list[dict]:
    last = store.val("SELECT max(run_id) FROM risk_score")
    out = []
    for s in store.all("SELECT id,name FROM source WHERE status<>'removed' ORDER BY name"):
        rows = store.all("SELECT r.* FROM risk_score r JOIN asset a ON a.id=r.asset_id WHERE a.source_id=? AND r.run_id=?",
                         (s["id"], last or 0))
        scored = [r for r in rows if r["score"] is not None]
        out.append({"source": s["name"], "objects": len(rows), "unknown": len(rows) - len(scored),
                    "max_score": max((r["score"] for r in scored), default=None),
                    "coverage_pct": round(sum(r["coverage_pct"] for r in rows) / len(rows), 1) if rows else None,
                    "state": "unknown" if rows and not scored else ("scored" if scored else "no data")})
    return out


def asset_risk(store: Store, asset_ref: str) -> dict:
    a = resolve_asset(store, asset_ref)
    r = store.one("SELECT * FROM risk_score WHERE asset_id=? ORDER BY run_id DESC LIMIT 1", (a["id"],))
    if r is None:
        return {"asset": a["urn"], "score": None, "state": "unknown", "factors": {}}
    return {"asset": a["urn"], "score": r["score"], "state": "unknown" if r["score"] is None else "scored",
            "factors": jload(r["factors"], {}), "coverage_pct": r["coverage_pct"]}


# ---------------------------------------------------------------- suggestions
def suggest_unused_definitions(store: Store, run_id: int, window: int = 3) -> int:
    """Suggest deprecating active items with no detections over the last `window` runs (AC 4).
    Nothing changes until a user accepts."""
    runs = [r["id"] for r in store.all("SELECT id FROM run WHERE status IN ('succeeded','partial') ORDER BY id DESC LIMIT ?",
                                       (window - 1,))] + [run_id]
    if len(set(runs)) < window:
        return 0
    n = 0
    for d in store.all("SELECT data_id FROM data_definition WHERE status='active'"):
        hit = store.val("SELECT count(*) FROM detection WHERE data_id=? AND run_id IN (%s)" % ",".join("?" * len(runs)),
                        [d["data_id"]] + runs, 0)
        if hit == 0:
            if store.add_suggestion("deprecate_definition", "definition", d["data_id"], {"status": "deprecated"},
                                    {"runs_without_detection": sorted(set(runs))}, run_id):
                n += 1
    return n


def list_suggestions(store: Store, status: str = "open") -> list[dict]:
    return [{**dict(r), "proposed_value": jload(r["proposed_value"]), "evidence": jload(r["evidence"])}
            for r in store.all("SELECT * FROM suggestion WHERE status=? ORDER BY id", (status,))]


def decide_suggestion(store: Store, actor: Actor, suggestion_id: int, accept: bool) -> dict:
    """Accepting applies the proposed change through the normal audited paths; rejecting is remembered."""
    store.authorize(actor, "suggestion.decide", ("suggestion", str(suggestion_id)))
    s = store.one("SELECT * FROM suggestion WHERE id=?", (suggestion_id,))
    if s is None:
        raise NotFound(f"suggestion {suggestion_id}")
    if s["status"] != "open":
        raise ValidationError(f"suggestion is already {s['status']}")
    proposed = jload(s["proposed_value"])
    effect = None
    if accept:
        if s["kind"] == "attribute_drift":
            eid, key = s["target_id"].split(":", 1)
            store.ov_release(actor, s["target_type"], int(eid), key)   # release the manual layer; auto value applies
            effect = "released manual value; collected value is now effective"
        elif s["kind"] == "deprecate_definition":
            from .definitions import set_status
            set_status(store, actor, s["target_id"], "deprecated", "accepted suggestion")
            effect = "definition deprecated"
        elif s["kind"] == "rename":
            effect = "noted; rename is informational (asset identity is by path)"
    with store.tx():
        store.q("UPDATE suggestion SET status=?,decided_by=?,decided_at=? WHERE id=?",
                ("accepted" if accept else "rejected", actor.principal, store.now(), suggestion_id))
        store.audit(actor, "suggestion.accept" if accept else "suggestion.reject", "suggestion", suggestion_id,
                    after={"kind": s["kind"], "effect": effect})
    return {"id": suggestion_id, "status": "accepted" if accept else "rejected", "effect": effect}
