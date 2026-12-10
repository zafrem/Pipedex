"""Interconnections and lineage (§3.7), manual-link preservation (§3.8), sensitivity propagation (FR-POS-01)."""
from __future__ import annotations

import json
from collections import deque
from typing import Any
from xml.sax.saxutils import escape

from . import attributes as A
from .errors import ConflictError, NotFound, ValidationError
from .inventory import Counters, current_detections, resolve_asset
from .store import Actor, Store
from .util import add_days, duration_days, jdump, jload, sha256

LIVE = "('active','confirmed')"
RELATIONS = ("foreign_key", "derived_from", "name_similarity", "copy", "reads", "writes", "other")


def link_key(src_id: int, tgt_id: int, rel: str) -> str:
    return sha256("link", str(src_id), str(tgt_id), rel)


# --------------------------------------------------------------- automatic links
def upsert_auto_link(store: Store, src_id: int, tgt_id: int, rel: str, origin: str, confidence: float,
                     evidence: dict, run_id: int, counters: Counters,
                     mappings: list[tuple[int, int, str | None]] | None = None) -> int | None:
    """Add or refresh an automatically derived link. Rejected links stay rejected; confirmed/manual links
    are only touched in last_seen (FR-LIN-03, FR-MAN-02). Returns link id or None if rejected."""
    key = link_key(src_id, tgt_id, rel)
    now = store.now()
    row = store.one("SELECT * FROM link WHERE link_key=?", (key,))
    if row is None:
        cur = store.q("INSERT INTO link(link_key,source_asset_id,target_asset_id,relation_type,origin,confidence,state,"
                      "first_seen,last_seen,last_run) VALUES(?,?,?,?,?,?,'active',?,?,?)",
                      (key, src_id, tgt_id, rel, origin, confidence, now, now, run_id))
        lid = cur.lastrowid
        counters.bump("links_added")
    else:
        lid = row["id"]
        if row["state"] == "rejected":
            return None
        if row["state"] == "stale":
            store.q("UPDATE link SET state='active' WHERE id=?", (lid,))
            counters.bump("links_reactivated")
        if row["origin"] in ("manual",) or row["state"] == "confirmed":
            store.q("UPDATE link SET last_seen=?,last_run=? WHERE id=?", (now, run_id, lid))
        else:
            if row["confidence"] != confidence:
                counters.bump("links_changed")
            store.q("UPDATE link SET last_seen=?,last_run=?,confidence=? WHERE id=?", (now, run_id, confidence, lid))
    if evidence:
        ev = store.one("SELECT id FROM link_evidence WHERE link_id=? AND kind=? AND reference=?",
                       (lid, evidence.get("kind", ""), evidence.get("reference", "")))
        if ev is None:
            store.q("INSERT INTO link_evidence(link_id,kind,reference,run_id,excerpt) VALUES(?,?,?,?,?)",
                    (lid, evidence.get("kind", ""), evidence.get("reference", ""), run_id, evidence.get("excerpt", "")))
        else:
            store.q("UPDATE link_evidence SET run_id=?,excerpt=? WHERE id=?", (run_id, evidence.get("excerpt", ""), ev["id"]))
    for sf, tf, tr in mappings or []:
        store.q("INSERT OR IGNORE INTO field_mapping(link_id,source_field_asset_id,target_field_asset_id,"
                "transformation,origin) VALUES(?,?,?,?,?)", (lid, sf, tf, tr, origin))
    return lid


def mark_stale_links(store: Store, source_id: int, run_id: int, counters: Counters) -> None:
    """Auto links of a completely evaluated source that were not re-observed become stale (kept as history)."""
    n = store.q(
        "UPDATE link SET state='stale' WHERE state='active' AND origin IN ('declared','parsed','inferred') "
        "AND COALESCE(last_run,0)<>? AND source_asset_id IN (SELECT id FROM asset WHERE source_id=?) "
        "AND target_asset_id IN (SELECT id FROM asset WHERE source_id=?)", (run_id, source_id, source_id)).rowcount
    if n:
        counters.bump("links_stale", n)
    # links touching deleted assets are historical (FR-DEL-05)
    m = store.q("UPDATE link SET state='stale' WHERE state IN ('active','confirmed') AND "
                "(source_asset_id IN (SELECT id FROM asset WHERE status IN ('deleted','purged')) OR "
                "target_asset_id IN (SELECT id FROM asset WHERE status IN ('deleted','purged')))").rowcount
    if m:
        counters.bump("links_stale", m)


def flag_downstream_of_deleted(store: Store, run_id: int) -> None:
    for r in store.all("SELECT l.source_asset_id s, l.target_asset_id t FROM link l JOIN asset a ON a.id=l.source_asset_id "
                       "WHERE a.status IN ('deleted','purged') AND l.state='stale'"):
        tgt = store.one("SELECT status FROM asset WHERE id=?", (r["t"],))
        if tgt and tgt["status"] == "active":
            store.add_suggestion("upstream_deleted", "asset", str(r["t"]), {"upstream_asset": r["s"]},
                                 {"note": "an upstream asset was deleted; review this asset"}, run_id)


# ------------------------------------------------------------------ manual links
def add_manual_link(store: Store, actor: Actor, source_ref: str, target_ref: str, relation: str = "copy",
                    comment: str | None = None, source: str | None = None) -> int:
    store.authorize(actor, "link.edit", ("link", f"{source_ref}->{target_ref}"))
    s, t = resolve_asset(store, source_ref, source), resolve_asset(store, target_ref, source)
    if s["id"] == t["id"]:
        raise ValidationError("a link needs two different assets")
    if relation not in RELATIONS:
        raise ValidationError(f"relation type must be one of {RELATIONS}")
    key = link_key(s["id"], t["id"], relation)
    with store.tx():
        now = store.now()
        row = store.one("SELECT * FROM link WHERE link_key=?", (key,))
        if row is None:
            cur = store.q("INSERT INTO link(link_key,source_asset_id,target_asset_id,relation_type,origin,confidence,state,"
                          "first_seen,last_seen,comment) VALUES(?,?,?,?, 'manual',1.0,'confirmed',?,?,?)",
                          (key, s["id"], t["id"], relation, now, now, comment))
            lid = cur.lastrowid
        else:
            lid = row["id"]
            store.q("UPDATE link SET origin='manual',state='confirmed',comment=COALESCE(?,comment),version=version+1 "
                    "WHERE id=?", (comment, lid))
        store.audit(actor, "link.add_manual", "link", lid, after={"source": s["urn"], "target": t["urn"], "relation": relation})
        return lid


def _get_link(store: Store, link_id: int):
    r = store.one("SELECT * FROM link WHERE id=?", (link_id,))
    if r is None:
        raise NotFound(f"link {link_id}")
    return r


def confirm_link(store: Store, actor: Actor, link_id: int) -> None:
    """Confirm an inferred/parsed link: it becomes manual and is kept by every later run (AC 25)."""
    store.authorize(actor, "link.edit", ("link", str(link_id)))
    with store.tx():
        r = _get_link(store, link_id)
        store.q("UPDATE link SET origin='manual',state='confirmed',version=version+1 WHERE id=?", (link_id,))
        store.audit(actor, "link.confirm", "link", link_id, before={"origin": r["origin"], "state": r["state"]},
                    after={"origin": "manual", "state": "confirmed"})


def reject_link(store: Store, actor: Actor, link_id: int, reason: str | None = None) -> None:
    store.authorize(actor, "link.edit", ("link", str(link_id)))
    with store.tx():
        r = _get_link(store, link_id)
        store.q("UPDATE link SET state='rejected',version=version+1 WHERE id=?", (link_id,))
        store.audit(actor, "link.reject", "link", link_id, before={"state": r["state"]}, after={"state": "rejected"},
                    reason=reason)


def edit_link(store: Store, actor: Actor, link_id: int, base_version: int, comment: str | None = None,
              relation: str | None = None) -> int:
    """Optimistic edit: a stale base_version is a conflict, nothing is silently lost (AC 25)."""
    store.authorize(actor, "link.edit", ("link", str(link_id)))
    with store.tx():
        r = _get_link(store, link_id)
        if r["version"] != base_version:
            raise ConflictError(f"link {link_id} was changed by someone else (version {r['version']}, yours "
                                f"{base_version}); reload and retry", ["comment", "relation_type"])
        new_rel = relation or r["relation_type"]
        key = link_key(r["source_asset_id"], r["target_asset_id"], new_rel)
        if key != r["link_key"] and store.one("SELECT 1 FROM link WHERE link_key=?", (key,)):
            raise ValidationError("a link with that relation type already exists")
        store.q("UPDATE link SET comment=?,relation_type=?,link_key=?,origin='manual',state='confirmed',"
                "version=version+1 WHERE id=?", (comment if comment is not None else r["comment"], new_rel, key, link_id))
        store.audit(actor, "link.edit", "link", link_id, before={"comment": r["comment"], "relation": r["relation_type"]},
                    after={"comment": comment, "relation": new_rel})
        return r["version"] + 1


def list_links(store: Store, asset_ref: str | None = None, states: tuple = ("active", "confirmed"),
               origin: str | None = None) -> list[dict]:
    sql = ("SELECT l.*, sa.urn AS source_urn, ta.urn AS target_urn FROM link l "
           "JOIN asset sa ON sa.id=l.source_asset_id JOIN asset ta ON ta.id=l.target_asset_id "
           f"WHERE l.state IN ({','.join('?' * len(states))})")
    params: list = list(states)
    if asset_ref:
        a = resolve_asset(store, asset_ref)
        sql += " AND (l.source_asset_id=? OR l.target_asset_id=?)"
        params += [a["id"], a["id"]]
    if origin:
        sql += " AND l.origin=?"
        params.append(origin)
    return [dict(r) for r in store.all(sql + " ORDER BY l.id", params)]


# ------------------------------------------------------------------- traversal
def traverse(store: Store, asset_id: int, direction: str = "downstream", depth: int = 10) -> list[dict]:
    """Recursive-CTE walk with depth limit and cycle guard (FR-LIN-05, DM-R7)."""
    if direction not in ("upstream", "downstream"):
        raise ValidationError("direction must be upstream or downstream")
    a, b = ("source_asset_id", "target_asset_id") if direction == "downstream" else ("target_asset_id", "source_asset_id")
    rows = store.all(
        f"WITH RECURSIVE walk(asset_id, depth, path) AS ("
        f" SELECT ?, 0, ',' || ? || ',' "
        f" UNION "
        f" SELECT l.{b}, w.depth+1, w.path || l.{b} || ',' FROM walk w JOIN link l ON l.{a}=w.asset_id "
        f" WHERE l.state IN {LIVE} AND w.depth < ? AND instr(w.path, ',' || l.{b} || ',')=0) "
        f"SELECT w.asset_id, min(w.depth) AS depth, x.urn, x.kind, x.status FROM walk w JOIN asset x ON x.id=w.asset_id "
        f"WHERE w.depth>0 GROUP BY w.asset_id ORDER BY depth, x.urn", (asset_id, asset_id, depth))
    return [dict(r) for r in rows]


def field_traverse(store: Store, field_asset_id: int, direction: str = "upstream", depth: int = 10) -> list[dict]:
    """Column-level lineage over field mappings."""
    a, b = ("source_field_asset_id", "target_field_asset_id") if direction == "downstream" \
        else ("target_field_asset_id", "source_field_asset_id")
    rows = store.all(
        f"WITH RECURSIVE walk(f, depth, path) AS ("
        f" SELECT ?, 0, ',' || ? || ',' UNION "
        f" SELECT m.{b}, w.depth+1, w.path || m.{b} || ',' FROM walk w JOIN field_mapping m ON m.{a}=w.f "
        f" JOIN link l ON l.id=m.link_id WHERE l.state IN {LIVE} AND w.depth < ? "
        f" AND instr(w.path, ',' || m.{b} || ',')=0) "
        f"SELECT w.f AS asset_id, min(w.depth) AS depth, x.urn FROM walk w JOIN asset x ON x.id=w.f "
        f"WHERE w.depth>0 GROUP BY w.f ORDER BY depth, x.urn", (field_asset_id, field_asset_id, depth))
    return [dict(r) for r in rows]


def _object_data_ids(store: Store, object_id: int) -> set[str]:
    ids = {d["data_id"] for d in current_detections(store, object_id)}
    for f in store.all("SELECT id FROM asset WHERE parent_id=? AND kind='field' AND status='active'", (object_id,)):
        ids |= {d["data_id"] for d in current_detections(store, f["id"])}
    return ids


def impact(store: Store, asset_ref: str) -> dict:
    """Downstream assets and the sensitive data items on the way (AC 26, FR-POS-05)."""
    a = resolve_asset(store, asset_ref)
    own = _object_data_ids(store, a["id"])
    down = traverse(store, a["id"], "downstream")
    items = []
    carried: set[str] = set(own)
    for d in down:
        ids = _object_data_ids(store, d["asset_id"])
        inh = {r["data_id"] for r in store.all("SELECT data_id FROM inherited_classification WHERE asset_id=? "
                                               "AND status IN ('proposed','confirmed')", (d["asset_id"],))}
        items.append({**d, "detected": sorted(ids), "inherited": sorted(inh)})
        carried |= ids | inh
    owners = sorted({store.ov_effective("asset", d["asset_id"], "owner")["value"] or "unknown" for d in down})
    return {"asset": a["urn"], "own_data_ids": sorted(own), "downstream": items,
            "data_ids_on_paths": sorted(carried), "owners": owners,
            "counts_by_platform": _count_platforms(store, [d["asset_id"] for d in down])}


def _count_platforms(store: Store, ids: list[int]) -> dict:
    out: dict[str, int] = {}
    for i in ids:
        p = store.val("SELECT s.platform FROM asset a JOIN source s ON s.id=a.source_id WHERE a.id=?", (i,))
        out[p] = out.get(p, 0) + 1
    return out


def propagated_indicators(store: Store, asset_ref: str) -> dict:
    """FR-MET-13: freshness limited by the stalest upstream asset, shortest retention upstream, and the
    lowest protection level found along the paths."""
    a = resolve_asset(store, asset_ref)
    nodes = [a["id"]] + [u["asset_id"] for u in traverse(store, a["id"], "upstream")]
    stalest = None
    shortest = None
    unencrypted: list[str] = []
    unknown_fresh = False
    for n in nodes:
        for cand in (n, store.val("SELECT parent_id FROM asset WHERE id=?", (n,))):
            if cand is None:
                continue
            lw = A.effective(store, cand, "last_write")
            if lw["origin"] != "unknown":
                if stalest is None or lw["value"] < stalest["value"]:
                    stalest = {"asset_id": cand, "value": lw["value"], "origin": lw["origin"]}
                break
        else:
            unknown_fresh = True
        ret = A.effective(store, n, "retention")
        if ret["origin"] != "unknown":
            days = duration_days(ret["value"])
            if shortest is None or days < shortest["days"]:
                shortest = {"asset_id": n, "value": ret["value"], "days": days}
        enc = A.effective(store, n, "encryption_at_rest")
        if enc["origin"] != "unknown" and enc["value"] is False:
            unencrypted.append(store.val("SELECT urn FROM asset WHERE id=?", (n,)))
    return {"asset": a["urn"], "effective_freshness_limited_by": stalest,
            "freshness_complete": not unknown_fresh, "shortest_retention_upstream": shortest,
            "unencrypted_on_path": unencrypted}


# ---------------------------------------------------- sensitivity propagation
def propagate_sensitivity(store: Store, run_id: int) -> dict:
    """FR-POS-01/02: data items detected upstream are *proposed* (inherited) downstream, never claimed as
    detected. A later detection turns the row to 'verified'; rejections are remembered."""
    wanted: dict[tuple[int, str], list[int]] = {}
    objects = store.all("SELECT id FROM asset WHERE kind='object' AND status='active'")
    for o in objects:
        ids = _object_data_ids(store, o["id"])
        if not ids:
            continue
        # BFS keeping the shortest path of asset ids
        seen = {o["id"]: [o["id"]]}
        q = deque([o["id"]])
        while q:
            cur = q.popleft()
            if len(seen[cur]) > 10:
                continue
            for r in store.all(f"SELECT target_asset_id t FROM link WHERE source_asset_id=? AND state IN {LIVE}", (cur,)):
                if r["t"] not in seen:
                    seen[r["t"]] = seen[cur] + [r["t"]]
                    q.append(r["t"])
        for tgt, path in seen.items():
            if tgt == o["id"]:
                continue
            for d in ids:
                key = (tgt, d)
                if key not in wanted or len(path) < len(wanted[key]):
                    wanted[key] = path
    created = verified = 0
    for (tgt, d), path in wanted.items():
        detected_here = d in _object_data_ids(store, tgt)
        row = store.one("SELECT * FROM inherited_classification WHERE asset_id=? AND data_id=?", (tgt, d))
        if detected_here:
            if row is not None and row["status"] != "verified":
                store.q("UPDATE inherited_classification SET status='verified',run_id=? WHERE id=?", (run_id, row["id"]))
                verified += 1
            continue
        if row is None:
            store.q("INSERT INTO inherited_classification(asset_id,data_id,via_path,status,run_id) VALUES(?,?,?,'proposed',?)",
                    (tgt, d, jdump(path), run_id))
            created += 1
        elif row["status"] in ("proposed", "verified"):
            store.q("UPDATE inherited_classification SET via_path=?,status='proposed',run_id=? WHERE id=?",
                    (jdump(path), run_id, row["id"]))
        # rejected / confirmed rows are left alone
    # drop proposals that are no longer supported by any upstream detection
    for r in store.all("SELECT id,asset_id,data_id FROM inherited_classification WHERE status='proposed'"):
        if (r["asset_id"], r["data_id"]) not in wanted:
            store.q("DELETE FROM inherited_classification WHERE id=?", (r["id"],))
    return {"proposed_new": created, "verified": verified}


def decide_inherited(store: Store, actor: Actor, asset_ref: str, data_id: str, decision: str) -> None:
    store.authorize(actor, "suggestion.decide", ("asset", asset_ref))
    if decision not in ("confirmed", "rejected"):
        raise ValidationError("decision must be confirmed or rejected")
    a = resolve_asset(store, asset_ref)
    with store.tx():
        n = store.q("UPDATE inherited_classification SET status=? WHERE asset_id=? AND data_id=?",
                    (decision, a["id"], data_id.upper())).rowcount
        if not n:
            raise NotFound("no inherited classification for that asset and data item")
        store.audit(actor, "inherited.decide", "asset", a["id"], after={"data_id": data_id, "status": decision},
                    data_id=data_id.upper())


def verification_candidates(store: Store) -> list[dict]:
    rows = store.all("SELECT i.*, a.urn FROM inherited_classification i JOIN asset a ON a.id=i.asset_id "
                     "WHERE i.status='proposed' ORDER BY length(i.via_path), i.data_id")
    return [{"asset": r["urn"], "asset_id": r["asset_id"], "data_id": r["data_id"],
             "via_path": jload(r["via_path"]), "hops": len(jload(r["via_path"])) - 1} for r in rows]


# -------------------------------------------------------------------- snapshots
def live_link_state(store: Store) -> dict[str, tuple]:
    return {r["link_key"]: (r["state"], r["confidence"]) for r in
            store.all(f"SELECT link_key,state,confidence FROM link WHERE state IN {LIVE}")}


def record_snapshot(store: Store, run_id: int, before: dict[str, tuple]) -> dict:
    after = live_link_state(store)
    added = sorted(set(after) - set(before))
    removed = sorted(set(before) - set(after))
    changed = sorted(k for k in set(after) & set(before) if after[k] != before[k])
    delta = {"added": added, "removed": removed, "changed": changed}
    store.q("INSERT INTO lineage_snapshot(run_id,link_delta,counts) VALUES(?,?,?)",
            (run_id, jdump(delta), jdump({"links": len(after), "added": len(added), "removed": len(removed),
                                          "changed": len(changed)})))
    return {"links": len(after), "added": len(added), "removed": len(removed), "changed": len(changed)}


# ---------------------------------------------------------------------- export
def _graph(store: Store, source: str | None = None) -> tuple[list[dict], list[dict]]:
    edges = list_links(store)
    ids = {e["source_asset_id"] for e in edges} | {e["target_asset_id"] for e in edges}
    nodes = []
    for i in sorted(ids):
        r = store.one("SELECT a.id,a.urn,a.name,a.kind,a.status,s.name AS source,s.platform FROM asset a "
                      "JOIN source s ON s.id=a.source_id WHERE a.id=?", (i,))
        nodes.append(dict(r))
    if source:
        nodes = [n for n in nodes if n["source"] == source]
        keep = {n["id"] for n in nodes}
        edges = [e for e in edges if e["source_asset_id"] in keep and e["target_asset_id"] in keep]
    return nodes, edges


def export_lineage(store: Store, fmt: str, source: str | None = None) -> str:
    nodes, edges = _graph(store, source)
    if fmt == "json":
        return json.dumps({"nodes": nodes, "edges": [
            {"id": e["id"], "source": e["source_urn"], "target": e["target_urn"], "relation": e["relation_type"],
             "origin": e["origin"], "state": e["state"], "confidence": e["confidence"]} for e in edges]},
            indent=2)
    if fmt == "dot":
        lines = ["digraph lineage {", "  rankdir=LR;"]
        for n in nodes:
            lines.append(f'  n{n["id"]} [label="{n["name"]}\\n({n["source"]})"];')
        for e in edges:
            style = "" if e["origin"] in ("declared", "manual") else ", style=dashed"
            lines.append(f'  n{e["source_asset_id"]} -> n{e["target_asset_id"]} [label="{e["relation_type"]}"{style}];')
        lines.append("}")
        return "\n".join(lines)
    if fmt == "graphml":
        out = ['<?xml version="1.0" encoding="UTF-8"?>',
               '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
               '<key id="urn" for="node" attr.name="urn" attr.type="string"/>',
               '<key id="rel" for="edge" attr.name="relation" attr.type="string"/>',
               '<key id="origin" for="edge" attr.name="origin" attr.type="string"/>',
               '<graph id="lineage" edgedefault="directed">']
        for n in nodes:
            out.append(f'<node id="n{n["id"]}"><data key="urn">{escape(n["urn"])}</data></node>')
        for e in edges:
            out.append(f'<edge source="n{e["source_asset_id"]}" target="n{e["target_asset_id"]}">'
                       f'<data key="rel">{escape(e["relation_type"])}</data><data key="origin">{escape(e["origin"])}</data></edge>')
        out += ["</graph>", "</graphml>"]
        return "\n".join(out)
    if fmt == "openlineage":
        events = []
        by_id = {n["id"]: n for n in nodes}
        for e in edges:
            s, t = by_id.get(e["source_asset_id"]), by_id.get(e["target_asset_id"])
            if not s or not t:
                continue
            maps = store.all("SELECT m.transformation, sf.name sn, tf.name tn FROM field_mapping m "
                             "JOIN asset sf ON sf.id=m.source_field_asset_id JOIN asset tf ON tf.id=m.target_field_asset_id "
                             "WHERE m.link_id=?", (e["id"],))
            col = {}
            for m in maps:
                col.setdefault(m["tn"], {"inputFields": [], "transformationDescription": m["transformation"]})
                col[m["tn"]]["inputFields"].append({"namespace": s["source"], "name": s["urn"].split(":", 3)[-1], "field": m["sn"]})
            out_ds = {"namespace": t["source"], "name": t["urn"].split(":", 3)[-1]}
            if col:
                out_ds["facets"] = {"columnLineage": {"fields": col}}
            events.append({"eventType": "COMPLETE", "eventTime": store.now(), "producer": "https://github.com/zafrem/Pipedex",
                           "job": {"namespace": "pipedex", "name": f"{e['relation_type']}:{e['id']}"},
                           "inputs": [{"namespace": s["source"], "name": s["urn"].split(":", 3)[-1]}],
                           "outputs": [out_ds]})
        return json.dumps(events, indent=2)
    raise ValidationError("format must be json, dot, graphml or openlineage")
