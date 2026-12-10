"""Run orchestration: scan -> inventory -> interconnection -> lineage -> posture (§3.4, §3.9, §4.2).

Safety properties enforced here (see tests/test_acceptance.py):
  * read-only: connectors are only used through their read contract (SQLGuard in the connector);
  * sampling only: there is no code path or setting that reads a whole object;
  * a source that fails (auth, unreachable, errors) never marks any asset missing and never stops other sources;
  * results are written per object in short transactions, so definition edits and users are never blocked
    for the length of a scan, and a run works from a pinned definition snapshot."""
from __future__ import annotations

import fnmatch
import logging
import time
from datetime import timedelta
from typing import Any

from . import attributes as A
from . import inventory as I
from . import lineage as L
from . import patterns as P
from . import posture as POS
from .connectors import registry
from .connectors.base import Collected, NotCollected
from .errors import AuthError, LockError, PipedexError
from .store import Actor, Store
from .util import (add_days, iso, jdump, jload, mask_value, min_detectable_prevalence, parse_iso, redact,
                   sha256, wilson)

log = logging.getLogger("pipedex.scan")

EXIT_OK, EXIT_FAILED, EXIT_PARTIAL, EXIT_LOCKED = 0, 1, 3, 4
LOCK_LEASE_SECONDS = 3600
DEFAULT_MASKED_RETENTION_DAYS = 30


# ------------------------------------------------------------------------ lock
def acquire_lock(store: Store, name: str, holder: str, lease_seconds: int = LOCK_LEASE_SECONDS) -> None:
    """Only one run at a time per metadata store (FR-SCH-04, FR-DB-06)."""
    with store.tx():
        now = store.now()
        row = store.one("SELECT * FROM run_lock WHERE name=?", (name,))
        if row is not None and row["lease_until"] > now and row["holder"] != holder:
            raise LockError(f"another run is active (holder {row['holder']}, lease until {row['lease_until']})")
        until = iso(parse_iso(now) + timedelta(seconds=lease_seconds))
        store.q("INSERT INTO run_lock(name,holder,lease_until) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET "
                "holder=excluded.holder,lease_until=excluded.lease_until", (name, holder, until))


def release_lock(store: Store, name: str, holder: str) -> None:
    with store.tx():
        store.q("DELETE FROM run_lock WHERE name=? AND holder=?", (name, holder))


# ---------------------------------------------------------------------- helpers
def _in_scope(path: str, scope: dict) -> bool:
    inc, exc = scope.get("include") or [], scope.get("exclude") or []
    if exc and any(fnmatch.fnmatch(path, p) for p in exc):
        return False
    if inc and not any(fnmatch.fnmatch(path, p) for p in inc):
        return False
    return True


def _masked_days(store: Store) -> int | None:
    r = store.one("SELECT period_days,enabled FROM retention_policy WHERE data_class='masked_samples'")
    if r is None:
        return DEFAULT_MASKED_RETENTION_DAYS
    if not r["enabled"] or r["period_days"] in (None, 0):
        return None
    return int(r["period_days"])


def _seed(run_id: int, path: str) -> int:
    return int(sha256("seed", str(run_id), path)[:8], 16)


def _coverage(store: Store, run_id: int, asset_id: int, status: str, reason: str | None = None,
              mode: str | None = None, n: int | None = None, method: str | None = None, seed: int | None = None) -> None:
    mdp = min_detectable_prevalence(n) if n else None
    cum_n, cum_p = None, None
    if status == "evaluated" and n:
        prev = store.val("SELECT sum(sample_size) FROM coverage WHERE asset_id=? AND status='evaluated'", (asset_id,), 0)
        cum_n = prev + n
        cum_p = min_detectable_prevalence(cum_n)
    store.q("INSERT INTO coverage(run_id,asset_id,status,mode,reason,sample_size,sample_method,seed,"
            "min_detectable_prevalence,cumulative_samples,cumulative_min_prevalence) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (run_id, asset_id, status, mode, reason, n, method, seed, mdp, cum_n, cum_p))


def _not_evaluated(store: Store, src, run_id: int, reason: str) -> int:
    """Existing assets of a source we could not evaluate are 'not evaluated', never clean/missing (AC 13, 21)."""
    rows = store.all("SELECT id FROM asset WHERE source_id=? AND kind IN ('object','field') "
                     "AND status IN ('active','missing')", (src["id"],))
    with store.tx():
        for r in rows:
            _coverage(store, run_id, r["id"], "not_evaluated", reason)
    return len(rows)


# --------------------------------------------------------------- per-object scan
def _field_applicable_rules(rules: list[P.Rule], native_type: str) -> list[P.Rule]:
    t = (native_type or "").lower()
    return [r for r in rules if t in r.scope_types or "any" in r.scope_types]


def _scan_object(store: Store, src, conn, obj_id: int, obj_path: str, run_id: int, rules: list[P.Rule],
                 policy: dict, counters: dict, masked_days: int | None, fields_info, bindings: dict) -> dict:
    """Sample one object and record per-field detections. Returns a small result dict.
    The caller handles exceptions."""
    profile = conn.profile
    content_ok = "content" in profile.get("scan_layers", [])
    seed = _seed(run_id, obj_path)
    ignored_obj = store.ov_effective("asset", obj_id, "ignore")["value"] is True
    # field assets
    with store.tx():
        field_ids: dict[str, int] = {}
        for f in fields_info:
            fid = I.upsert_asset(store, src, "field", f.name, f"{obj_path}/{f.name.replace('/', '%2F')}",
                                 f.native_type, {"pk": f.attrs.get("pk")} if f.attrs else {}, obj_id, _C(counters))
            field_ids[f.name] = fid
    targets: list[tuple[Any, int, list[P.Rule]]] = []
    for f in fields_info:
        fid = field_ids[f.name]
        ign = ignored_obj or store.ov_effective("asset", fid, "ignore")["value"] is True
        app = _field_applicable_rules(rules, f.native_type)
        if ign:
            with store.tx():
                _coverage(store, run_id, fid, "not_applicable", "ignored by user")
            continue
        if not app:
            with store.tx():
                _coverage(store, run_id, fid, "not_applicable", f"no rule applies to type {f.native_type or 'untyped'!r}")
            continue
        targets.append((f, fid, app))

    sample = None
    sampled_names = [f.name for f, _, _ in targets]
    if content_ok and sampled_names:
        sample = conn.sample(obj_path, sampled_names, policy["sample_size"], seed, policy["max_rows_read"],
                             policy["max_bytes_read"])
    with store.tx():
        result = {"fields": len(fields_info), "field_ids": list(field_ids.values()), "sampled_rows": len(sample.rows) if sample else 0,
                  "rows_read": sample.rows_read if sample else 0, "queries": sample.queries if sample else 0,
                  "bytes_read": sample.bytes_read if sample else 0, "method": sample.method if sample else None}
        for f, fid, app in targets:
            overrides = {r["data_id"]: r["action"] for r in
                         store.all("SELECT data_id,action FROM detection_override WHERE asset_id=?", (fid,))}
            if sample is None:
                # metadata-only platform: name hints are the only evidence (FR-SCN-13, AC 11)
                _coverage(store, run_id, fid, "metadata_only", "platform has no queryable content", "metadata_only")
                for r in app:
                    if r.name_matches(f.name):
                        _insert_detection(store, run_id, fid, r, "metadata_only", None, None, None, 0, 0, 0.3, [],
                                          None, None, seed, overrides, bindings)
                _apply_overrides(store, run_id, fid, overrides, seed)
                continue
            vals = [str(row[f.name]) for row in sample.rows if row.get(f.name) not in (None, "")]
            if not vals:
                _coverage(store, run_id, fid, "not_evaluated", "no non-null values in sample", "client",
                          0, sample.method, seed)
                _apply_overrides(store, run_id, fid, overrides, seed)
                continue
            _coverage(store, run_id, fid, "evaluated", None, "client", len(vals), sample.method, seed)
            for r in app:
                matched = [v for v in vals if r.match(v)]
                hits, n = len(matched), len(vals)
                ratio = hits / n
                if hits >= policy["min_hits"] and ratio >= policy["min_hit_ratio"]:
                    lo, hi = wilson(hits, n)
                    conf = min(0.99, lo + (0.15 if r.name_matches(f.name) else 0.0))
                    masked = [mask_value(v) for v in matched[:3]] if masked_days else []
                    exp = add_days(store.now(), masked_days) if masked_days else None
                    _insert_detection(store, run_id, fid, r, "client", ratio, lo, hi, n, hits, conf, masked, exp,
                                      sample.method, seed, overrides, bindings)
            _apply_overrides(store, run_id, fid, overrides, seed)
        if sample is not None or targets == []:
            _coverage(store, run_id, obj_id, "evaluated" if sample is not None else "metadata_only",
                      None if sample is not None else "platform has no queryable content", "client" if sample else None,
                      len(sample.rows) if sample else None, sample.method if sample else None, seed)
    return result


class _C:
    """Adapter so inventory.Counters-style bumping works on a plain dict."""
    def __init__(self, d: dict):
        self.d = d

    def bump(self, k: str, n: int = 1) -> None:
        self.d[k] = self.d.get(k, 0) + n


def _insert_detection(store, run_id, asset_id, rule: P.Rule, mode, ratio, lo, hi, n, hits, conf, masked, exp,
                      method, seed, overrides, bindings) -> None:
    action = overrides.get(rule.data_id)
    status = {"suppress": "suppressed", "false_positive": "false_positive"}.get(action, "detected")
    bid = bindings.get(rule.id)
    store.q("INSERT INTO detection(run_id,asset_id,data_id,binding_id,mode,hit_ratio,ci_low,ci_high,sample_size,hits,"
            "confidence,masked_samples,masked_expires_at,sample_method,seed,status,origin,created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?, 'auto',?)",
            (run_id, asset_id, rule.data_id, bid, mode, ratio, lo, hi, n, hits, conf, jdump(masked), exp, method,
             seed, status, store.now()))


def _apply_overrides(store: Store, run_id: int, asset_id: int, overrides: dict, seed: int) -> None:
    """A forced data item is reported even without a content hit (FR-MAN-08)."""
    for data_id, action in overrides.items():
        if action != "force":
            continue
        if store.one("SELECT 1 FROM detection WHERE run_id=? AND asset_id=? AND data_id=?", (run_id, asset_id, data_id)):
            continue
        store.q("INSERT INTO detection(run_id,asset_id,data_id,mode,confidence,status,origin,created_at,seed) "
                "VALUES(?,?,?,'manual',1.0,'detected','manual',?,?)", (run_id, asset_id, data_id, store.now(), seed))


# -------------------------------------------------------------- per-source scan
def _collect_attrs(store: Store, conn, asset_id: int, path: str, kind: str, run_id: int, skip: set[str]) -> None:
    try:
        got = conn.collect_attributes(path, kind)
    except Exception as e:  # noqa: BLE001  attribute failures never fail the scan (FR-MET-15)
        got = {}
        log.warning("attribute collection failed for %s: %s", path, redact(str(e)))
    for key, v in got.items():
        if key in skip:
            continue
        if isinstance(v, Collected):
            A.record_collected(store, asset_id, key, v.value, run_id, v.confidence, v.method)
        elif isinstance(v, NotCollected):
            A.record_not_collected(store, asset_id, key, run_id, v.reason)


def _scan_source(store: Store, src, run_id: int, rules: list[P.Rule], counters: dict) -> dict:
    from .sources import build_connector, source_budget, source_policy
    res: dict[str, Any] = {"status": "ok", "errors": [], "objects": 0, "queries": 0, "rows_read": 0}
    policy, budget = source_policy(src), source_budget(src)
    scope = jload(src["scope_rules"], {})
    skip_attrs = set(scope.get("skip_attributes", []))
    try:
        conn = build_connector(src)
    except AuthError as e:
        n = _not_evaluated(store, src, run_id, "auth failed")
        res.update(status="failed", reason=f"not-evaluated (auth failed): {redact(str(e))}", not_evaluated=n)
        return res
    t0 = time.monotonic()
    try:
        try:
            nodes = conn.discover()
        except Exception as e:  # noqa: BLE001
            n = _not_evaluated(store, src, run_id, "source unreachable")
            res.update(status="failed", reason=f"not-evaluated (unreachable): {redact(str(e))}", not_evaluated=n)
            return res
        nodes = [n for n in nodes if n.kind == "container" or _in_scope(n.path, scope)]
        seen: set[int] = set()
        described: set[int] = set()
        paths: dict[str, int] = {}
        masked_days = _masked_days(store)
        bindings = {r.id: P.binding_id(store, r.id, src["platform"]) for r in rules}
        c = _C(counters)
        with store.tx():
            for n in nodes:
                parent = None
                if n.kind == "object":
                    parent = paths.get(n.path.split("/", 1)[0])
                aid = I.upsert_asset(store, src, n.kind, n.name, n.path, n.native_type, n.native_ids, parent, c)
                paths[n.path] = aid
                seen.add(aid)
        for n in nodes:
            if n.kind == "container":
                with store.tx():
                    _collect_attrs(store, conn, paths[n.path], n.path, "container", run_id, skip_attrs)
        base_latency: list[float] = []
        throttles = 0
        halted: str | None = None
        for n in nodes:
            if n.kind != "object":
                continue
            oid = paths[n.path]
            res["objects"] += 1
            if halted:
                with store.tx():
                    _coverage(store, run_id, oid, "partial_budget", halted)
                continue
            if time.monotonic() - t0 > budget["max_seconds"] or res["objects"] > budget["max_objects"]:
                halted = "budget reached (time or object limit)"
                with store.tx():
                    _coverage(store, run_id, oid, "partial_budget", halted)
                continue
            t_obj = time.monotonic()
            try:
                fields_info = conn.describe(n.path)
                out = _scan_object(store, src, conn, oid, n.path, run_id, rules, policy, counters, masked_days, fields_info,
                                   bindings)
                seen.update(out["field_ids"])
                with store.tx():
                    _collect_attrs(store, conn, oid, n.path, "object", run_id, skip_attrs)
                described.add(oid)
                res["queries"] += out["queries"]
                res["rows_read"] += out["rows_read"]
                lat = time.monotonic() - t_obj
                if len(base_latency) < 3:
                    base_latency.append(lat)
                else:
                    base = sorted(base_latency)[len(base_latency) // 2] or 1e-6
                    if lat > max(base * budget["latency_factor_pause"], 0.05):   # source slowing down: back off
                        throttles += 1
                        time.sleep(min(lat, 0.5))
                        if throttles >= 3:
                            halted = "source latency doubled: paused to protect the source"
            except Exception as e:  # noqa: BLE001  one bad asset never fails the run (FR-SCN-06)
                msg = redact(str(e))[:300]
                res["errors"].append({"asset": n.path, "error": msg})
                res["status"] = "partial"
                with store.tx():
                    _coverage(store, run_id, oid, "not_evaluated", f"error: {msg}")
        if halted:
            res["status"] = "partial"
            res["reason"] = halted
        with store.tx():
            # relations
            rel_ok = True
            try:
                rels = conn.extract_relations({n.path for n in nodes if n.kind == "object"},
                                              infer=bool(scope.get("infer_links")))
            except Exception as e:  # noqa: BLE001
                rels, rel_ok = [], False
                res["errors"].append({"asset": "*", "error": f"relation extraction failed: {redact(str(e))[:200]}"})
                res["status"] = "partial"
            for r in rels:
                s_id = paths.get(r.source_path)
                t_id = paths.get(r.target_path)
                if s_id is None or t_id is None:
                    continue
                maps = []
                for sf, tf, tr in r.field_pairs:
                    sfid = store.val("SELECT id FROM asset WHERE source_id=? AND path=?", (src["id"], f"{r.source_path}/{sf}"))
                    tfid = store.val("SELECT id FROM asset WHERE source_id=? AND path=?", (src["id"], f"{r.target_path}/{tf}"))
                    if sfid and tfid:
                        maps.append((sfid, tfid, tr))
                L.upsert_auto_link(store, s_id, t_id, r.relation_type, r.origin, r.confidence,
                                   {"kind": r.evidence_kind, "reference": r.evidence_ref, "excerpt": r.excerpt},
                                   run_id, c, maps)
            # lifecycle only after a complete discovery (FR-DEL-04)
            I.apply_lifecycle(store, src, seen, described, int(scope.get("grace_days", I.GRACE_DAYS_DEFAULT)), c)
            if rel_ok:
                L.mark_stale_links(store, src["id"], run_id, c)
            res["renames_suggested"] = I.detect_renames(store, src, run_id)
        return res
    finally:
        conn.close()


# --------------------------------------------------------------------- the run
def run_scan(store: Store, actor: Actor | None = None, trigger: str = "manual", only: list[str] | None = None,
             dry_run: bool = False) -> dict:
    actor = actor or Actor.system("scheduler")
    store.authorize(actor, "run.start")
    sources = store.all("SELECT * FROM source WHERE status='active' ORDER BY name")
    if only:
        sources = [s for s in sources if s["name"] in only]
    if dry_run:
        return _dry_run(store, sources)
    holder = f"{actor.principal}:{id(store)}"
    try:
        acquire_lock(store, "scan", holder)
    except LockError as e:
        return {"status": "locked", "exit_code": EXIT_LOCKED, "error": str(e)}
    try:
        return _run(store, actor, trigger, sources)
    finally:
        release_lock(store, "scan", holder)


def _run(store: Store, actor: Actor, trigger: str, sources: list) -> dict:
    from . import __version__
    profiles = {name: dict(cls.profile) for name, cls in registry().items()}
    with store.tx():
        P.sync_bindings(store, profiles)
        rules = P.pinned_rules(store)
        cur = store.q("INSERT INTO run(trigger,started_at,status) VALUES(?,?,'running')",
                      (trigger if trigger in ("schedule", "manual", "dry_run") else "manual", store.now()))
        run_id = cur.lastrowid
        items = [{"data_id": r.data_id, "rule_id": r.id, "rule_version": r.version_no,
                  "definition_version": store.val("SELECT current_version FROM data_definition WHERE data_id=?", (r.data_id,))}
                 for r in rules]
        snap = store.q("INSERT INTO definition_snapshot(run_id,items) VALUES(?,?)", (run_id, jdump(items))).lastrowid
        store.q("UPDATE run SET snapshot_id=? WHERE id=?", (snap, run_id))
        store.audit(actor, "run.start", "run", run_id,
                    after={"snapshot_id": snap, "rules": [[i["data_id"], i["rule_version"]] for i in items],
                           "connectors": {k: __version__ for k in profiles}, "pipedex_version": __version__,
                           "llm_model": None}, kind="auto")
        before_links = L.live_link_state(store)
    # the run works from the pinned rules only; later edits apply to the next run (AC 3)
    counters: dict[str, int] = {}
    per_source: dict[str, dict] = {}
    for src in sources:
        try:
            per_source[src["name"]] = _scan_source(store, src, run_id, rules, counters)
        except Exception as e:  # noqa: BLE001  a bug in one source must not take the run down
            log.exception("unexpected error scanning %s", src["name"])
            per_source[src["name"]] = {"status": "failed", "reason": f"internal error: {redact(str(e))[:200]}",
                                       "errors": []}
        with store.tx():
            store.q("UPDATE source SET last_result=? WHERE id=?",
                    (jdump({"run_id": run_id, "status": per_source[src["name"]]["status"],
                            "reason": per_source[src["name"]].get("reason")}), src["id"]))
    with store.tx():
        prop = L.propagate_sensitivity(store, run_id)
        L.flag_downstream_of_deleted(store, run_id)
        post = POS.evaluate(store, run_id)
        POS.suggest_unused_definitions(store, run_id)
        lin = L.record_snapshot(store, run_id, before_links)
    statuses = [r["status"] for r in per_source.values()]
    if not statuses or all(s == "ok" for s in statuses):
        status, code = "succeeded", EXIT_OK
    elif all(s == "failed" for s in statuses):
        status, code = "failed", EXIT_FAILED
    else:
        status, code = "partial", EXIT_PARTIAL
    changes = {k: v for k, v in counters.items()}
    report = {"run_id": run_id, "status": status, "exit_code": code, "sources": per_source, "changes": changes,
              "lineage": lin, "propagation": prop, "posture": post,
              "snapshot": {"rules": [(i["data_id"], i["rule_version"]) for i in items]}}
    with store.tx():
        store.q("UPDATE run SET finished_at=?,status=?,stats=?,report=? WHERE id=?",
                (store.now(), status, jdump({"sources": len(sources), "changes": changes}), jdump(report), run_id))
        store.audit(actor, "run.finish", "run", run_id, after={"status": status, "changes": changes}, kind="auto")
    return report


def _dry_run(store: Store, sources: list) -> dict:
    """Pilot: connect, discover and describe only — show the queries a real run would issue and the bounded
    load, without sampling and without writing anything (FR-SCH, AC 43)."""
    from .sources import build_connector, source_policy
    out = {}
    for src in sources:
        pol = source_policy(src)
        scope = jload(src["scope_rules"], {})
        try:
            conn = build_connector(src)
        except AuthError as e:
            out[src["name"]] = {"status": "failed", "reason": f"auth failed: {redact(str(e))}"}
            continue
        try:
            nodes = [n for n in conn.discover() if n.kind == "container" or _in_scope(n.path, scope)]
            objs = [n for n in nodes if n.kind == "object"]
            fields = sum(len(conn.describe(o.path)) for o in objs)
            out[src["name"]] = {"status": "ok", "objects": len(objs), "fields": fields,
                                "max_rows_read_per_object": pol["max_rows_read"], "sample_size": pol["sample_size"],
                                "estimated_max_rows_read": pol["max_rows_read"] * len(objs),
                                "estimated_sample_queries": len(objs) * (2 + pol["max_rows_read"] // 500),
                                "operations_issued": [f"{k}: {s[:80]}" for k, s in conn.log]}
        except Exception as e:  # noqa: BLE001
            out[src["name"]] = {"status": "failed", "reason": redact(str(e))}
        finally:
            conn.close()
    return {"status": "dry_run", "exit_code": EXIT_OK, "sources": out}
