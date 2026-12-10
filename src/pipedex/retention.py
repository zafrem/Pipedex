"""Pipedex's own data retention (§3.14.1): policies per data class, legal holds, dry-run, batched purge."""
from __future__ import annotations

from .errors import NotFound, ValidationError
from .store import Actor, Store
from .util import add_days, jdump

BATCH = 1000

# class -> (default days, description). Audit entries are never purged by this job (minimum 7 years, FR-AUD-11).
CLASSES = {
    "masked_samples": (30, "masked sample values inside detections (FR-RET-04)"),
    "detections": (395, "per-run detection rows (13 months)"),
    "coverage": (395, "per-run coverage rows"),
    "attribute_history": (395, "attribute value history and change events"),
    "risk_scores": (395, "per-run risk scores"),
    "lineage_snapshots": (395, "per-run lineage deltas"),
    "deleted_assets": (365, "history of assets 'deleted' longer than this (status -> purged; manual layers kept)"),
}


def get_period(store: Store, data_class: str) -> int | None:
    r = store.one("SELECT period_days,enabled FROM retention_policy WHERE data_class=?", (data_class,))
    if r is None:
        return CLASSES[data_class][0]
    return None if (not r["enabled"] or r["period_days"] is None) else int(r["period_days"])


def set_policy(store: Store, actor: Actor, data_class: str, days: int | None, action: str = "purge") -> None:
    store.authorize(actor, "retention.admin", ("retention_policy", data_class))
    if data_class == "audit":
        raise ValidationError("audit entries are append-only and are not purged by this build (FR-AUD-05, FR-AUD-11)")
    if data_class not in CLASSES:
        raise ValidationError(f"data class must be one of {sorted(CLASSES)}")
    if days is not None and days < 0:
        raise ValidationError("days must be >= 0")
    with store.tx():
        before = get_period(store, data_class)
        store.q("INSERT INTO retention_policy(data_class,period_days,action,enabled) VALUES(?,?,?,1) "
                "ON CONFLICT(data_class) DO UPDATE SET period_days=excluded.period_days,action=excluded.action,enabled=1",
                (data_class, days, action))
        store.audit(actor, "retention.policy", "retention_policy", data_class, before={"days": before},
                    after={"days": days})


def place_hold(store: Store, actor: Actor, scope_type: str, scope_ref: str | None, reason: str) -> int:
    store.authorize(actor, "retention.admin", ("legal_hold", str(scope_ref)))
    if scope_type not in ("system", "source", "asset", "definition"):
        raise ValidationError("scope must be system, source, asset or definition")
    if not reason:
        raise ValidationError("a reason is required")
    with store.tx():
        cur = store.q("INSERT INTO legal_hold(scope_type,scope_ref,reason,placed_by,placed_at) VALUES(?,?,?,?,?)",
                      (scope_type, scope_ref, reason, actor.principal, store.now()))
        store.audit(actor, "hold.place", "legal_hold", cur.lastrowid,
                    after={"scope": scope_type, "ref": scope_ref}, reason=reason)
        return cur.lastrowid


def release_hold(store: Store, actor: Actor, hold_id: int) -> None:
    store.authorize(actor, "retention.admin", ("legal_hold", str(hold_id)))
    with store.tx():
        if not store.q("UPDATE legal_hold SET released_at=? WHERE id=? AND released_at IS NULL",
                       (store.now(), hold_id)).rowcount:
            raise NotFound(f"active hold {hold_id}")
        store.audit(actor, "hold.release", "legal_hold", hold_id)


def list_holds(store: Store, active_only: bool = True) -> list[dict]:
    sql = "SELECT * FROM legal_hold" + (" WHERE released_at IS NULL" if active_only else "") + " ORDER BY id"
    return [dict(r) for r in store.all(sql)]


def _held(store: Store) -> tuple[bool, set[int], set[str]]:
    """(system_hold, held_asset_ids, held_data_ids)"""
    system, assets, defs = False, set(), set()
    for h in list_holds(store):
        if h["scope_type"] == "system":
            system = True
        elif h["scope_type"] == "source":
            assets |= {r["id"] for r in store.all("SELECT a.id FROM asset a JOIN source s ON s.id=a.source_id WHERE s.name=?",
                                                  (h["scope_ref"],))}
        elif h["scope_type"] == "asset":
            aid = int(h["scope_ref"])
            assets |= {aid} | {r["id"] for r in store.all("SELECT id FROM asset WHERE parent_id=?", (aid,))}
        elif h["scope_type"] == "definition":
            defs.add(h["scope_ref"])
    return system, assets, defs


def _ph(n: int) -> str:
    return ",".join("?" * n)


def _not_in(col: str, values: list) -> str:
    """'col NOT IN (...)' that is true for every row when there is nothing to exclude (NOT IN (NULL) is not)."""
    return f"{col} NOT IN ({_ph(len(values))})" if values else "1=1"


def run_retention(store: Store, actor: Actor, dry_run: bool = True) -> dict:
    """Expire data past its retention except under legal hold. Idempotent, so it also re-removes expired data
    after a database restore (AC 28)."""
    store.authorize(actor, "retention.admin", ("retention_run", "job"))
    system, h_assets, h_defs = _held(store)
    now = store.now()
    counts: dict[str, int] = {}
    skipped_held: dict[str, int] = {}
    if system:
        out = {"dry_run": dry_run, "counts": {}, "note": "system-wide legal hold active: nothing removed"}
        with store.tx():
            store.q("INSERT INTO retention_run(dry_run,counts,time) VALUES(?,?,?)", (int(dry_run), jdump(out), now))
            store.audit(actor, "retention.run", "retention_run", None, after=out)
        return out
    ha, hd = sorted(h_assets), sorted(h_defs)
    not_held = f"{_not_in('asset_id', ha)} AND {_not_in('data_id', hd)}"
    held_params = ha + hd

    def count(sql: str, params: list) -> int:
        return store.val(f"SELECT count(*) FROM ({sql})", params, 0)

    plan: list[tuple[str, str, str, list]] = []   # (class, select-ids sql, delete/update table, params)
    p = get_period(store, "masked_samples")
    if p is not None:
        cutoff = add_days(now, -p) if p else now
        plan.append(("masked_samples",
                     f"SELECT id FROM detection WHERE masked_samples<>'[]' AND masked_samples IS NOT NULL AND "
                     f"(masked_expires_at<=? OR created_at<=?) AND {not_held}",
                     "mask", [now, cutoff] + held_params))
    for cls, table, tcol in (("detections", "detection", "created_at"), ("attribute_history", "attribute_history", "as_of")):
        p = get_period(store, cls)
        if p is not None:
            cond = not_held if table == "detection" else _not_in("asset_id", ha)
            prm = (held_params if table == "detection" else ha)
            plan.append((cls, f"SELECT id FROM {table} WHERE {tcol}<? AND {cond}", table, [add_days(now, -p)] + prm))
    p = get_period(store, "coverage")
    if p is not None:
        plan.append(("coverage", f"SELECT c.id FROM coverage c JOIN run r ON r.id=c.run_id WHERE r.started_at<? "
                                 f"AND {_not_in('c.asset_id', ha)}", "coverage", [add_days(now, -p)] + ha))
    p = get_period(store, "risk_scores")
    if p is not None:
        plan.append(("risk_scores", f"SELECT x.id FROM risk_score x JOIN run r ON r.id=x.run_id WHERE r.started_at<? "
                                    f"AND {_not_in('x.asset_id', ha)}", "risk_score", [add_days(now, -p)] + ha))
    p = get_period(store, "lineage_snapshots")
    if p is not None:
        plan.append(("lineage_snapshots", "SELECT s.id FROM lineage_snapshot s JOIN run r ON r.id=s.run_id "
                                          "WHERE r.started_at<?", "lineage_snapshot", [add_days(now, -p)]))
    p = get_period(store, "deleted_assets")
    if p is not None:
        plan.append(("deleted_assets", f"SELECT id FROM asset WHERE status='deleted' AND missing_since<? "
                                       f"AND {_not_in('id', ha)}", "asset_purge", [add_days(now, -p)] + ha))
    for cls, sel, kind, params in plan:
        counts[cls] = count(sel, params)
    if h_assets or h_defs:
        # how much the hold protected: what would have expired without it
        p_mask = get_period(store, "masked_samples")
        if p_mask is not None:
            total = count("SELECT id FROM detection WHERE masked_samples<>'[]' AND masked_samples IS NOT NULL AND "
                          "(masked_expires_at<=? OR created_at<=?)", [now, add_days(now, -p_mask) if p_mask else now])
            skipped_held["masked_samples"] = total - counts.get("masked_samples", 0)
        p_det = get_period(store, "detections")
        if p_det is not None:
            total = count("SELECT id FROM detection WHERE created_at<?", [add_days(now, -p_det)])
            skipped_held["detections"] = total - counts.get("detections", 0)
    result = {"dry_run": dry_run, "counts": counts, "protected_by_hold": {k: v for k, v in skipped_held.items() if v}}
    if not dry_run:
        for cls, sel, kind, params in plan:
            while True:    # short batches: no long write locks (FR-RET-02)
                with store.tx():
                    ids = [r[0] for r in store.all(sel + f" LIMIT {BATCH}", params)]
                    if not ids:
                        break
                    ph = _ph(len(ids))
                    if kind == "mask":
                        store.q(f"UPDATE detection SET masked_samples='[]' WHERE id IN ({ph})", ids)
                    elif kind == "asset_purge":
                        for aid in ids:
                            for t in ("detection", "coverage", "attribute_history", "risk_score", "inherited_classification"):
                                store.q(f"DELETE FROM {t} WHERE asset_id=?", (aid,))
                            store.q("UPDATE overlay SET auto_value=NULL,auto_meta=NULL WHERE entity_type='asset' AND entity_id=?", (aid,))
                            store.q("UPDATE asset SET status='purged' WHERE id=?", (aid,))
                    else:
                        store.q(f"DELETE FROM {kind} WHERE id IN ({ph})", ids)
                    if len(ids) < BATCH:
                        break
    with store.tx():
        store.q("INSERT INTO retention_run(dry_run,counts,time) VALUES(?,?,?)", (int(dry_run), jdump(result), now))
        store.audit(actor, "retention.run", "retention_run", None, after=result, kind="auto" if actor.kind == "auto" else None)
    return result


def report(store: Store) -> dict:
    vol = {
        "masked_samples": store.val("SELECT count(*) FROM detection WHERE masked_samples<>'[]' AND masked_samples IS NOT NULL", default=0),
        "detections": store.val("SELECT count(*) FROM detection", default=0),
        "coverage": store.val("SELECT count(*) FROM coverage", default=0),
        "attribute_history": store.val("SELECT count(*) FROM attribute_history", default=0),
        "risk_scores": store.val("SELECT count(*) FROM risk_score", default=0),
        "lineage_snapshots": store.val("SELECT count(*) FROM lineage_snapshot", default=0),
        "deleted_assets": store.val("SELECT count(*) FROM asset WHERE status='deleted'", default=0),
        "audit_entries": store.val("SELECT count(*) FROM audit_entry", default=0),
    }
    return {"volumes": vol, "policies": {c: get_period(store, c) for c in CLASSES}, "holds": list_holds(store)}
