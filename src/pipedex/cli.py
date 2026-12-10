"""Command line interface. Exit codes: 0 ok · 1 run failed · 2 usage/validation/config error ·
3 run finished with partial failures · 4 another run is active · 5 refused (permission/conflict)."""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

from . import __version__
from . import attributes as A
from . import definitions as D
from . import dbadmin, governance as G, inventory as I, lineage as L, patterns as P, posture as POS
from . import retention as R, scanner, sources as S, starter
from .errors import ConflictError, Forbidden, PipedexError
from .store import Actor, Store
from .util import redact


def _print(obj: Any, as_json: bool = True) -> None:
    print(json.dumps(obj, indent=2, default=str, ensure_ascii=False))


def _table(rows: list[dict], cols: list[str]) -> None:
    if not rows:
        print("(none)")
        return
    w = {c: max(len(c), *(len(str(r.get(c, ""))) for r in rows)) for c in cols}
    print("  ".join(c.upper().ljust(w[c]) for c in cols))
    for r in rows:
        print("  ".join(str(r.get(c, "")).ljust(w[c]) for c in cols))


def _kv(items: list[str] | None) -> dict:
    out = {}
    for it in items or []:
        k, _, v = it.partition("=")
        if not _:
            raise PipedexError(f"expected key=value, got {it!r}")
        try:
            out[k] = json.loads(v)
        except ValueError:
            out[k] = v
    return out


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pipedex", description="Data scan, inventory and lineage")
    p.add_argument("--db", default=os.environ.get("PIPEDEX_DB", "pipedex.db"),
                   help="metadata store URL or path (sqlite:///path); env PIPEDEX_DB")
    p.add_argument("--as", dest="user", default=os.environ.get("PIPEDEX_USER", "admin"),
                   help="acting user login; env PIPEDEX_USER (identity is asserted, not authenticated)")
    p.add_argument("--version", action="version", version=f"pipedex {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init", help="create/migrate the store and the first admin")

    d = sub.add_parser("db").add_subparsers(dest="sub", required=True)
    d.add_parser("migrate")
    x = d.add_parser("export"); x.add_argument("file")
    x = d.add_parser("import"); x.add_argument("file")
    x = d.add_parser("backup"); x.add_argument("dest")

    u = sub.add_parser("user").add_subparsers(dest="sub", required=True)
    x = u.add_parser("add"); x.add_argument("login"); x.add_argument("--role", default="user"); x.add_argument("--name"); x.add_argument("--email")
    u.add_parser("list")
    x = u.add_parser("role"); x.add_argument("login"); x.add_argument("role")
    x = u.add_parser("deactivate"); x.add_argument("login")
    x = u.add_parser("pseudonymize"); x.add_argument("login"); x.add_argument("--reason", required=True)

    c = sub.add_parser("category").add_subparsers(dest="sub", required=True)
    x = c.add_parser("add"); x.add_argument("code"); x.add_argument("--parent"); x.add_argument("--name")
    x.add_argument("--retention"); x.add_argument("--start-event", default="creation")
    c.add_parser("list")

    df = sub.add_parser("def").add_subparsers(dest="sub", required=True)
    df.add_parser("load-starter")
    x = df.add_parser("add"); x.add_argument("data_id"); x.add_argument("--file", help="JSON with the record fields")
    x.add_argument("--create-categories", action="store_true")
    x = df.add_parser("show"); x.add_argument("data_id")
    x = df.add_parser("list"); x.add_argument("--status"); x.add_argument("--prefix")
    x = df.add_parser("update"); x.add_argument("data_id"); x.add_argument("--file", required=True)
    x.add_argument("--base-version", type=int); x.add_argument("--reason")
    x = df.add_parser("status"); x.add_argument("data_id"); x.add_argument("status"); x.add_argument("--reason")
    x = df.add_parser("move"); x.add_argument("data_id"); x.add_argument("category")
    x = df.add_parser("impact"); x.add_argument("data_id")
    x = df.add_parser("history"); x.add_argument("data_id")
    x = df.add_parser("restore-version"); x.add_argument("data_id"); x.add_argument("version", type=int)
    x = df.add_parser("purge"); x.add_argument("data_id"); x.add_argument("--reason", required=True)
    x = df.add_parser("export"); x.add_argument("file", nargs="?")
    x = df.add_parser("import"); x.add_argument("file"); x.add_argument("--activate", action="store_true")
    x = df.add_parser("import-csv"); x.add_argument("file")

    r = sub.add_parser("rule").add_subparsers(dest="sub", required=True)
    x = r.add_parser("add"); x.add_argument("data_id"); x.add_argument("regex")
    x.add_argument("--validator", action="append", default=[]); x.add_argument("--hint", action="append", default=[])
    x.add_argument("--research-note")
    x = r.add_parser("approve"); x.add_argument("rule_id", type=int)
    x = r.add_parser("disable"); x.add_argument("rule_id", type=int)
    x = r.add_parser("list"); x.add_argument("data_id", nargs="?")

    s = sub.add_parser("source").add_subparsers(dest="sub", required=True)
    x = s.add_parser("add"); x.add_argument("name"); x.add_argument("platform")
    x.add_argument("--conn", action="append", help="key=value connection parameter (no secrets)")
    x.add_argument("--auth-method", default="none"); x.add_argument("--auth-ref")
    x.add_argument("--include", action="append"); x.add_argument("--exclude", action="append")
    x.add_argument("--sample-size", type=int); x.add_argument("--max-rows-read", type=int)
    x.add_argument("--infer-links", action="store_true")
    s.add_parser("list")
    x = s.add_parser("test"); x.add_argument("name")
    x = s.add_parser("pause"); x.add_argument("name")
    x = s.add_parser("resume"); x.add_argument("name")
    x = s.add_parser("remove"); x.add_argument("name"); x.add_argument("--purge-history", action="store_true")

    x = sub.add_parser("run", help="scan -> inventory -> lineage -> posture (suitable for cron)")
    x.add_argument("--dry-run", action="store_true"); x.add_argument("--source", action="append")
    x.add_argument("--trigger", default="manual", choices=["manual", "schedule"])

    inv = sub.add_parser("inventory").add_subparsers(dest="sub", required=True)
    x = inv.add_parser("list")
    x.add_argument("--data-id"); x.add_argument("--sensitivity"); x.add_argument("--platform"); x.add_argument("--source")
    x.add_argument("--owner"); x.add_argument("--tag"); x.add_argument("--kind", default="object")
    x.add_argument("--status", default="active"); x.add_argument("--name")
    x.add_argument("--last-write-older-than", type=int); x.add_argument("--column", action="append")
    x.add_argument("--format", choices=["table", "csv", "json"], default="table")
    x = inv.add_parser("show"); x.add_argument("asset"); x.add_argument("--source")
    x = inv.add_parser("set"); x.add_argument("asset"); x.add_argument("key"); x.add_argument("value")
    x.add_argument("--note"); x.add_argument("--source")
    x = inv.add_parser("release"); x.add_argument("asset"); x.add_argument("key"); x.add_argument("--source")
    x = inv.add_parser("add-manual"); x.add_argument("source"); x.add_argument("path"); x.add_argument("--description")
    x = inv.add_parser("override"); x.add_argument("asset"); x.add_argument("data_id")
    x.add_argument("action", choices=["force", "suppress", "false_positive"]); x.add_argument("--reason", required=True)
    x.add_argument("--source")
    x = inv.add_parser("unlinked"); x.add_argument("--source")

    at = sub.add_parser("attr").add_subparsers(dest="sub", required=True)
    at.add_parser("list")
    x = at.add_parser("define"); x.add_argument("key"); x.add_argument("--label", required=True)
    x.add_argument("--type", required=True); x.add_argument("--allowed", action="append")
    x.add_argument("--level", action="append"); x.add_argument("--inheritable", action="store_true")
    x = at.add_parser("set"); x.add_argument("asset"); x.add_argument("key"); x.add_argument("value")
    x.add_argument("--note"); x.add_argument("--review-by"); x.add_argument("--source")
    x = at.add_parser("import-csv"); x.add_argument("file"); x.add_argument("--source")
    x = at.add_parser("show"); x.add_argument("asset"); x.add_argument("--source")

    ln = sub.add_parser("lineage").add_subparsers(dest="sub", required=True)
    x = ln.add_parser("links"); x.add_argument("asset", nargs="?"); x.add_argument("--all-states", action="store_true")
    for name in ("upstream", "downstream"):
        x = ln.add_parser(name); x.add_argument("asset"); x.add_argument("--depth", type=int, default=10)
        x.add_argument("--source")
    x = ln.add_parser("add"); x.add_argument("source_asset"); x.add_argument("target_asset")
    x.add_argument("--relation", default="copy"); x.add_argument("--comment"); x.add_argument("--source")
    x = ln.add_parser("confirm"); x.add_argument("link_id", type=int)
    x = ln.add_parser("reject"); x.add_argument("link_id", type=int); x.add_argument("--reason")
    x = ln.add_parser("edit"); x.add_argument("link_id", type=int); x.add_argument("--base-version", type=int, required=True)
    x.add_argument("--comment"); x.add_argument("--relation")
    x = ln.add_parser("impact"); x.add_argument("asset")
    x = ln.add_parser("indicators"); x.add_argument("asset")
    x = ln.add_parser("export"); x.add_argument("--format", choices=["json", "dot", "graphml", "openlineage"], default="json")
    x.add_argument("--source")
    ln.add_parser("candidates", help="inherited data items awaiting verification")
    x = ln.add_parser("decide"); x.add_argument("asset"); x.add_argument("data_id"); x.add_argument("decision", choices=["confirmed", "rejected"])

    sg = sub.add_parser("suggestions").add_subparsers(dest="sub", required=True)
    x = sg.add_parser("list"); x.add_argument("--status", default="open")
    x = sg.add_parser("accept"); x.add_argument("id", type=int)
    x = sg.add_parser("reject"); x.add_argument("id", type=int)

    fd = sub.add_parser("findings").add_subparsers(dest="sub", required=True)
    x = fd.add_parser("list"); x.add_argument("--status"); x.add_argument("--severity"); x.add_argument("--type"); x.add_argument("--data-id")
    x = fd.add_parser("show"); x.add_argument("id", type=int)
    x = fd.add_parser("update"); x.add_argument("id", type=int); x.add_argument("status")
    x.add_argument("--note"); x.add_argument("--assignee"); x.add_argument("--exception-days", type=int)
    x = fd.add_parser("rule"); x.add_argument("key"); x.add_argument("--name", required=True)
    x.add_argument("--condition", required=True, help="JSON"); x.add_argument("--severity", default="medium")

    rk = sub.add_parser("risk").add_subparsers(dest="sub", required=True)
    rk.add_parser("sources")
    x = rk.add_parser("asset"); x.add_argument("asset")

    rt = sub.add_parser("retention").add_subparsers(dest="sub", required=True)
    x = rt.add_parser("policy"); x.add_argument("data_class"); x.add_argument("days", type=int)
    x = rt.add_parser("run"); x.add_argument("--apply", action="store_true", help="default is a dry run")
    rt.add_parser("report")
    x = rt.add_parser("hold-add"); x.add_argument("scope", choices=["system", "source", "asset", "definition"])
    x.add_argument("ref", nargs="?"); x.add_argument("--reason", required=True)
    x = rt.add_parser("hold-release"); x.add_argument("hold_id", type=int)
    rt.add_parser("hold-list")

    au = sub.add_parser("audit").add_subparsers(dest="sub", required=True)
    au.add_parser("verify")
    x = au.add_parser("list"); x.add_argument("--who"); x.add_argument("--action"); x.add_argument("--target-type")
    x.add_argument("--target-id"); x.add_argument("--data-id"); x.add_argument("--result"); x.add_argument("--limit", type=int, default=50)
    x = au.add_parser("export"); x.add_argument("--format", choices=["json", "csv"], default="json")
    return p


def _read_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    store = None
    try:
        store = Store(args.db)
        if args.cmd == "init" or (args.cmd == "db" and args.sub == "migrate"):
            before = store.schema_version()
            store.bootstrap()
            print(f"store ready (schema {before} -> {store.schema_version()})")
            return 0
        if store.schema_version() == 0:
            raise PipedexError(f"store {args.db!r} is not initialised; run 'pipedex init'")
        store.migrate()
        actor = store.actor(args.user)
        return dispatch(store, actor, args)
    except Forbidden as e:
        print(f"refused: {e}", file=sys.stderr)
        return 5
    except ConflictError as e:
        print(f"conflict: {e}", file=sys.stderr)
        return 5
    except PipedexError as e:
        print(f"error: {redact(str(e))}", file=sys.stderr)
        return 2
    finally:
        if store is not None:
            store.close()


def dispatch(store: Store, actor: Actor, a: argparse.Namespace) -> int:   # noqa: C901
    c, sub = a.cmd, getattr(a, "sub", None)
    if c == "db":
        if sub == "export":
            with open(a.file, "w", encoding="utf-8") as fh:
                json.dump(dbadmin.export_store(store, actor), fh)
            print(f"exported to {a.file}")
        elif sub == "import":
            n = dbadmin.import_store(store, actor, _read_json(a.file))
            with store.tx():
                store.audit(actor, "db.import", "store", None, after={"tables": len(n)})
            _print(n)
        elif sub == "backup":
            dbadmin.backup(store, actor, a.dest)
            print(f"backup written to {a.dest}")
    elif c == "user":
        if sub == "add":
            print(G.add_user(store, actor, a.login, a.role, a.name, a.email))
        elif sub == "list":
            _table(G.list_users(store), ["id", "login", "role", "status", "display_name"])
        elif sub == "role":
            G.set_role(store, actor, a.login, a.role)
        elif sub == "deactivate":
            G.deactivate_user(store, actor, a.login)
        elif sub == "pseudonymize":
            print(G.pseudonymize_user(store, actor, a.login, a.reason))
    elif c == "category":
        if sub == "add":
            ret = {"duration": a.retention, "start_event": a.start_event, "disposal_action": "delete"} if a.retention else None
            D.create_category(store, actor, a.code, a.name, a.parent, ret)
        else:
            _table(D.list_categories(store), ["path", "name", "level"])
    elif c == "def":
        if sub == "load-starter":
            _print(starter.load_starter(store, actor))
        elif sub == "add":
            fields = _read_json(a.file) if a.file else {}
            print(D.create_definition(store, actor, a.data_id, fields, create_categories=a.create_categories))
        elif sub == "show":
            _print(D.get_definition(store, a.data_id))
        elif sub == "list":
            rows = D.list_definitions(store, a.status, a.prefix)
            _table(rows, ["data_id", "status", "version", "sensitivity", "owner"])
        elif sub == "update":
            print("version", D.update_definition(store, actor, a.data_id, _read_json(a.file), a.base_version, a.reason))
        elif sub == "status":
            D.set_status(store, actor, a.data_id, a.status, a.reason)
        elif sub == "move":
            D.move_definition(store, actor, a.data_id, a.category)
        elif sub == "impact":
            _print(D.impact(store, a.data_id))
        elif sub == "history":
            _print(D.history(store, a.data_id))
        elif sub == "restore-version":
            print("version", D.restore_version(store, actor, a.data_id, a.version))
        elif sub == "purge":
            D.purge_definition(store, actor, a.data_id, a.reason)
        elif sub == "export":
            text = json.dumps(D.export_definitions(store), indent=2, ensure_ascii=False)
            if a.file:
                open(a.file, "w", encoding="utf-8").write(text)
            else:
                print(text)
        elif sub == "import":
            _print(D.import_definitions(store, actor, _read_json(a.file), a.activate))
        elif sub == "import-csv":
            _print(D.import_csv(store, actor, open(a.file, encoding="utf-8").read()))
    elif c == "rule":
        if sub == "add":
            print(P.add_rule(store, actor, a.data_id, a.regex, a.validator, a.hint, research_note=a.research_note))
        elif sub == "approve":
            P.approve_rule(store, actor, a.rule_id)
        elif sub == "disable":
            P.disable_rule(store, actor, a.rule_id)
        else:
            _print(P.list_rules(store, a.data_id))
    elif c == "source":
        if sub == "add":
            scope = {"include": a.include or [], "exclude": a.exclude or [], "infer_links": a.infer_links}
            sampling = {k: v for k, v in (("sample_size", a.sample_size), ("max_rows_read", a.max_rows_read)) if v}
            auth = {"method": a.auth_method, "ref": a.auth_ref} if a.auth_method != "none" else {"method": "none"}
            print(S.register_source(store, actor, a.name, a.platform, _kv(a.conn), auth, scope, sampling))
        elif sub == "list":
            _table([{**s, "connection": json.dumps(s["connection"])} for s in S.list_sources(store)],
                   ["name", "platform", "status", "connection"])
        elif sub == "test":
            res = S.test_source(store, a.name)
            for step, ok, msg in res["steps"]:
                print(f"{'ok  ' if ok else 'FAIL'} {step}: {msg}")
            return 0 if res["ok"] else 1
        elif sub in ("pause", "resume"):
            S.set_source_status(store, actor, a.name, "paused" if sub == "pause" else "active")
        elif sub == "remove":
            print(f"{S.remove_source(store, actor, a.name, a.purge_history)} assets marked deleted")
    elif c == "run":
        rep = scanner.run_scan(store, actor, a.trigger, a.source, a.dry_run)
        _print(rep)
        return rep["exit_code"]
    elif c == "inventory":
        return inventory_cmd(store, actor, a)
    elif c == "attr":
        if sub == "list":
            _table([{"key": r["key"], "type": r["type"], "levels": r["levels"], "inheritable": r["inheritable"],
                     "built_in": r["built_in"]} for r in store.all("SELECT * FROM attribute_definition WHERE retired=0")],
                   ["key", "type", "levels", "inheritable", "built_in"])
        elif sub == "define":
            A.define_attribute(store, actor, a.key, a.label, a.type, a.level, a.allowed, inheritable=a.inheritable)
        elif sub == "set":
            A.set_manual(store, actor, I.resolve_asset(store, a.asset, a.source)["id"], a.key, a.value, a.note, a.review_by)
        elif sub == "import-csv":
            print(A.import_csv(store, actor, open(a.file, encoding="utf-8").read(), a.source), "values imported")
        elif sub == "show":
            _print(A.all_effective(store, I.resolve_asset(store, a.asset, a.source)["id"]))
    elif c == "lineage":
        return lineage_cmd(store, actor, a)
    elif c == "suggestions":
        if sub == "list":
            _print(POS.list_suggestions(store, a.status))
        else:
            _print(POS.decide_suggestion(store, actor, a.id, sub == "accept"))
    elif c == "findings":
        if sub == "list":
            _table([{**f, "data_ids": ",".join(f["data_ids"])} for f in POS.list_findings(store, a.status, a.severity, a.type, a.data_id)],
                   ["id", "type", "severity", "status", "urn", "data_ids"])
        elif sub == "show":
            _print(POS.finding_detail(store, a.id))
        elif sub == "update":
            POS.update_finding(store, actor, a.id, a.status, a.note, a.assignee, a.exception_days)
        elif sub == "rule":
            POS.add_rule(store, actor, a.key, a.name, json.loads(a.condition), a.severity)
    elif c == "risk":
        _print(POS.risk_by_source(store) if sub == "sources" else POS.asset_risk(store, a.asset))
    elif c == "retention":
        if sub == "policy":
            R.set_policy(store, actor, a.data_class, a.days)
        elif sub == "run":
            _print(R.run_retention(store, actor, dry_run=not a.apply))
        elif sub == "report":
            _print(R.report(store))
        elif sub == "hold-add":
            print(R.place_hold(store, actor, a.scope, a.ref, a.reason))
        elif sub == "hold-release":
            R.release_hold(store, actor, a.hold_id)
        elif sub == "hold-list":
            _table(R.list_holds(store), ["id", "scope_type", "scope_ref", "reason", "placed_at"])
    elif c == "audit":
        if sub == "verify":
            problems = store.verify_audit()
            if problems:
                print("AUDIT CHAIN BROKEN")
                for p in problems:
                    print(" -", p)
                return 1
            print(f"audit chain intact ({store.val('SELECT count(*) FROM audit_entry', default=0)} entries)")
        elif sub == "list":
            rows = G.audit_query(store, actor, who=a.who, action=a.action, target_type=a.target_type,
                                 target_id=a.target_id, data_id=a.data_id, result=a.result, limit=a.limit)
            _table(rows, ["id", "time", "actor_display", "role", "action", "target_type", "target_id", "result"])
        elif sub == "export":
            print(G.audit_export(G.audit_query(store, actor, limit=10 ** 6), a.format))
    return 0


def inventory_cmd(store: Store, actor: Actor, a: argparse.Namespace) -> int:
    sub = a.sub
    if sub == "list":
        rows = I.search(store, data_id=a.data_id, sensitivity=a.sensitivity, platform=a.platform, source=a.source,
                        owner=a.owner, tag=a.tag, kind=a.kind, status=a.status, name=a.name,
                        last_write_older_than_days=a.last_write_older_than, columns=a.column)
        if a.format == "table":
            flat = []
            for r in rows:
                cov = r["coverage"]["status"] if r["coverage"] else "-"
                flat.append({"id": r["id"], "urn": r["urn"], "status": r["status"], "coverage": cov,
                             "data_ids": ",".join(r["data_ids"]), "owner": r["owner"]["value"] or "unknown"})
            _table(flat, ["id", "urn", "status", "coverage", "data_ids", "owner"])
        else:
            print(I.export(rows, a.format, a.column))
    elif sub == "show":
        _print(I.show_asset(store, I.resolve_asset(store, a.asset, a.source)["id"]))
    elif sub == "set":
        I.set_overlay(store, actor, I.resolve_asset(store, a.asset, a.source)["id"], a.key, a.value, a.note)
    elif sub == "release":
        I.release_overlay(store, actor, I.resolve_asset(store, a.asset, a.source)["id"], a.key)
    elif sub == "add-manual":
        print(I.add_manual_asset(store, actor, a.source, a.path, description=a.description))
    elif sub == "override":
        I.set_detection_override(store, actor, I.resolve_asset(store, a.asset, a.source)["id"], a.data_id, a.action, a.reason)
    elif sub == "unlinked":
        _table(I.unlinked_assets(store, a.source), ["id", "urn"])
    return 0


def lineage_cmd(store: Store, actor: Actor, a: argparse.Namespace) -> int:
    sub = a.sub
    if sub == "links":
        states = ("active", "confirmed", "rejected", "stale") if a.all_states else ("active", "confirmed")
        _table(L.list_links(store, a.asset, states), ["id", "source_urn", "target_urn", "relation_type", "origin", "state", "confidence", "version"])
    elif sub in ("upstream", "downstream"):
        _table(L.traverse(store, I.resolve_asset(store, a.asset, a.source)["id"], sub, a.depth), ["depth", "urn", "kind", "status"])
    elif sub == "add":
        print(L.add_manual_link(store, actor, a.source_asset, a.target_asset, a.relation, a.comment, a.source))
    elif sub == "confirm":
        L.confirm_link(store, actor, a.link_id)
    elif sub == "reject":
        L.reject_link(store, actor, a.link_id, a.reason)
    elif sub == "edit":
        print("version", L.edit_link(store, actor, a.link_id, a.base_version, a.comment, a.relation))
    elif sub == "impact":
        _print(L.impact(store, a.asset))
    elif sub == "indicators":
        _print(L.propagated_indicators(store, a.asset))
    elif sub == "export":
        print(L.export_lineage(store, a.format, a.source))
    elif sub == "candidates":
        _print(L.verification_candidates(store))
    elif sub == "decide":
        L.decide_inherited(store, actor, a.asset, a.data_id, a.decision)
    return 0


if __name__ == "__main__":
    sys.exit(main())
