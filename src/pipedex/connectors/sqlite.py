"""SQLite connector: opened read-only, every statement passes the SQLGuard, content reads are
bounded random samples by rowid (no table scans, no locks beyond a read snapshot)."""
from __future__ import annotations

import os
import random
import re
import sqlite3
from urllib.parse import quote

from ..errors import ConfigError
from ..sqlparse import parse_view
from .base import (Collected, Connector, FieldInfo, Node, NotCollected, Relation, SampleResult, seg)
from .guard import SQLGuard


def qi(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


class SqliteConnector(Connector):
    platform = "sqlite"
    needs_secret = False
    profile = {"regex_dialect": "none", "pushdown": False, "scan_layers": ["metadata", "content"],
               "sampling_methods": ["rowid_random", "limit_head"], "value_types": ["text", "integer", "real", "blob"],
               "nested_paths": False, "attributes_collectable": ["row_count", "column_count", "size_bytes", "last_write"],
               "auth_mechanisms": {"id_pw": "unavailable for this platform", "vault": "unavailable for this platform",
                                   "iam": "unavailable for this platform"}}

    def __init__(self, params, secret=None, policy=None):
        super().__init__(params, secret, policy)
        if "path" not in params:
            raise ConfigError("sqlite source needs connection parameter 'path'")
        self.path = os.path.abspath(params["path"])
        self.container = seg(params.get("container") or "main")
        self._conn: sqlite3.Connection | None = None
        self._views: dict[str, str] = {}
        self._tables: dict[str, dict] = {}

    # ----------------------------------------------------------------- plumbing
    def _open(self) -> sqlite3.Connection:
        if self._conn is None:
            uri = "file:" + quote(self.path) + "?mode=ro"
            self._conn = sqlite3.connect(uri, uri=True, timeout=5)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA query_only=ON")  # defence in depth; the guard is the real control
        return self._conn

    def _exec(self, sql: str, params=(), kind: str = "metadata"):
        SQLGuard.check(sql, kind)
        self.log.append((kind, sql))
        return self._open().execute(sql, params)

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    # --------------------------------------------------------------------- test
    def test(self) -> dict:
        steps = []
        if not os.path.exists(self.path):
            return {"ok": False, "steps": [("reachable", False, f"file not found: {self.path}")]}
        steps.append(("reachable", True, "file exists"))
        try:
            self._exec("SELECT 1").fetchone()
            steps.append(("authenticated", True, "opened read-only (no credentials for this platform)"))
        except Exception as e:  # noqa: BLE001
            steps.append(("authenticated", False, str(e)))
            return {"ok": False, "steps": steps}
        warn = []
        if os.access(self.path, os.W_OK):
            warn.append("the OS identity running Pipedex has write permission on this file; "
                        "use a read-only identity (Pipedex itself only issues reads)")
        steps.append(("privileges", True, "read access confirmed" + (f"; WARNING: {warn[0]}" if warn else "")))
        return {"ok": True, "steps": steps, "warnings": warn}

    # ----------------------------------------------------------------- discover
    def _load_catalog(self) -> None:
        if self._tables:
            return
        for r in self._exec("SELECT type,name,rootpage,sql FROM sqlite_master WHERE type IN ('table','view') "
                            "AND name NOT LIKE 'sqlite_%' ORDER BY name"):
            self._tables[r["name"]] = {"type": r["type"], "rootpage": r["rootpage"], "sql": r["sql"]}
            if r["type"] == "view":
                self._views[r["name"]] = r["sql"]

    def discover(self) -> list[Node]:
        self._load_catalog()
        nodes = [Node("container", self.container, self.container, "database",
                      {"file": os.path.basename(self.path)})]
        for name, t in self._tables.items():
            nodes.append(Node("object", name, f"{self.container}/{seg(name)}", t["type"],
                              {"rootpage": t["rootpage"]} if t["type"] == "table" else {}))
        return nodes

    def _table_name(self, object_path: str) -> str:
        return object_path.split("/", 1)[1].replace("%2F", "/")

    def describe(self, object_path: str) -> list[FieldInfo]:
        t = self._table_name(object_path)
        out = []
        for r in self._exec(f"PRAGMA table_xinfo({qi(t)})"):
            typ = re.sub(r"\(.*\)", "", (r["type"] or "")).strip().lower()
            out.append(FieldInfo(r["name"], typ, not r["notnull"], attrs={"pk": bool(r["pk"])}))
        return out

    # ------------------------------------------------------------------- sample
    def sample(self, object_path, fields, n, seed, max_rows, max_bytes=None) -> SampleResult:
        t = self._table_name(object_path)
        self._load_catalog()
        cols = ", ".join(qi(f) for f in fields)
        rng = random.Random(seed)
        cap = max(1, min(max_rows, 100000))
        n = min(n, cap)
        res = SampleResult([], "rowid_random", seed=seed)
        info = self._tables.get(t)
        rows_by_id: dict[int, tuple] = {}
        if info and info["type"] == "table":
            try:
                lo, hi = self._exec(f"SELECT min(rowid), max(rowid) FROM {qi(t)}").fetchone()
                res.queries += 1
            except sqlite3.OperationalError:
                lo = hi = None                                   # WITHOUT ROWID table
            if lo is not None and hi is not None:
                span = hi - lo + 1
                tried: set[int] = set()
                for _ in range(4):                               # bounded refill rounds
                    if len(rows_by_id) >= n or res.rows_read >= cap:
                        break
                    want = min(span - len(tried), (n - len(rows_by_id)) * 2, cap - res.rows_read)
                    if want <= 0:
                        break
                    if span <= want * 4:
                        cand = [i for i in range(lo, hi + 1) if i not in tried]
                        rng.shuffle(cand)
                        cand = cand[:want]
                    else:
                        cand = set()
                        while len(cand) < want:
                            x = rng.randint(lo, hi)
                            if x not in tried:
                                cand.add(x)
                        cand = list(cand)
                    tried.update(cand)
                    for i in range(0, len(cand), 500):
                        chunk = cand[i:i + 500]
                        q = (f"SELECT rowid, {cols} FROM {qi(t)} WHERE rowid IN ({','.join('?' * len(chunk))}) "
                             f"LIMIT {len(chunk)}")
                        for r in self._exec(q, chunk, "content"):
                            rows_by_id[r[0]] = tuple(r[1:])
                        res.queries += 1
                        res.rows_read += len(chunk)
                    if len(tried) >= span:
                        break
                ids = list(rows_by_id)
                rng.shuffle(ids)
                for i in ids[:n]:
                    res.rows.append(dict(zip(fields, rows_by_id[i])))
                return res
        # views / WITHOUT ROWID: bounded head sample, stated honestly in the method
        res.method = "limit_head"
        for r in self._exec(f"SELECT {cols} FROM {qi(t)} LIMIT {n}", (), "content"):
            res.rows.append(dict(zip(fields, tuple(r))))
        res.queries += 1
        res.rows_read = len(res.rows)
        return res

    # --------------------------------------------------------------- attributes
    def collect_attributes(self, path: str, kind: str):
        out: dict = {}
        if kind == "container":
            st = os.stat(self.path)
            out["size_bytes"] = Collected(st.st_size, "exact", "file size")
            out["last_write"] = Collected(
                __import__("datetime").datetime.fromtimestamp(st.st_mtime, __import__("datetime").timezone.utc)
                .strftime("%Y-%m-%dT%H:%M:%SZ"), "approximate", "file mtime (any write to the database)")
            out["encryption_at_rest"] = NotCollected("SQLite does not expose encryption state")
            out["retention"] = NotCollected("SQLite has no retention mechanism to read")
            return out
        t = self._table_name(path)
        self._load_catalog()
        info = self._tables.get(t)
        if info and info["type"] == "table":
            try:
                mx = self._exec(f"SELECT max(rowid) FROM {qi(t)}").fetchone()[0]
                out["row_count"] = Collected(int(mx or 0), "estimated", "max(rowid); upper bound if rows were deleted")
            except sqlite3.OperationalError:
                out["row_count"] = NotCollected("WITHOUT ROWID table: no cheap estimate")
        else:
            out["row_count"] = NotCollected("view: counting would execute the query")
        out["column_count"] = Collected(len(self.describe(path)), "exact", "table_xinfo")
        return out

    # ---------------------------------------------------------------- relations
    def extract_relations(self, object_paths: set[str], infer: bool = False) -> list[Relation]:
        self._load_catalog()
        rels: list[Relation] = []
        path = lambda n: f"{self.container}/{seg(n)}"  # noqa: E731
        cols_cache: dict[str, list[str]] = {}

        def cols_of(t: str) -> list[str]:
            if t not in cols_cache:
                cols_cache[t] = [f.name for f in self.describe(path(t))] if t in self._tables else []
            return cols_cache[t]

        declared: set[tuple[str, str]] = set()
        for name, info in self._tables.items():
            if info["type"] != "table":
                continue
            fks: dict[int, dict] = {}
            for r in self._exec(f"PRAGMA foreign_key_list({qi(name)})"):
                fk = fks.setdefault(r["id"], {"table": r["table"], "pairs": []})
                to = r["to"]
                if to is None:   # references the parent's primary key
                    pk = [f.name for f in self.describe(path(r["table"])) if f.attrs.get("pk")]
                    to = pk[r["seq"]] if r["seq"] < len(pk) else None
                fk["pairs"].append((r["from"], to))
            for fk in fks.values():
                if fk["table"] not in self._tables:
                    continue
                declared.add((fk["table"], name))
                rels.append(Relation(path(fk["table"]), path(name), "foreign_key", "declared", 1.0,
                                     "constraint", f"FOREIGN KEY {name}({','.join(p[0] for p in fk['pairs'])})"
                                     f" REFERENCES {fk['table']}",
                                     "", [(to, frm, None) for frm, to in fk["pairs"] if to]))
        for vname, sql in self._views.items():
            pv = parse_view(sql or "", cols_of)
            if pv is None:
                continue
            by_src: dict[str, list] = {}
            for st, sc, tc, tr in pv.mappings:
                by_src.setdefault(st, []).append((sc, tc, tr))
            for tname in pv.tables:
                if tname not in self._tables or tname == vname:
                    continue
                rels.append(Relation(path(tname), path(vname), "derived_from", "parsed", 0.95, "view_sql",
                                     f"view {vname}", (sql or "")[:500], by_src.get(tname, [])))
        if infer:
            for name in self._tables:
                for c in cols_of(name):
                    m = re.fullmatch(r"(.+?)_id", c, re.I)
                    if not m:
                        continue
                    for cand in (m.group(1), m.group(1) + "s", m.group(1) + "es"):
                        if cand in self._tables and cand != name and (cand, name) not in declared \
                                and "id" in (x.lower() for x in cols_of(cand)):
                            rels.append(Relation(path(cand), path(name), "name_similarity", "inferred", 0.4,
                                                 "name_similarity", f"{name}.{c} ~ {cand}.id",
                                                 "", [("id", c, None)]))
                            break
        return rels
