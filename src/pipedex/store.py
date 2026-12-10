"""Metadata store: connection, migrations, transactions, RBAC, audit chain, overlay model."""
from __future__ import annotations

import json
import os
import re
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Iterator

from .errors import AuditError, ConfigError, Forbidden, NotFound, ValidationError
from .schema import MIGRATIONS
from .util import iso, jdump, jload, scrub, sha256, utcnow

ROLE_RANK = {"user": 1, "reviewer": 2, "manager": 3, "admin": 4}

# Minimum role per action (FR-ROL, §3.12.1). Anything not listed needs 'admin'.
PERMISSIONS = {
    "definition.write": "reviewer",
    "definition.approve": "reviewer",
    "definition.restore": "manager",
    "definition.purge": "admin",
    "rule.write": "reviewer",
    "rule.approve": "reviewer",
    "source.write": "admin",
    "user.add": "manager",
    "user.admin": "admin",
    "asset.edit": "reviewer",
    "link.edit": "reviewer",
    "attribute.define": "admin",
    "attribute.set": "reviewer",
    "suggestion.decide": "reviewer",
    "finding.update": "reviewer",
    "posture.rule": "manager",
    "retention.admin": "admin",
    "audit.read": "manager",
    "run.start": "manager",
    "db.admin": "admin",
}


@dataclass(frozen=True)
class Actor:
    principal: str          # 'user:3' or 'system:scheduler'
    role: str               # user/reviewer/manager/admin/system
    origin: str = "cli"
    login: str | None = None
    user_id: int | None = None
    kind: str = "manual"    # manual | auto

    @staticmethod
    def system(name: str = "scheduler") -> "Actor":
        return Actor(f"system:{name}", "system", origin="system", kind="auto")


def parse_url(url: str) -> str:
    """Return a filesystem path (or ':memory:') for a sqlite URL."""
    if url == ":memory:" or url == "sqlite://" or url == "sqlite:///:memory:":
        return ":memory:"
    if url.startswith(("postgresql://", "postgres://")):
        raise ConfigError("PostgreSQL backend is not implemented in this build; use sqlite:///path "
                          "(see README 'Status')")
    if url.startswith("sqlite:///"):
        return url[len("sqlite:///"):] if not url.startswith("sqlite:////") else url[len("sqlite://"):]
    if "://" in url:
        raise ConfigError(f"unsupported database URL scheme: {url.split('://')[0]}")
    return url


class Store:
    def __init__(self, url: str, clock: Callable[[], datetime] | None = None, origin: str = "cli"):
        self.url = url
        self.path = parse_url(url)
        self.clock = clock or utcnow
        self.origin = origin
        self.conn = sqlite3.connect(self.path, isolation_level=None, timeout=30)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys=ON")
        if self.path != ":memory:":
            self.conn.execute("PRAGMA journal_mode=WAL")  # FR-DB-06
        self._depth = 0
        self.fail_audit = False  # test hook: force audit write failure (AC 18)

    # ------------------------------------------------------------------ basics
    def now(self) -> str:
        return iso(self.clock())

    def close(self) -> None:
        self.conn.close()

    def q(self, sql: str, params: tuple | list = ()) -> sqlite3.Cursor:
        return self.conn.execute(sql, params)

    def one(self, sql: str, params: tuple | list = ()) -> sqlite3.Row | None:
        return self.conn.execute(sql, params).fetchone()

    def all(self, sql: str, params: tuple | list = ()) -> list[sqlite3.Row]:
        return self.conn.execute(sql, params).fetchall()

    def val(self, sql: str, params: tuple | list = (), default: Any = None) -> Any:
        r = self.one(sql, params)
        return default if r is None or r[0] is None else r[0]

    @contextmanager
    def tx(self) -> Iterator[None]:
        """Re-entrant write transaction. Audited changes and their audit entry share one (FR-AUD-07)."""
        if self._depth:
            self._depth += 1
            try:
                yield
            finally:
                self._depth -= 1
            return
        self.conn.execute("BEGIN IMMEDIATE")
        self._depth = 1
        try:
            yield
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise
        else:
            self.conn.execute("COMMIT")
        finally:
            self._depth = 0

    # -------------------------------------------------------------- migrations
    def schema_version(self) -> int:
        self.conn.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")
        return int(self.val("SELECT value FROM meta WHERE key='schema_version'", default=0))

    def migrate(self) -> list[int]:
        """Apply pending migrations; safe to repeat (FR-DB-04)."""
        applied = []
        current = self.schema_version()
        for version, sql in MIGRATIONS:
            if version <= current:
                continue
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                for stmt in _split_sql(sql):
                    self.conn.execute(stmt)
                self.conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('schema_version',?)",
                                  (str(version),))
                self.conn.execute("COMMIT")
            except BaseException:
                self.conn.execute("ROLLBACK")
                raise
            applied.append(version)
        return applied

    def bootstrap(self) -> None:
        """Migrate and create the first admin if the store is empty."""
        self.migrate()
        from . import attributes, posture
        with self.tx():
            attributes.ensure_builtin(self)
            posture.ensure_default_rules(self)
        if self.val("SELECT count(*) FROM user", default=0) == 0:
            with self.tx():
                self.q("INSERT INTO user(login,display_name,role,status,created_at) VALUES('admin','Administrator','admin','active',?)",
                       (self.now(),))
                self.audit(Actor.system("bootstrap"), "user.create", "user", "admin",
                           after={"login": "admin", "role": "admin"}, reason="initial bootstrap")

    # ------------------------------------------------------------------- actors
    def actor(self, login: str, origin: str | None = None) -> Actor:
        r = self.one("SELECT * FROM user WHERE login=?", (login,))
        if r is None:
            raise NotFound(f"unknown user {login!r}")
        if r["status"] != "active":
            raise Forbidden(f"user {login!r} is {r['status']}")
        return Actor(f"user:{r['id']}", r["role"], origin or self.origin, r["login"], r["id"])

    def authorize(self, actor: Actor, action: str, target: tuple[str, str] | None = None) -> None:
        if actor.role == "system":
            return
        needed = PERMISSIONS.get(action, "admin")
        if ROLE_RANK[actor.role] >= ROLE_RANK[needed]:
            return
        self.audit_denied(actor, action, target)
        raise Forbidden(f"role {actor.role!r} may not perform {action} (needs {needed})")

    def audit_denied(self, actor: Actor, action: str, target: tuple[str, str] | None = None,
                     reason: str | None = None) -> None:
        was_in_tx = self._depth > 0
        # Denials must persist even though the caller's change fails: write outside the caller tx
        if was_in_tx:
            raise Forbidden(f"{action} denied")  # callers authorize before opening a tx
        with self.tx():
            self.audit(actor, action, target[0] if target else None, target[1] if target else None,
                       result="denied", reason=reason, kind="security")

    # -------------------------------------------------------------------- audit
    def audit(self, actor: Actor, action: str, target_type: str | None = None,
              target_id: Any = None, before: Any = None, after: Any = None,
              reason: str | None = None, data_id: str | None = None, result: str = "ok",
              correlation_id: str | None = None, kind: str | None = None) -> int:
        if self._depth == 0:
            raise AuditError("audit entries must be written inside the transaction of the change")
        if self.fail_audit:
            raise AuditError("audit write failed (forced)")
        prev = self.val("SELECT hash FROM audit_entry ORDER BY id DESC LIMIT 1", default="0" * 64)
        fields = {
            "time": self.now(), "actor": actor.principal, "role": actor.role, "origin": actor.origin,
            "kind": kind or actor.kind, "action": action, "target_type": target_type,
            "target_id": None if target_id is None else str(target_id), "data_id": data_id,
            "before": None if before is None else jdump(scrub(before)),
            "after": None if after is None else jdump(scrub(after)),
            "reason": reason, "correlation_id": correlation_id, "result": result,
        }
        digest = sha256(prev, jdump(fields))
        cur = self.q(
            "INSERT INTO audit_entry(time,actor,role,origin,kind,action,target_type,target_id,data_id,"
            "before,after,reason,correlation_id,result,prev_hash,hash) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (fields["time"], fields["actor"], fields["role"], fields["origin"], fields["kind"],
             fields["action"], fields["target_type"], fields["target_id"], fields["data_id"],
             fields["before"], fields["after"], fields["reason"], fields["correlation_id"],
             fields["result"], prev, digest))
        return cur.lastrowid

    def verify_audit(self) -> list[str]:
        """Recompute the hash chain. Returns a list of problems (empty = intact)."""
        problems: list[str] = []
        prev = "0" * 64
        expected_id = None
        for r in self.conn.execute("SELECT * FROM audit_entry ORDER BY id"):
            if expected_id is not None and r["id"] != expected_id:
                problems.append(f"entry id gap before {r['id']} (entries removed?)")
            expected_id = r["id"] + 1
            fields = {k: r[k] for k in ("time", "actor", "role", "origin", "kind", "action", "target_type",
                                         "target_id", "data_id", "before", "after", "reason",
                                         "correlation_id", "result")}
            if r["prev_hash"] != prev:
                problems.append(f"entry {r['id']}: chain broken (prev_hash mismatch)")
            if sha256(r["prev_hash"], jdump(fields)) != r["hash"]:
                problems.append(f"entry {r['id']}: content does not match its hash (modified)")
            prev = r["hash"]
        return problems

    # ---------------------------------------------------------------- overlay
    # DM-1 / §5.4: auto and manual layers per field; automation writes only auto_*.
    def ov_row(self, etype: str, eid: int, key: str) -> sqlite3.Row | None:
        return self.one("SELECT * FROM overlay WHERE entity_type=? AND entity_id=? AND key=?",
                        (etype, eid, key))

    def ov_set_auto(self, etype: str, eid: int, key: str, value: Any, run_id: int | None = None,
                    meta: dict | None = None) -> None:
        enc = None if value is None else jdump(value)
        row = self.ov_row(etype, eid, key)
        if row is None:
            self.q("INSERT INTO overlay(entity_type,entity_id,key,auto_value,auto_meta,auto_at,auto_run) "
                   "VALUES(?,?,?,?,?,?,?)", (etype, eid, key, enc, jdump(meta or {}), self.now(), run_id))
            return
        self.q("UPDATE overlay SET auto_value=?,auto_meta=?,auto_at=?,auto_run=? "
               "WHERE entity_type=? AND entity_id=? AND key=?",
               (enc, jdump(meta or {}), self.now(), run_id, etype, eid, key))
        if row["manual_set"] and value is not None and enc != row["manual_value"]:
            self.add_suggestion("attribute_drift", etype, f"{eid}:{key}",
                                {"key": key, "collected": value, "manual": jload(row["manual_value"])},
                                {"manual_actor": row["manual_actor"], "run_id": run_id}, run_id)

    def ov_set_manual(self, actor: Actor, etype: str, eid: int, key: str, value: Any,
                      note: str | None = None, review_by: str | None = None,
                      reason: str | None = None) -> None:
        with self.tx():
            row = self.ov_row(etype, eid, key)
            before = None
            if row is not None and row["manual_set"]:
                before = jload(row["manual_value"])
            enc = jdump(value)
            if row is None:
                self.q("INSERT INTO overlay(entity_type,entity_id,key,manual_value,manual_set,manual_actor,"
                       "manual_at,manual_note,review_by) VALUES(?,?,?,?,1,?,?,?,?)",
                       (etype, eid, key, enc, actor.principal, self.now(), note, review_by))
            else:
                self.q("UPDATE overlay SET manual_value=?,manual_set=1,manual_actor=?,manual_at=?,manual_note=?,"
                       "review_by=? WHERE entity_type=? AND entity_id=? AND key=?",
                       (enc, actor.principal, self.now(), note, review_by, etype, eid, key))
            self.audit(actor, f"{etype}.set_manual", etype, f"{eid}:{key}", before=before, after=value,
                       reason=reason or note)

    def ov_release(self, actor: Actor, etype: str, eid: int, key: str) -> None:
        with self.tx():
            row = self.ov_row(etype, eid, key)
            if row is None or not row["manual_set"]:
                raise NotFound(f"no manual value for {key}")
            self.q("UPDATE overlay SET manual_value=NULL,manual_set=0,manual_actor=NULL,manual_at=NULL,"
                   "manual_note=NULL,review_by=NULL WHERE entity_type=? AND entity_id=? AND key=?",
                   (etype, eid, key))
            self.audit(actor, f"{etype}.release_manual", etype, f"{eid}:{key}",
                       before=jload(row["manual_value"]))

    def ov_effective(self, etype: str, eid: int, key: str,
                     inherited: Callable[[], dict | None] | None = None) -> dict:
        """manual ?? collected(auto) ?? inherited ?? unknown (FR-MET-09). Always names the origin."""
        row = self.ov_row(etype, eid, key)
        if row is not None and row["manual_set"]:
            stale = bool(row["review_by"] and row["review_by"] < self.now())
            return {"value": jload(row["manual_value"]), "origin": "manual", "stale": stale,
                    "actor": row["manual_actor"], "note": row["manual_note"], "as_of": row["manual_at"]}
        if row is not None and row["auto_value"] is not None:
            meta = jload(row["auto_meta"], {})
            return {"value": jload(row["auto_value"]), "origin": "collected", "stale": False,
                    "as_of": row["auto_at"], "confidence": meta.get("confidence"), "method": meta.get("method")}
        if inherited is not None:
            inh = inherited()
            if inh is not None:
                return inh
        reason = None
        if row is not None:
            reason = jload(row["auto_meta"], {}).get("not_collected")
        return {"value": None, "origin": "unknown", "stale": False,
                "reason": reason and f"not collected ({reason})"}

    # -------------------------------------------------------------- suggestions
    def add_suggestion(self, kind: str, target_type: str, target_id: str, proposed: Any,
                       evidence: Any = None, run_id: int | None = None) -> int | None:
        fp = sha256(kind, target_type or "", str(target_id), jdump(proposed))
        existing = self.one("SELECT id,status FROM suggestion WHERE fingerprint=?", (fp,))
        if existing is not None:
            return None  # open already, or decided before (rejected ones are remembered)
        cur = self.q("INSERT INTO suggestion(fingerprint,kind,target_type,target_id,proposed_value,evidence,"
                     "run_id,status,created_at) VALUES(?,?,?,?,?,?,?,'open',?)",
                     (fp, kind, target_type, str(target_id), jdump(proposed), jdump(evidence or {}), run_id,
                      self.now()))
        return cur.lastrowid


def _split_sql(script: str) -> list[str]:
    """Split a migration script on ';' outside CREATE TRIGGER ... END blocks."""
    stmts, buf, in_trigger = [], [], False
    for line in script.splitlines():
        s = line.strip()
        if not s or s.startswith("--"):
            continue
        buf.append(line)
        if re.match(r"CREATE TRIGGER", s, re.I):
            in_trigger = True
        if in_trigger:
            if re.search(r"\bEND;\s*$", s, re.I):
                stmts.append("\n".join(buf))
                buf, in_trigger = [], False
        elif s.endswith(";"):
            stmts.append("\n".join(buf))
            buf = []
    if buf:
        stmts.append("\n".join(buf))
    return stmts
