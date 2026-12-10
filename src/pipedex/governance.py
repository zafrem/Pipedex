"""Users, roles, pseudonymization and audit queries (§3.12, §3.13)."""
from __future__ import annotations

import csv
import io
import json
from typing import Any

from .errors import Forbidden, NotFound, ValidationError
from .store import ROLE_RANK, Actor, Store
from .util import jload, sha256


def add_user(store: Store, actor: Actor, login: str, role: str = "user",
             display_name: str | None = None, email: str | None = None) -> int:
    if role not in ROLE_RANK:
        raise ValidationError(f"unknown role {role!r}")
    store.authorize(actor, "user.add", ("user", login))
    # A Manager may add users/reviewers but not managers or admins; only an Admin may add any role.
    if actor.role not in ("system", "admin") and ROLE_RANK[role] >= ROLE_RANK[actor.role]:
        store.audit_denied(actor, "user.add", ("user", login), reason=f"cannot create role {role}")
        raise Forbidden(f"role {actor.role!r} may not create a {role!r} account")
    with store.tx():
        if store.one("SELECT 1 FROM user WHERE login=?", (login,)):
            raise ValidationError(f"user {login!r} already exists")
        cur = store.q("INSERT INTO user(login,display_name,email,role,status,created_at) VALUES(?,?,?,?, 'active',?)",
                      (login, display_name or login, email, role, store.now()))
        store.audit(actor, "user.create", "user", cur.lastrowid, after={"login": login, "role": role})
        return cur.lastrowid


def _active_admins(store: Store) -> int:
    return store.val("SELECT count(*) FROM user WHERE role='admin' AND status='active'", default=0)


def set_role(store: Store, actor: Actor, login: str, role: str) -> None:
    store.authorize(actor, "user.admin", ("user", login))
    if role not in ROLE_RANK:
        raise ValidationError(f"unknown role {role!r}")
    with store.tx():
        u = store.one("SELECT * FROM user WHERE login=?", (login,))
        if u is None:
            raise NotFound(login)
        if u["role"] == "admin" and role != "admin" and u["status"] == "active" and _active_admins(store) <= 1:
            raise Forbidden("the last Admin cannot be demoted")
        store.q("UPDATE user SET role=? WHERE id=?", (role, u["id"]))
        store.audit(actor, "user.role_change", "user", u["id"], before={"role": u["role"]}, after={"role": role})


def deactivate_user(store: Store, actor: Actor, login: str) -> None:
    store.authorize(actor, "user.admin", ("user", login))
    with store.tx():
        u = store.one("SELECT * FROM user WHERE login=?", (login,))
        if u is None:
            raise NotFound(login)
        if u["role"] == "admin" and u["status"] == "active" and _active_admins(store) <= 1:
            raise Forbidden("the last Admin cannot be deactivated")
        store.q("UPDATE user SET status='deactivated' WHERE id=?", (u["id"],))
        store.audit(actor, "user.deactivate", "user", u["id"])


def pseudonymize_user(store: Store, actor: Actor, login: str, reason: str) -> str:
    """Erasure request (FR-DEL-09): remove name/email; audit keeps only the user id, so the chain
    still verifies and history stays attributable to a stable pseudonym."""
    store.authorize(actor, "user.admin", ("user", login))
    if not reason:
        raise ValidationError("a reason is required")
    with store.tx():
        u = store.one("SELECT * FROM user WHERE login=?", (login,))
        if u is None:
            raise NotFound(login)
        if u["role"] == "admin" and u["status"] == "active" and _active_admins(store) <= 1:
            raise Forbidden("the last Admin cannot be pseudonymized")
        pseudo = "pseudonym-" + sha256("user", str(u["id"]))[:10]
        store.q("UPDATE user SET login=?,display_name=?,email=NULL,status='pseudonymized' WHERE id=?",
                (pseudo, pseudo, u["id"]))
        store.audit(actor, "user.pseudonymize", "user", u["id"], reason=reason)
        return pseudo


def list_users(store: Store) -> list[dict]:
    return [dict(r) for r in store.all("SELECT id,login,display_name,email,role,status FROM user ORDER BY id")]


def display_name(store: Store, principal: str) -> str:
    if principal.startswith("user:"):
        r = store.one("SELECT display_name FROM user WHERE id=?", (int(principal[5:]),))
        return r["display_name"] if r else principal
    return principal


def audit_query(store: Store, actor: Actor, *, since: str | None = None, until: str | None = None,
                who: str | None = None, action: str | None = None, target_type: str | None = None,
                target_id: str | None = None, data_id: str | None = None, result: str | None = None,
                limit: int = 200) -> list[dict]:
    store.authorize(actor, "audit.read")
    clauses, params = [], []
    for col, v in (("actor", who), ("action", action), ("target_type", target_type),
                   ("target_id", target_id), ("data_id", data_id), ("result", result)):
        if v is not None:
            clauses.append(f"{col}=?")
            params.append(v)
    if since:
        clauses.append("time>=?")
        params.append(since)
    if until:
        clauses.append("time<=?")
        params.append(until)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    rows = [dict(r) for r in store.all(f"SELECT * FROM audit_entry {where} ORDER BY id DESC LIMIT ?",
                                       params + [limit])]
    with store.tx():  # reading the audit log is itself audited (FR-AUD-09)
        store.audit(actor, "audit.read", "audit", None, after={"rows": len(rows)})
    for r in rows:
        r["actor_display"] = display_name(store, r["actor"])
    return rows


def audit_export(rows: list[dict], fmt: str = "json") -> str:
    if fmt == "json":
        return json.dumps(rows, indent=2, ensure_ascii=False)
    buf = io.StringIO()
    if rows:
        w = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    return buf.getvalue()
