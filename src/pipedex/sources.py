"""Source registration, authentication references and test-connection (§3.3, §3.3.1)."""
from __future__ import annotations

import os
import re

from .connectors import make, registry
from .errors import AuthError, ConfigError, NotFound, ValidationError
from .store import Actor, Store
from .util import jdump, jload, register_secret

DEFAULT_POLICY = {
    "sample_size": 500,          # rows sampled per object
    "max_rows_read": 5000,       # hard cap on rows touched per object (no full-scan mode exists)
    "max_bytes_read": 4 * 1024 * 1024,
    "min_hit_ratio": 0.01,
    "min_hits": 2,
    "confidence": 0.95,
}
DEFAULT_BUDGET = {"max_seconds": 600, "max_objects": 100000, "latency_factor_pause": 2.0}
SECRET_KEYS = re.compile(r"(pass(word)?|secret|token|credential|api[_-]?key)", re.I)
AUTH_METHODS = ("none", "id_pw", "vault", "iam")


def resolve_secret(auth: dict) -> str | None:
    """Resolve a credential *reference* at scan time. Secrets are never stored (FR-SRC-02).
    Supported references: env:NAME, file:/path. Vault and IAM need a connector/runtime that
    supports them and are reported as 'auth failed' where unavailable."""
    method = auth.get("method", "none")
    if method == "none":
        return None
    ref = auth.get("ref", "")
    if method == "id_pw":
        if ref.startswith("env:"):
            v = os.environ.get(ref[4:])
            if v is None:
                raise AuthError(f"environment variable {ref[4:]} is not set")
        elif ref.startswith("file:"):
            try:
                with open(ref[5:], "r", encoding="utf-8") as fh:
                    v = fh.read().strip()
            except OSError as e:
                raise AuthError(f"cannot read secret file: {e.strerror}")
        else:
            raise AuthError("id_pw credentials must be given as env:NAME or file:PATH references")
        register_secret(v)
        return v
    raise AuthError(f"authentication method {method!r} is not available in this build")


def register_source(store: Store, actor: Actor, name: str, platform: str, connection: dict,
                    auth: dict | None = None, scope: dict | None = None, sampling: dict | None = None,
                    budget: dict | None = None, schedule: str | None = None) -> int:
    store.authorize(actor, "source.write", ("source", name))
    if platform not in registry():
        raise ValidationError(f"unknown platform {platform!r}; available: {sorted(registry())}")
    bad = [k for k in connection if SECRET_KEYS.search(k)]
    if bad:
        raise ValidationError(f"connection parameters must not contain secrets ({bad}); use an auth reference")
    auth = auth or {"method": "none"}
    if auth.get("method", "none") not in AUTH_METHODS:
        raise ValidationError(f"auth method must be one of {AUTH_METHODS}")
    unknown = set(sampling or {}) - set(DEFAULT_POLICY)
    if unknown:
        raise ValidationError(f"unknown sampling policy keys {sorted(unknown)}; "
                              "there is no setting that enables a full scan")
    pol = {**DEFAULT_POLICY, **(sampling or {})}
    if pol["max_rows_read"] < 1 or pol["sample_size"] < 1:
        raise ValidationError("sample_size and max_rows_read must be positive")
    with store.tx():
        if store.one("SELECT 1 FROM source WHERE name=?", (name,)):
            raise ValidationError(f"source {name!r} already exists")
        cur = store.q("INSERT INTO source(name,platform,connection,scope_rules,sampling_policy,load_budget,schedule,"
                      "auth,status,created_at) VALUES(?,?,?,?,?,?,?,?,'active',?)",
                      (name, platform, jdump(connection), jdump(scope or {}), jdump(sampling or {}),
                       jdump(budget or {}), schedule, jdump(auth), store.now()))
        store.audit(actor, "source.register", "source", cur.lastrowid,
                    after={"name": name, "platform": platform, "connection": connection, "auth": auth})
        return cur.lastrowid


def get_source(store: Store, name: str):
    r = store.one("SELECT * FROM source WHERE name=?", (name,))
    if r is None:
        raise NotFound(f"source {name!r}")
    return r


def source_policy(row) -> dict:
    return {**DEFAULT_POLICY, **jload(row["sampling_policy"], {})}


def source_budget(row) -> dict:
    return {**DEFAULT_BUDGET, **jload(row["load_budget"], {})}


def build_connector(row):
    auth = jload(row["auth"], {"method": "none"})
    secret = resolve_secret(auth)
    return make(row["platform"], jload(row["connection"], {}), secret, source_policy(row))


def test_source(store: Store, name: str) -> dict:
    """Reachability, authentication, privilege adequacy — identifies the failing step (FR-SRC-03, AC 21)."""
    row = get_source(store, name)
    try:
        conn = build_connector(row)
    except AuthError as e:
        return {"ok": False, "steps": [("authenticated", False, str(e))]}
    try:
        return conn.test()
    finally:
        conn.close()


def list_sources(store: Store) -> list[dict]:
    return [{"id": r["id"], "name": r["name"], "platform": r["platform"], "status": r["status"],
             "connection": jload(r["connection"], {}), "auth": jload(r["auth"], {}),
             "last_result": jload(r["last_result"])} for r in store.all("SELECT * FROM source ORDER BY name")]


def set_source_status(store: Store, actor: Actor, name: str, status: str) -> None:
    store.authorize(actor, "source.write", ("source", name))
    with store.tx():
        r = get_source(store, name)
        store.q("UPDATE source SET status=?,version=version+1 WHERE id=?", (status, r["id"]))
        store.audit(actor, "source.status", "source", r["id"], before={"status": r["status"]}, after={"status": status})


def remove_source(store: Store, actor: Actor, name: str, purge_history: bool = False) -> int:
    """Stop scanning; assets become 'deleted' and history is kept unless purge is requested (FR-DEL-07)."""
    store.authorize(actor, "source.write", ("source", name))
    with store.tx():
        r = get_source(store, name)
        held = store.val("SELECT count(*) FROM legal_hold WHERE released_at IS NULL AND "
                         "(scope_type='system' OR (scope_type='source' AND scope_ref=?))", (name,), 0)
        if purge_history and held:
            raise ValidationError("source is under legal hold; history cannot be purged")
        store.q("UPDATE source SET status='removed' WHERE id=?", (r["id"],))
        n = store.q("UPDATE asset SET status='deleted',missing_since=COALESCE(missing_since,?) "
                    "WHERE source_id=? AND status IN ('active','missing')", (store.now(), r["id"])).rowcount
        store.audit(actor, "source.remove", "source", r["id"], after={"assets_deleted": n, "purge_history": purge_history})
        return n
