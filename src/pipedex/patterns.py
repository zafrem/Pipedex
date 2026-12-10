"""Detection rules, validators and platform bindings (§3.2).

Pattern *generation by LLM/web research* (FR-PAT-01..07, 21..24) is not implemented; rules are
authored by people (origin='manual') or loaded from the starter library. A rule without a research
note is stored as 'draft' and must be approved by a Reviewer after passing the example/mismatch
corpus check (FR-PAT-13)."""
from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Callable

from .definitions import get_definition, norm_code
from .errors import NotFound, ValidationError
from .store import Actor, Store
from .util import jdump, jload

# ---------------------------------------------------------------- validators


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s)


def luhn(s: str) -> bool:
    d = _digits(s)
    if not 12 <= len(d) <= 19:
        return False
    total, alt = 0, False
    for ch in reversed(d):
        n = int(ch)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


def iban(s: str) -> bool:
    t = re.sub(r"\s", "", s).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", t):
        return False
    rearr = t[4:] + t[:4]
    num = "".join(str(int(c, 36)) for c in rearr)
    return int(num) % 97 == 1


def kr_rrn(s: str) -> bool:
    d = _digits(s)
    if len(d) != 13:
        return False
    mm, dd = int(d[2:4]), int(d[4:6])
    if not (1 <= mm <= 12 and 1 <= dd <= 31) or d[6] not in "12345678":
        return False
    w = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5]
    chk = (11 - sum(int(a) * b for a, b in zip(d[:12], w)) % 11) % 10
    return chk == int(d[12])


def us_ssn(s: str) -> bool:
    d = _digits(s)
    if len(d) != 9:
        return False
    area, group, serial = d[:3], d[3:5], d[5:]
    return area not in ("000", "666") and not area.startswith("9") and group != "00" and serial != "0000"


def ipv4(s: str) -> bool:
    parts = s.strip().split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 and (p == "0" or not p.startswith("0"))
                                   for p in parts)


def phone_digits(s: str) -> bool:
    return 8 <= len(_digits(s)) <= 15


VALIDATORS: dict[str, Callable[[str], bool]] = {
    "luhn": luhn, "iban": iban, "kr_rrn": kr_rrn, "us_ssn": us_ssn, "ipv4": ipv4, "phone_digits": phone_digits,
}

DEFAULT_SCOPE_TYPES = ["", "text", "varchar", "char", "clob", "string", "nvarchar", "nchar", "character",
                       "citext", "name"]  # 'any' (opt-in via rule scope) matches every type

# ---------------------------------------------------------------- regex safety
_NESTED_QUANT = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]")


def check_regex(pattern: str) -> dict:
    """Compile and run basic ReDoS and RE2-compatibility checks (FR-PAT-13, FR-PAT-10)."""
    try:
        rx = re.compile(pattern)
    except re.error as e:
        raise ValidationError(f"invalid regex: {e}")
    notes = []
    if _NESTED_QUANT.search(pattern):
        raise ValidationError("regex rejected: nested quantifiers (catastrophic backtracking risk)")
    re2_ok = not re.search(r"\(\?<?[=!]|\\[1-9]|\(\?P=", pattern)
    if not re2_ok:
        notes.append("uses lookaround or backreference: not RE2-compatible (client-side fallback only)")
    # time a hostile input to catch slow patterns
    t0 = time.perf_counter()
    for probe in ("a" * 2000, ("1" * 50 + "x") * 30, " " * 2000):
        rx.search(probe)
    if time.perf_counter() - t0 > 0.5:
        raise ValidationError("regex rejected: too slow on adversarial input")
    return {"re2_compatible": re2_ok, "notes": notes}


@dataclass
class Rule:
    id: int
    data_id: str
    version_no: int
    regex: re.Pattern
    validators: list[str]
    name_hints: list[str]
    scope_types: list[str]
    status: str
    re2: bool = True

    def match(self, value: str) -> bool:
        v = value.strip()
        if not v or len(v) > 256 or not self.regex.fullmatch(v):
            return False
        return all(VALIDATORS[n](v) for n in self.validators)

    def name_matches(self, name: str) -> bool:
        n = name.lower()
        return any(h.lower() in n for h in self.name_hints)


def _row_to_rule(r) -> Rule:
    val = jload(r["validation_result"], {}) or {}
    return Rule(r["id"], r["data_id"], r["version_no"], re.compile(r["canonical_regex"]),
                jload(r["validators"], []), jload(r["name_hints"], []),
                (jload(r["scope"], {}) or {}).get("types", DEFAULT_SCOPE_TYPES), r["status"],
                val.get("re2_compatible", True))


# ---------------------------------------------------------------- rule CRUD
def corpus_check(store: Store, data_id: str, regex: str, validators: list[str]) -> dict:
    """Run the definition's examples (must match) and potential mismatches (must not) (FR-DEF-07)."""
    d = get_definition(store, data_id)
    rx = re.compile(regex)

    def hit(v: str) -> bool:
        v = v.strip()
        return bool(rx.fullmatch(v)) and all(VALIDATORS[n](v) for n in validators)

    pos = [e["value"] for e in d["examples"]]
    neg = [e["value"] for e in d["potential_mismatches"]]
    missed = [v for v in pos if not hit(v)]
    false_pos = [v for v in neg if hit(v)]
    return {"positives": len(pos), "negatives": len(neg), "missed_examples": missed,
            "false_positives": false_pos, "passed": bool(pos) and not missed and not false_pos}


def add_rule(store: Store, actor: Actor, data_id: str, regex: str, validators: list[str] | None = None,
             name_hints: list[str] | None = None, scope_types: list[str] | None = None,
             research_note: str | None = None, origin: str = "manual") -> int:
    store.authorize(actor, "rule.write", ("rule", data_id))
    data_id = ".".join(norm_code(p) for p in data_id.split("."))
    validators = validators or []
    for v in validators:
        if v not in VALIDATORS:
            raise ValidationError(f"unknown validator {v!r}; available: {sorted(VALIDATORS)}")
    get_definition(store, data_id)
    safety = check_regex(regex)
    corpus = corpus_check(store, data_id, regex, validators)
    with store.tx():
        ver = store.val("SELECT max(version_no) FROM detection_rule WHERE data_id=?", (data_id,), 0) + 1
        # no research record => 'unresearched' (flagged, never auto-activated; AC 5); manual rules => draft
        status = "draft" if (research_note or origin == "manual") else "unresearched"
        cur = store.q(
            "INSERT INTO detection_rule(data_id,version_no,canonical_regex,dialect,validators,name_hints,scope,"
            "status,origin,validation_result,research_note,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (data_id, ver, regex, "python", jdump(validators), jdump(name_hints or []),
             jdump({"types": scope_types or DEFAULT_SCOPE_TYPES}), status, origin,
             jdump({**safety, "corpus": corpus}), research_note, store.now()))
        store.audit(actor, "rule.create", "rule", cur.lastrowid,
                    after={"data_id": data_id, "regex": regex, "validators": validators, "status": status},
                    data_id=data_id)
        return cur.lastrowid


def approve_rule(store: Store, actor: Actor, rule_id: int, reason: str | None = None) -> None:
    store.authorize(actor, "rule.approve", ("rule", str(rule_id)))
    with store.tx():
        r = store.one("SELECT * FROM detection_rule WHERE id=?", (rule_id,))
        if r is None:
            raise NotFound(f"rule {rule_id}")
        val = jload(r["validation_result"], {})
        if not val.get("corpus", {}).get("passed"):
            raise ValidationError("rule does not pass the example/mismatch corpus; fix the pattern or the examples")
        # one approved version per data item: older approved versions are disabled
        store.q("UPDATE detection_rule SET status='disabled' WHERE data_id=? AND status='approved' AND id<>?",
                (r["data_id"], rule_id))
        store.q("UPDATE detection_rule SET status='approved' WHERE id=?", (rule_id,))
        store.audit(actor, "rule.approve", "rule", rule_id, before={"status": r["status"]},
                    after={"status": "approved"}, reason=reason, data_id=r["data_id"])


def disable_rule(store: Store, actor: Actor, rule_id: int) -> None:
    store.authorize(actor, "rule.approve", ("rule", str(rule_id)))
    with store.tx():
        r = store.one("SELECT * FROM detection_rule WHERE id=?", (rule_id,))
        if r is None:
            raise NotFound(f"rule {rule_id}")
        store.q("UPDATE detection_rule SET status='disabled' WHERE id=?", (rule_id,))
        store.audit(actor, "rule.disable", "rule", rule_id, data_id=r["data_id"])


def list_rules(store: Store, data_id: str | None = None) -> list[dict]:
    sql = "SELECT * FROM detection_rule" + (" WHERE data_id=?" if data_id else "") + " ORDER BY data_id, version_no"
    return [{"id": r["id"], "data_id": r["data_id"], "version": r["version_no"], "regex": r["canonical_regex"],
             "validators": jload(r["validators"], []), "status": r["status"], "origin": r["origin"],
             "validation": jload(r["validation_result"], {})}
            for r in store.all(sql, (data_id,) if data_id else ())]


def pinned_rules(store: Store) -> list[Rule]:
    """Approved rules whose definition is active — the set a run pins in its snapshot (FR-DEF-21)."""
    rows = store.all(
        "SELECT r.* FROM detection_rule r JOIN data_definition d ON d.data_id=r.data_id "
        "WHERE r.status='approved' AND d.status='active' ORDER BY r.data_id")
    return [_row_to_rule(r) for r in rows]


def rules_from_snapshot(store: Store, snapshot_items: list[dict]) -> list[Rule]:
    out = []
    for it in snapshot_items:
        r = store.one("SELECT * FROM detection_rule WHERE id=?", (it["rule_id"],))
        if r is not None:
            out.append(_row_to_rule(r))
    return out


# ---------------------------------------------------------------- bindings
def make_binding(rule: Rule, profile: dict) -> dict:
    """Decide how a rule runs on a platform (FR-PAT-08..12, AC 11)."""
    caps = profile.get("regex_dialect", "none")
    layers = profile.get("scan_layers", ["metadata", "content"])
    if "content" not in layers:
        return {"mode": "metadata_only", "applicability": "name_hints_only" if rule.name_hints else "not_applicable"}
    if profile.get("pushdown") and caps in ("re2", "pcre", "posix") and (rule.re2 or caps == "pcre") \
            and not rule.validators:
        return {"mode": "pushdown", "applicability": "native" if rule.re2 else "translated"}
    return {"mode": "client", "applicability": "client_fallback" if profile.get("pushdown") else "native"}


def sync_bindings(store: Store, profiles: dict[str, dict]) -> None:
    for r in pinned_rules(store):
        for platform, prof in profiles.items():
            b = make_binding(r, prof)
            store.q("INSERT INTO pattern_binding(rule_id,platform,dialect,compiled_pattern,mode,applicability) "
                    "VALUES(?,?,?,?,?,?) ON CONFLICT(rule_id,platform) DO UPDATE SET mode=excluded.mode,"
                    "applicability=excluded.applicability,compiled_pattern=excluded.compiled_pattern",
                    (r.id, platform, prof.get("regex_dialect", "none"), r.regex.pattern, b["mode"], b["applicability"]))


def binding_id(store: Store, rule_id: int, platform: str) -> int | None:
    return store.val("SELECT id FROM pattern_binding WHERE rule_id=? AND platform=?", (rule_id, platform))
