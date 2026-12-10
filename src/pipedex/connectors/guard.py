"""Read-only enforcement (AD-1, NFR-SEC-09..11): operations are checked against an allowlist
*before* anything is sent to a scanned system."""
from __future__ import annotations

import re

from ..errors import ReadOnlyViolation

_FORBIDDEN = re.compile(
    r"\b(insert|update|delete|drop|alter|create|attach|detach|replace|vacuum|reindex|truncate|grant|revoke|"
    r"merge|call|exec|execute|load_extension|analyze)\b", re.I)
_SELECT = re.compile(r"^\s*(select|with)\b", re.I)
_PRAGMA = re.compile(r"^\s*pragma\s+(table_info|table_xinfo|foreign_key_list|index_list|index_info|"
                     r"page_count|page_size|encoding|journal_mode|freelist_count)\b\s*(\(|;|$)", re.I)
_LIMITED = re.compile(r"\blimit\b|\bin\s*\(\s*\?|\bmin\s*\(|\bmax\s*\(|\bsqlite_master\b|\bsqlite_schema\b", re.I)


def _strip_literals(sql: str) -> str:
    sql = re.sub(r"'(?:[^']|'')*'", "''", sql)
    sql = re.sub(r'"(?:[^"]|"")*"', '""', sql)
    return re.sub(r"--[^\n]*|/\*.*?\*/", " ", sql, flags=re.S)


class SQLGuard:
    @staticmethod
    def check(sql: str, kind: str = "metadata") -> None:
        """kind='metadata' (catalog reads) or 'content' (sampled values; must be bounded)."""
        bare = _strip_literals(sql).strip().rstrip(";").strip()
        if ";" in bare:
            raise ReadOnlyViolation("multiple statements are not allowed")
        if _PRAGMA.match(bare):
            if "=" in bare:
                raise ReadOnlyViolation("PRAGMA assignment is not allowed")
            return
        if not _SELECT.match(bare):
            raise ReadOnlyViolation(f"only SELECT/WITH and allowlisted PRAGMA reads are permitted: {sql[:60]!r}")
        m = _FORBIDDEN.search(bare)
        if m:
            raise ReadOnlyViolation(f"forbidden keyword {m.group(0).upper()!r} in query")
        if kind == "content" and not _LIMITED.search(bare):
            raise ReadOnlyViolation("content queries must be bounded (LIMIT or key-list sampling); "
                                    "unbounded queries are never sent (FR-SCN-03)")
