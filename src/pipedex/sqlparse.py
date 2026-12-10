"""A small, dependency-free parser for the common shape of view definitions (FR-LIN-01, FR-LIN-04).

Handles `CREATE VIEW v AS SELECT <items> FROM t1 [a] [JOIN t2 [b] ON ...] [WHERE ...]` with column
level mappings. Anything it does not understand (subqueries, set operations, CTEs) degrades to
*table-level* lineage with `column_level=False` rather than guessing."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable

_KEYWORDS = {
    "select", "from", "where", "and", "or", "not", "is", "null", "as", "in", "like", "between", "case", "when",
    "then", "else", "end", "cast", "distinct", "true", "false", "on", "join", "left", "right", "inner", "outer",
    "cross", "group", "by", "order", "having", "limit", "asc", "desc", "over", "partition", "exists", "glob",
    "collate", "escape", "all", "natural", "using", "offset", "integer", "text", "real", "numeric", "blob",
    "varchar", "int", "date", "timestamp", "current_date", "current_time", "current_timestamp",
}
_CLAUSE_END = re.compile(r"\b(where|group\s+by|order\s+by|having|limit|window|union|intersect|except)\b", re.I)
_JOIN = re.compile(r"\b(?:(?:left|right|full|inner|outer|cross|natural)\s+)*(?:outer\s+)?join\b|,", re.I)


@dataclass
class ParsedView:
    name: str
    tables: list[str] = field(default_factory=list)
    # (source_table, source_column, target_column, transformation or None)
    mappings: list[tuple[str, str, str, str | None]] = field(default_factory=list)
    column_level: bool = False


def unquote(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"`'":
        return s[1:-1]
    if s.startswith("[") and s.endswith("]"):
        return s[1:-1]
    return s


def _mask(sql: str) -> str:
    """Replace string literals and comments with same-length filler so positions stay valid."""
    def blank(m):
        return "'" + "x" * (len(m.group(0)) - 2) + "'" if m.group(0)[0] == "'" else " " * len(m.group(0))
    return re.sub(r"'(?:[^']|'')*'|--[^\n]*|/\*.*?\*/", blank, sql, flags=re.S)


def _top_level_split(text: str, pattern: re.Pattern) -> list[str]:
    parts, depth, last = [], 0, 0
    i = 0
    masked = _mask(text)
    while i < len(masked):
        c = masked[i]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif depth == 0:
            m = pattern.match(masked, i)
            if m and m.end() > i:
                parts.append(text[last:i])
                last = m.end()
                i = m.end()
                continue
        i += 1
    parts.append(text[last:])
    return [p.strip() for p in parts if p.strip()]


def _find_top_level(text: str, pattern: re.Pattern) -> int:
    depth = 0
    masked = _mask(text)
    for i, c in enumerate(masked):
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif depth == 0:
            m = pattern.match(masked, i)
            if m and (i == 0 or not (masked[i - 1].isalnum() or masked[i - 1] == "_")):
                return i
    return -1


def _table_level(body: str, cte_names: set[str]) -> list[str]:
    out = []
    for m in re.finditer(r"\b(?:from|join)\s+(\"[^\"]+\"|`[^`]+`|\[[^\]]+\]|[\w.]+)\s*(\()?", _mask(body), re.I):
        if m.group(2):
            continue
        name = unquote(m.group(1).split(".")[-1])
        if name.lower() not in cte_names and name not in out:
            out.append(name)
    return out


def parse_view(sql: str, columns_of: Callable[[str], list[str]]) -> ParsedView | None:
    m = re.match(r"^\s*create\s+(?:temp(?:orary)?\s+)?view\s+(?:if\s+not\s+exists\s+)?"
                 r"(?P<name>\"[^\"]+\"|`[^`]+`|\[[^\]]+\]|[\w.]+)\s*(?:\((?P<cols>[^)]*)\))?\s*as\s+(?P<body>.*?);?\s*$",
                 sql, re.I | re.S)
    if not m:
        return None
    name = unquote(m.group("name").split(".")[-1])
    body = m.group("body").strip()
    pv = ParsedView(name)
    explicit_cols = [unquote(c) for c in m.group("cols").split(",")] if m.group("cols") else None
    masked = _mask(body)
    cte_names = {c.lower() for c in re.findall(r"(?:with|,)\s*(\w+)\s+as\s*\(", masked, re.I)} \
        if re.match(r"\s*with\b", masked, re.I) else set()
    complex_query = (re.match(r"\s*with\b", masked, re.I) or
                     re.search(r"\b(union|intersect|except)\b", masked, re.I) or
                     re.search(r"\(\s*select\b", masked, re.I))
    if complex_query or not re.match(r"\s*select\b", masked, re.I):
        pv.tables = _table_level(body, cte_names)
        return pv

    sel_m = re.match(r"\s*select\s+(?:distinct\s+|all\s+)?", body, re.I)
    rest = body[sel_m.end():]
    from_pos = _find_top_level(rest, re.compile(r"from\b", re.I))
    if from_pos < 0:
        return pv
    items_txt, from_txt = rest[:from_pos], rest[from_pos + 4:]
    end = _find_top_level(from_txt, _CLAUSE_END)
    if end >= 0:
        from_txt = from_txt[:end]

    alias_map: dict[str, str] = {}
    order: list[str] = []
    for piece in _top_level_split(from_txt, _JOIN):
        piece = re.split(r"\b(?:on|using)\b", piece, 1, flags=re.I)[0].strip()
        pm = re.match(r"^(\"[^\"]+\"|`[^`]+`|\[[^\]]+\]|[\w.]+)(?:\s+(?:as\s+)?(\"[^\"]+\"|\w+))?$", piece, re.I)
        if not pm:
            pv.tables = _table_level(body, cte_names)
            return pv
        tname = unquote(pm.group(1).split(".")[-1])
        alias = unquote(pm.group(2)) if pm.group(2) else tname
        alias_map[alias.lower()] = tname
        alias_map.setdefault(tname.lower(), tname)
        if tname not in order:
            order.append(tname)
    pv.tables = order
    cols_cache = {t: columns_of(t) for t in order}

    def resolve(qual: str | None, col: str) -> str | None:
        if qual:
            return alias_map.get(unquote(qual).lower())
        if len(order) == 1:
            return order[0]
        hits = [t for t in order if col.lower() in (c.lower() for c in cols_cache[t])]
        return hits[0] if len(hits) == 1 else None

    mappings: list[tuple[str, str, str, str | None]] = []
    ok = True
    out_idx = 0
    for item in _top_level_split(items_txt, re.compile(r",")):
        if item == "*" or re.fullmatch(r"(\"[^\"]+\"|\w+)\.\*", item):
            tables = order if item == "*" else [alias_map.get(unquote(item[:-2]).lower())]
            for t in tables:
                if t is None:
                    ok = False
                    continue
                for c in cols_cache.get(t, []):
                    tgt = explicit_cols[out_idx] if explicit_cols and out_idx < len(explicit_cols) else c
                    mappings.append((t, c, tgt, None))
                    out_idx += 1
            continue
        expr, alias = item, None
        am = re.match(r"^(.*\S)\s+as\s+(\"[^\"]+\"|`[^`]+`|\w+)$", item, re.I | re.S)
        if am:
            expr, alias = am.group(1), unquote(am.group(2))
        else:
            am = re.match(r"^(.*\S)\s+(\"[^\"]+\"|\w+)$", item, re.S)
            if am and am.group(2).lower() not in _KEYWORDS and not am.group(1).rstrip().endswith((",", "(")) \
                    and re.search(r"[\w\")]$", am.group(1)):
                expr, alias = am.group(1), unquote(am.group(2))
        bare = re.fullmatch(r"(?:(\"[^\"]+\"|\w+)\.)?(\"[^\"]+\"|\w+)", expr.strip())
        refs = []
        mexpr = _mask(expr)
        for im in re.finditer(r"(?<![\w.])(?:(\"[^\"]+\"|[A-Za-z_]\w*)\.)?(\"[^\"]+\"|[A-Za-z_]\w*)(?!\w)(\s*\()?", mexpr):
            if im.group(3):
                continue
            col = unquote(im.group(2))
            if not im.group(1) and col.lower() in _KEYWORDS:
                continue
            t = resolve(im.group(1), col)
            if t is None:
                ok = False
                continue
            refs.append((t, col))
        tgt_name = alias or (unquote(bare.group(2)) if bare else None)
        if explicit_cols and out_idx < len(explicit_cols):
            tgt_name = explicit_cols[out_idx]
        out_idx += 1
        if tgt_name is None:
            ok = False
            continue
        for t, col in refs:
            mappings.append((t, col, tgt_name, None if bare else expr.strip()))
    pv.mappings = mappings
    pv.column_level = ok and bool(mappings)
    return pv
