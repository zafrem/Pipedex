"""Directory-of-CSV connector (file source). Content sampling uses random seeks bounded by a byte cap."""
from __future__ import annotations

import csv
import glob
import io
import os
import random
from datetime import datetime, timezone

from ..errors import ConfigError
from .base import Collected, Connector, FieldInfo, Node, NotCollected, SampleResult, seg


class CsvDirConnector(Connector):
    platform = "csv"
    profile = {"regex_dialect": "none", "pushdown": False, "scan_layers": ["metadata", "content"],
               "sampling_methods": ["random_seek"], "value_types": ["text"], "nested_paths": False,
               "attributes_collectable": ["size_bytes", "last_write", "row_count"],
               "auth_mechanisms": {"id_pw": "unavailable for this platform", "vault": "unavailable for this platform",
                                   "iam": "unavailable for this platform"}}

    def __init__(self, params, secret=None, policy=None):
        super().__init__(params, secret, policy)
        if "path" not in params:
            raise ConfigError("csv source needs connection parameter 'path' (a directory)")
        self.dir = os.path.abspath(params["path"])
        self.pattern = params.get("glob", "*.csv")
        self.delim = params.get("delimiter", ",")
        self.enc = params.get("encoding", "utf-8")
        self.container = seg(os.path.basename(self.dir.rstrip("/")) or "files")

    def _file(self, object_path: str) -> str:
        return os.path.join(self.dir, object_path.split("/", 1)[1].replace("%2F", "/"))

    def test(self) -> dict:
        if not os.path.isdir(self.dir):
            return {"ok": False, "steps": [("reachable", False, f"directory not found: {self.dir}")]}
        steps = [("reachable", True, "directory exists"),
                 ("authenticated", True, "OS identity (no credentials for this platform)")]
        warn = []
        if os.access(self.dir, os.W_OK):
            warn.append("the OS identity has write permission on this directory; use a read-only identity")
        steps.append(("privileges", True, "read access confirmed" + (f"; WARNING: {warn[0]}" if warn else "")))
        return {"ok": True, "steps": steps, "warnings": warn}

    def discover(self) -> list[Node]:
        self.log.append(("metadata", f"LIST {self.pattern}"))
        nodes = [Node("container", self.container, self.container, "directory")]
        for f in sorted(glob.glob(os.path.join(self.dir, self.pattern))):
            if os.path.isfile(f):
                nodes.append(Node("object", os.path.basename(f), f"{self.container}/{seg(os.path.basename(f))}", "csv_file"))
        return nodes

    def _read_header(self, f: str) -> list[str]:
        self.log.append(("metadata", f"READ_HEADER {os.path.basename(f)}"))
        with open(f, "r", encoding=self.enc, newline="") as fh:
            line = fh.readline()
        return next(csv.reader([line], delimiter=self.delim), [])

    def describe(self, object_path: str) -> list[FieldInfo]:
        return [FieldInfo(c.strip(), "") for c in self._read_header(self._file(object_path))]

    def sample(self, object_path, fields, n, seed, max_rows, max_bytes=None) -> SampleResult:
        f = self._file(object_path)
        header = self._read_header(f)
        idx = {h.strip(): i for i, h in enumerate(header)}
        cap_bytes = max_bytes or 4 * 1024 * 1024
        rng = random.Random(seed)
        res = SampleResult([], "random_seek", seed=seed)
        size = os.path.getsize(f)
        self.log.append(("content", f"SAMPLE {os.path.basename(f)} n={n} cap_bytes={cap_bytes}"))
        n = min(n, max_rows)

        def keep(line: str):
            try:
                row = next(csv.reader([line], delimiter=self.delim))
            except (csv.Error, StopIteration):
                return
            if len(row) < len(header):
                return
            res.rows.append({k: row[idx[k]] for k in fields if k in idx})

        with open(f, "rb") as fh:
            hdr = fh.readline()
            if size <= cap_bytes:   # small file: the whole file is within the byte cap
                res.method = "random_rows_within_cap"
                lines = [ln.decode(self.enc, "replace").rstrip("\r\n") for ln in fh.read().splitlines()]
                res.bytes_read = size
                res.rows_read = len(lines)
                rng.shuffle(lines)
                for ln in lines[:n * 3]:
                    keep(ln)
                    if len(res.rows) >= n:
                        break
                return res
            attempts = 0
            while len(res.rows) < n and res.bytes_read < cap_bytes and attempts < n * 5:
                attempts += 1
                fh.seek(rng.randint(len(hdr), size - 1))
                fh.readline()                      # skip partial line
                raw = fh.readline()
                res.bytes_read += len(raw)
                if not raw:
                    continue
                res.rows_read += 1
                keep(raw.decode(self.enc, "replace").rstrip("\r\n"))
        return res

    def collect_attributes(self, path: str, kind: str):
        out: dict = {}
        if kind == "container":
            out["encryption_at_rest"] = NotCollected("file source: not observable")
            out["retention"] = NotCollected("file source: no retention mechanism to read")
            return out
        f = self._file(path)
        st = os.stat(f)
        out["size_bytes"] = Collected(st.st_size, "exact", "stat")
        out["last_write"] = Collected(datetime.fromtimestamp(st.st_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                      "exact", "file mtime")
        with open(f, "rb") as fh:
            head = fh.read(65536)
        lines = head.count(b"\n")
        if lines > 1 and st.st_size:
            avg = len(head) / lines
            out["row_count"] = Collected(max(0, int(st.st_size / avg) - 1), "estimated", "size / average line length (first 64 KiB)")
        else:
            out["row_count"] = Collected(max(0, lines - 1), "approximate", "line count of a small file")
        self.log.append(("metadata", f"READ_HEAD {os.path.basename(f)} 65536"))
        return out
