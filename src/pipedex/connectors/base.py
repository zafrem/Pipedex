"""Connector contract (FR-SCN-09) and shared types."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Node:
    kind: str                      # container | object
    name: str
    path: str                      # '/'-joined, unique within the source
    native_type: str | None = None
    native_ids: dict = field(default_factory=dict)
    attrs: dict = field(default_factory=dict)


@dataclass
class FieldInfo:
    name: str
    native_type: str = ""
    nullable: bool = True
    comment: str | None = None
    attrs: dict = field(default_factory=dict)


@dataclass
class SampleResult:
    rows: list[dict]
    method: str
    rows_read: int = 0
    bytes_read: int = 0
    seed: int = 0
    queries: int = 0


@dataclass
class NotCollected:
    reason: str


@dataclass
class Collected:
    value: Any
    confidence: str = "exact"      # exact | approximate | estimated
    method: str = ""


@dataclass
class Relation:
    source_path: str               # data flows source -> target
    target_path: str
    relation_type: str
    origin: str                    # declared | parsed | inferred
    confidence: float = 1.0
    evidence_kind: str = ""
    evidence_ref: str = ""
    excerpt: str = ""
    # (source_field, target_field, transformation)
    field_pairs: list[tuple[str, str, str | None]] = field(default_factory=list)


def seg(name: str) -> str:
    return name.replace("/", "%2F")


class Connector:
    platform = "base"
    needs_secret = False
    auth_methods = {"id_pw": False, "vault": False, "iam": False}
    profile: dict = {"regex_dialect": "none", "pushdown": False, "scan_layers": ["metadata", "content"],
                     "sampling_methods": [], "value_types": ["text"], "nested_paths": False}

    def __init__(self, params: dict, secret: str | None = None, policy: dict | None = None):
        self.params = params
        self.secret = secret
        self.policy = policy or {}
        self.log: list[tuple[str, str]] = []   # every operation sent (recording double, AC 36)

    # -- contract
    def test(self) -> dict:
        raise NotImplementedError

    def discover(self) -> list[Node]:
        raise NotImplementedError

    def describe(self, object_path: str) -> list[FieldInfo]:
        raise NotImplementedError

    def sample(self, object_path: str, fields: list[str], n: int, seed: int, max_rows: int,
               max_bytes: int | None = None) -> SampleResult:
        raise NotImplementedError

    def collect_attributes(self, path: str, kind: str) -> dict[str, Collected | NotCollected]:
        return {}

    def extract_relations(self, object_paths: set[str], infer: bool = False) -> list[Relation]:
        return []

    def close(self) -> None:
        pass
