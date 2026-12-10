"""Connector registry. Third-party connectors load via the 'pipedex.connectors' entry-point group (FR-SCN-11)."""
from __future__ import annotations

from ..errors import ConfigError
from .base import Connector
from .csvdir import CsvDirConnector
from .sqlite import SqliteConnector

BUILTIN: dict[str, type[Connector]] = {"sqlite": SqliteConnector, "csv": CsvDirConnector}


def registry() -> dict[str, type[Connector]]:
    reg = dict(BUILTIN)
    try:
        from importlib.metadata import entry_points
        eps = entry_points()
        group = eps.select(group="pipedex.connectors") if hasattr(eps, "select") else eps.get("pipedex.connectors", [])
        for ep in group:
            reg.setdefault(ep.name, ep.load())
    except Exception:  # noqa: BLE001  (a broken plug-in must not break the built-ins)
        pass
    return reg


def make(platform: str, params: dict, secret=None, policy=None) -> Connector:
    reg = registry()
    if platform not in reg:
        raise ConfigError(f"unknown platform {platform!r}; available: {sorted(reg)}")
    return reg[platform](params, secret, policy)
