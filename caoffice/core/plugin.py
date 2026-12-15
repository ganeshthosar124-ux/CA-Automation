"""Plugin interface for compliance modules.

Module 1 (bookkeeping) is built first. GST, TDS, ITR & tax audit and ROC plug in later
through this same interface, without changes to the core.
"""
from __future__ import annotations

import sqlite3
from abc import ABC, abstractmethod
from dataclasses import dataclass, field


@dataclass
class DueItem:
    """Something a client owes the firm or the department, for the dashboard and calendar."""
    client_id: int
    title: str
    due_date: str                 # YYYY-MM-DD
    status: str = "pending"


@dataclass
class PluginInfo:
    code: str                     # short id, e.g. "bookkeeping", "gst", "tds", "itr", "roc"
    name: str
    version: str
    permissions: list[str] = field(default_factory=list)   # extra permissions the module defines


class BaseCompliancePlugin(ABC):
    info: PluginInfo

    @abstractmethod
    def schema(self) -> str:
        """SQL (CREATE TABLE IF NOT EXISTS ...) for this module's own tables."""

    def install(self, conn: sqlite3.Connection) -> None:
        conn.executescript(self.schema())

    def routes(self):
        """Optional FastAPI APIRouter with this module's screens."""
        return None

    def due_items(self, conn: sqlite3.Connection, client_id: int | None = None) -> list[DueItem]:
        """Pending work for the dashboard."""
        return []

    def nightly(self, conn: sqlite3.Connection) -> None:
        """Optional work run by the scheduler each night (after the backup)."""


_REGISTRY: dict[str, BaseCompliancePlugin] = {}


def register(plugin: BaseCompliancePlugin) -> BaseCompliancePlugin:
    if plugin.info.code in _REGISTRY:
        raise ValueError(f"Plugin {plugin.info.code} registered twice.")
    _REGISTRY[plugin.info.code] = plugin
    return plugin


def plugins() -> list[BaseCompliancePlugin]:
    return list(_REGISTRY.values())
