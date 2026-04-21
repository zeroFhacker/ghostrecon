"""
GhostRecon — BaseModule
Every intelligence module inherits from this. Enforces a clean interface
so the engine can run all modules uniformly via asyncio.gather().
"""

from __future__ import annotations
import asyncio
import logging
from abc import ABC, abstractmethod
from typing import Optional

from ghostrecon.models import Finding, Target, ScanReport


class BaseModule(ABC):
    """Abstract base for all GhostRecon intelligence modules."""

    # Subclasses declare their name and whether they need an API key
    NAME: str = "base"
    REQUIRES_API_KEY: bool = False
    API_KEY_CONFIG: Optional[str] = None     # key name in config.yaml

    def __init__(self, config: dict, report: ScanReport):
        self.config = config
        self.report = report
        self.target = report.target
        self.logger = logging.getLogger(f"ghostrecon.{self.NAME}")
        self._findings: list[Finding] = []

    @abstractmethod
    async def run(self) -> list[Finding]:
        """Execute the module and return a list of findings."""
        ...

    def is_available(self) -> bool:
        """Return True if this module can run (API key present if required)."""
        if not self.REQUIRES_API_KEY:
            return True
        key = self.config.get(self.API_KEY_CONFIG)
        return bool(key and key.strip())

    def add_finding(self, finding: Finding) -> None:
        self._findings.append(finding)
        self.report.add_finding(finding)

    async def safe_run(self) -> list[Finding]:
        """Wrapper that catches errors so one bad module doesn't kill the scan."""
        if not self.is_available():
            self.logger.warning(
                f"Module {self.NAME} skipped — API key '{self.API_KEY_CONFIG}' not configured."
            )
            return []
        try:
            self.logger.info(f"[{self.NAME}] Starting...")
            findings = await self.run()
            self.logger.info(f"[{self.NAME}] Done — {len(findings)} findings.")
            return findings
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.logger.error(f"[{self.NAME}] Failed: {exc}")
            self.report.errors.append({
                "module": self.NAME,
                "error": str(exc),
                "type": type(exc).__name__,
            })
            return []
