"""
GhostRecon — Core data models
All findings, targets, and reports are typed via Pydantic for clean
serialization to JSON and easy extension.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Optional
import json


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingType(str, Enum):
    SUBDOMAIN = "subdomain"
    EXPOSED_SERVICE = "exposed_service"
    LEAKED_CREDENTIAL = "leaked_credential"
    BREACHED_ACCOUNT = "breached_account"
    DNS_MISCONFIGURATION = "dns_misconfiguration"
    HISTORICAL_ENDPOINT = "historical_endpoint"
    SECRET_IN_CODE = "secret_in_code"
    IP_RANGE = "ip_range"
    CERTIFICATE = "certificate"


@dataclass
class Finding:
    """A single intelligence finding from any module."""
    type: FindingType
    title: str
    description: str
    severity: Severity
    source: str                          # Which module produced this
    raw_data: dict[str, Any] = field(default_factory=dict)
    tags: list[str] = field(default_factory=list)
    timestamp: datetime = field(default_factory=datetime.utcnow)
    risk_weight: float = 1.0             # Multiplier for risk scoring

    def to_dict(self) -> dict:
        return {
            "type": self.type.value,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "source": self.source,
            "tags": self.tags,
            "timestamp": self.timestamp.isoformat(),
            "raw_data": self.raw_data,
        }


@dataclass
class Target:
    """Represents the scan target with all discovered assets."""
    domain: str
    subdomains: list[str] = field(default_factory=list)
    ip_ranges: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    technologies: list[str] = field(default_factory=list)
    asn_info: dict[str, Any] = field(default_factory=dict)

    def add_subdomain(self, subdomain: str) -> None:
        normalized = subdomain.lower().strip()
        if normalized not in self.subdomains:
            self.subdomains.append(normalized)

    def add_email(self, email: str) -> None:
        normalized = email.lower().strip()
        if normalized not in self.emails:
            self.emails.append(normalized)


@dataclass
class ScanReport:
    """Final output of a GhostRecon scan."""
    target: Target
    findings: list[Finding] = field(default_factory=list)
    risk_score: int = 0
    risk_label: str = "UNKNOWN"
    scan_start: datetime = field(default_factory=datetime.utcnow)
    scan_end: Optional[datetime] = None
    modules_run: list[str] = field(default_factory=list)
    errors: list[dict] = field(default_factory=list)

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)

    def findings_by_severity(self, severity: Severity) -> list[Finding]:
        return [f for f in self.findings if f.severity == severity]

    def to_dict(self) -> dict:
        return {
            "meta": {
                "target": self.target.domain,
                "scan_start": self.scan_start.isoformat(),
                "scan_end": self.scan_end.isoformat() if self.scan_end else None,
                "modules_run": self.modules_run,
                "ghostrecon_version": "1.0.0",
            },
            "risk": {
                "score": self.risk_score,
                "label": self.risk_label,
            },
            "surface": {
                "subdomains": self.target.subdomains,
                "ip_ranges": self.target.ip_ranges,
                "emails": self.target.emails,
                "technologies": self.target.technologies,
            },
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, default=str)
