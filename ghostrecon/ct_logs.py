"""
GhostRecon — Certificate Transparency Log Module

Queries crt.sh (public CT log aggregator) to discover all subdomains
that have ever had a TLS certificate issued. This is the most effective
passive subdomain enumeration technique — zero contact with target.

Key insight: Every certificate issued for *.example.com or sub.example.com
is permanently logged in CT logs. crt.sh indexes all of them and exposes
a free public JSON API. No API key required.
"""

from __future__ import annotations
import asyncio
import re
from datetime import datetime, timezone
from typing import Optional

import aiohttp

from ghostrecon.models import BaseModule, Finding, FindingType, Severity


class CTLogsModule(BaseModule):
    NAME = "ct_logs"
    REQUIRES_API_KEY = False

    # crt.sh public API — no key, no auth
    CRTSH_URL = "https://crt.sh/?q={domain}&output=json"
    REQUEST_TIMEOUT = 30

    async def run(self) -> list[Finding]:
        domain = self.target.domain
        raw_certs = await self._query_crtsh(domain)

        if not raw_certs:
            self.logger.warning("No CT log results returned.")
            return self._findings

        subdomains, expiring_soon, wildcards = self._parse_certs(raw_certs)

        # Add each unique subdomain to the target surface
        for sub in subdomains:
            self.target.add_subdomain(sub)

        # Finding: subdomain enumeration result
        if subdomains:
            self.add_finding(Finding(
                type=FindingType.SUBDOMAIN,
                title=f"CT logs: {len(subdomains)} subdomains discovered",
                description=(
                    f"Certificate Transparency logs revealed {len(subdomains)} unique "
                    f"subdomains for {domain}. These represent the historical and current "
                    f"attack surface observable by any passive attacker."
                ),
                severity=Severity.INFO,
                source=self.NAME,
                tags=["ct-logs", "subdomain-enumeration", "passive"],
                raw_data={"subdomains": subdomains},
            ))

        # Finding: wildcard certificates (broader exposure)
        if wildcards:
            self.add_finding(Finding(
                type=FindingType.CERTIFICATE,
                title=f"Wildcard certificates detected: {len(wildcards)} found",
                description=(
                    f"Wildcard certs (*.example.com) cover an unknown number of subdomains. "
                    f"Any service spun up under these domains is automatically trusted by browsers."
                ),
                severity=Severity.LOW,
                source=self.NAME,
                tags=["wildcard-cert", "tls"],
                raw_data={"wildcards": wildcards},
                risk_weight=1.2,
            ))

        # Finding: expiring certificates (operational risk)
        if expiring_soon:
            self.add_finding(Finding(
                type=FindingType.CERTIFICATE,
                title=f"{len(expiring_soon)} certificates expiring within 30 days",
                description=(
                    "Certificates expiring soon may cause service disruption or "
                    "indicate unmaintained infrastructure."
                ),
                severity=Severity.MEDIUM,
                source=self.NAME,
                tags=["cert-expiry", "operational-risk"],
                raw_data={"expiring": expiring_soon},
            ))

        return self._findings

    async def _query_crtsh(self, domain: str) -> list[dict]:
        """Fetch certificate records from crt.sh JSON API."""
        url = self.CRTSH_URL.format(domain=f"%.{domain}")
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    url,
                    timeout=aiohttp.ClientTimeout(total=self.REQUEST_TIMEOUT),
                    headers={"User-Agent": "GhostRecon/1.0 Security Research"},
                ) as resp:
                    if resp.status != 200:
                        self.logger.error(f"crt.sh returned HTTP {resp.status}")
                        return []
                    return await resp.json(content_type=None)
        except asyncio.TimeoutError:
            self.logger.error("crt.sh request timed out.")
            return []
        except Exception as exc:
            self.logger.error(f"crt.sh request failed: {exc}")
            return []

    def _parse_certs(
        self, certs: list[dict]
    ) -> tuple[list[str], list[dict], list[str]]:
        """
        Extract unique subdomains, flag wildcards, and find expiring certs.
        Returns: (subdomains, expiring_soon, wildcards)
        """
        domain = self.target.domain
        seen: set[str] = set()
        subdomains: list[str] = []
        wildcards: list[str] = []
        expiring_soon: list[dict] = []

        for cert in certs:
            name_value: str = cert.get("name_value", "")

            # Each cert entry can contain multiple SANs separated by newlines
            for name in name_value.split("\n"):
                name = name.strip().lower()

                # Skip empty, bare domain, and already-seen entries
                if not name or name == domain or name in seen:
                    continue

                # Only keep names that are actually subdomains of target
                if not name.endswith(f".{domain}") and name != domain:
                    continue

                seen.add(name)

                if name.startswith("*."):
                    wildcards.append(name)
                else:
                    subdomains.append(name)

            # Check cert expiry
            not_after: Optional[str] = cert.get("not_after")
            if not_after:
                try:
                    expiry = datetime.fromisoformat(not_after.replace("Z", "+00:00"))
                    now = datetime.now(timezone.utc)
                    days_left = (expiry - now).days
                    if 0 < days_left <= 30:
                        expiring_soon.append({
                            "common_name": cert.get("common_name", ""),
                            "not_after": not_after,
                            "days_left": days_left,
                        })
                except (ValueError, TypeError):
                    pass

        return sorted(subdomains), expiring_soon, wildcards
