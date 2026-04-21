"""
GhostRecon — Shodan Passive Lookup Module

Shodan continuously scans the entire internet and indexes banners,
certificates, and service metadata. GhostRecon queries it passively
— we never touch the target, we just ask Shodan what it already knows.

Free Shodan API: https://shodan.io/register
"""

from __future__ import annotations
from typing import Any

import aiohttp

from ghostrecon.models import BaseModule, Finding, FindingType, Severity

# Ports that are high-risk when exposed to the internet
HIGH_RISK_PORTS = {
    22: "SSH",
    23: "Telnet",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
    9200: "Elasticsearch",
    8080: "HTTP Alt",
    8443: "HTTPS Alt",
    2375: "Docker API (unauthenticated)",
    2379: "etcd",
    5900: "VNC",
    3389: "RDP",
}


class ShodanModule(BaseModule):
    NAME = "shodan"
    REQUIRES_API_KEY = True
    API_KEY_CONFIG = "shodan_api_key"

    SHODAN_BASE = "https://api.shodan.io"

    async def run(self) -> list[Finding]:
        domain = self.target.domain
        api_key = self.config[self.API_KEY_CONFIG]

        # Step 1: resolve domain to IPs via Shodan DNS
        ips = await self._resolve_domain(domain, api_key)
        if not ips:
            self.logger.warning(f"Shodan: no IPs found for {domain}")
            return self._findings

        # Step 2: look up each IP in Shodan
        for ip in ips[:10]:  # cap at 10 IPs to stay within free tier
            await self._lookup_ip(ip, api_key)

        return self._findings

    async def _resolve_domain(self, domain: str, api_key: str) -> list[str]:
        """Use Shodan DNS resolve endpoint to get IPs for the domain."""
        url = f"{self.SHODAN_BASE}/dns/resolve"
        params = {"hostnames": domain, "key": api_key}
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, params=params, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        return list(data.values())
        except Exception as exc:
            self.logger.error(f"Shodan DNS resolve failed: {exc}")
        return []

    async def _lookup_ip(self, ip: str, api_key: str) -> None:
        """Fetch Shodan host data for a given IP."""
        url = f"{self.SHODAN_BASE}/shodan/host/{ip}"
        params = {"key": api_key}
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, params=params, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                    if resp.status == 404:
                        return  # IP not in Shodan index
                    if resp.status != 200:
                        self.logger.warning(f"Shodan returned {resp.status} for {ip}")
                        return
                    host_data = await resp.json()
                    self._process_host(ip, host_data)
        except Exception as exc:
            self.logger.error(f"Shodan lookup for {ip} failed: {exc}")

    def _process_host(self, ip: str, data: dict[str, Any]) -> None:
        open_ports: list[int] = data.get("ports", [])
        vulns: list[str] = list(data.get("vulns", {}).keys())
        org: str = data.get("org", "Unknown")
        os_info: str = data.get("os") or "Unknown"
        country: str = data.get("country_name", "Unknown")

        # Track IP range
        self.target.ip_ranges.append(ip)

        # Finding: general exposure info
        self.add_finding(Finding(
            type=FindingType.EXPOSED_SERVICE,
            title=f"Shodan: {ip} has {len(open_ports)} open ports indexed",
            description=(
                f"Shodan has indexed {ip} ({org}, {country}). "
                f"Open ports: {', '.join(str(p) for p in open_ports[:20])}. "
                f"OS: {os_info}."
            ),
            severity=Severity.INFO,
            source=self.NAME,
            tags=["shodan", "exposed-service", "ip"],
            raw_data={"ip": ip, "ports": open_ports, "org": org},
        ))

        # Finding: high-risk ports
        risky = [p for p in open_ports if p in HIGH_RISK_PORTS]
        for port in risky:
            service = HIGH_RISK_PORTS[port]
            severity = Severity.CRITICAL if port in (2375, 6379, 9200) else Severity.HIGH
            self.add_finding(Finding(
                type=FindingType.EXPOSED_SERVICE,
                title=f"High-risk port exposed: {port}/{service} on {ip}",
                description=(
                    f"{service} (port {port}) is exposed on {ip} and indexed by Shodan. "
                    f"This service is publicly reachable and may be misconfigured or unauthenticated."
                ),
                severity=severity,
                source=self.NAME,
                tags=["shodan", "exposed-port", service.lower().replace(" ", "-")],
                raw_data={"ip": ip, "port": port, "service": service},
                risk_weight=1.8,
            ))

        # Finding: known CVEs
        if vulns:
            self.add_finding(Finding(
                type=FindingType.EXPOSED_SERVICE,
                title=f"Shodan reports {len(vulns)} CVEs for {ip}",
                description=(
                    f"Shodan has matched the following CVEs to services running on {ip}: "
                    f"{', '.join(vulns[:10])}."
                ),
                severity=Severity.CRITICAL if len(vulns) >= 3 else Severity.HIGH,
                source=self.NAME,
                tags=["shodan", "cve", "vulnerability"],
                raw_data={"ip": ip, "cves": vulns},
                risk_weight=2.0,
            ))
