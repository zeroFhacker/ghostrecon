"""
GhostRecon — DNS Reconnaissance Module

Passive DNS analysis: no zone transfers, no brute force.
Checks MX, TXT, NS, SOA records and audits SPF/DMARC configuration.

Why this matters for attackers:
  - Missing/weak SPF = phishing from your domain is trivial
  - Missing DMARC = spoofed emails pass spam filters
  - MX records expose email providers (useful for credential stuffing targeting)
  - NS records can reveal internal infrastructure naming conventions
"""

from __future__ import annotations
import asyncio
import re

import dns.asyncresolver
import dns.exception

from ghostrecon.models import BaseModule, Finding, FindingType, Severity


class DNSReconModule(BaseModule):
    NAME = "dns_recon"
    REQUIRES_API_KEY = False

    # SPF mechanisms that indicate broad (risky) sending permissions
    RISKY_SPF_MECHANISMS = {"all", "+all", "?all"}
    # A pass-all SPF record — anyone can send as you
    PERMISSIVE_SPF_PATTERN = re.compile(r"\+all", re.IGNORECASE)

    async def run(self) -> list[Finding]:
        domain = self.target.domain

        # Run all DNS checks concurrently
        await asyncio.gather(
            self._check_spf(domain),
            self._check_dmarc(domain),
            self._check_mx(domain),
            self._check_ns(domain),
            return_exceptions=True,
        )

        return self._findings

    # ─── SPF ──────────────────────────────────────────────────────────────────

    async def _check_spf(self, domain: str) -> None:
        """Audit SPF record for misconfigurations."""
        try:
            records = await self._resolve_txt(domain)
        except Exception:
            self.add_finding(Finding(
                type=FindingType.DNS_MISCONFIGURATION,
                title="DNS: No TXT records found",
                description=f"Could not retrieve TXT records for {domain}.",
                severity=Severity.LOW,
                source=self.NAME,
                tags=["dns", "spf"],
            ))
            return

        spf_records = [r for r in records if r.startswith("v=spf1")]

        if not spf_records:
            self.add_finding(Finding(
                type=FindingType.DNS_MISCONFIGURATION,
                title="SPF record missing — email spoofing possible",
                description=(
                    f"{domain} has no SPF record. Any server on the internet can send "
                    f"email claiming to be from @{domain} and many mail servers will accept it. "
                    f"This enables trivial phishing attacks against this domain's contacts."
                ),
                severity=Severity.HIGH,
                source=self.NAME,
                tags=["spf", "email-security", "spoofing"],
                risk_weight=1.5,
            ))
            return

        if len(spf_records) > 1:
            self.add_finding(Finding(
                type=FindingType.DNS_MISCONFIGURATION,
                title="Multiple SPF records — RFC violation, unpredictable behavior",
                description=(
                    "RFC 7208 requires exactly one SPF record. Multiple records cause "
                    "receiving MTAs to reject or misinterpret results, potentially "
                    "allowing spoofed mail through."
                ),
                severity=Severity.MEDIUM,
                source=self.NAME,
                tags=["spf", "dns", "misconfiguration"],
                raw_data={"spf_records": spf_records},
            ))

        for spf in spf_records:
            if self.PERMISSIVE_SPF_PATTERN.search(spf):
                self.add_finding(Finding(
                    type=FindingType.DNS_MISCONFIGURATION,
                    title="CRITICAL: SPF configured with +all — any sender is authorized",
                    description=(
                        f"The SPF record ends with '+all', meaning every server on the internet "
                        f"is explicitly authorized to send email as @{domain}. "
                        f"This completely defeats the purpose of SPF."
                    ),
                    severity=Severity.CRITICAL,
                    source=self.NAME,
                    tags=["spf", "critical", "spoofing", "email"],
                    raw_data={"spf_record": spf},
                    risk_weight=2.0,
                ))

    # ─── DMARC ────────────────────────────────────────────────────────────────

    async def _check_dmarc(self, domain: str) -> None:
        """Check DMARC policy."""
        dmarc_domain = f"_dmarc.{domain}"
        try:
            records = await self._resolve_txt(dmarc_domain)
        except Exception:
            records = []

        dmarc_records = [r for r in records if r.startswith("v=DMARC1")]

        if not dmarc_records:
            self.add_finding(Finding(
                type=FindingType.DNS_MISCONFIGURATION,
                title="DMARC record missing — phishing emails bypass spam filters",
                description=(
                    f"No DMARC policy found for {domain}. Without DMARC, spoofed emails "
                    f"that fail SPF/DKIM checks may still be delivered by receiving mail servers. "
                    f"DMARC also provides visibility into who is sending as your domain."
                ),
                severity=Severity.HIGH,
                source=self.NAME,
                tags=["dmarc", "email-security", "phishing"],
                risk_weight=1.4,
            ))
            return

        for record in dmarc_records:
            # Check for weak policy (p=none = monitoring only, no enforcement)
            if "p=none" in record.lower():
                self.add_finding(Finding(
                    type=FindingType.DNS_MISCONFIGURATION,
                    title="DMARC policy is p=none — no enforcement, monitoring only",
                    description=(
                        "DMARC is present but set to 'none', meaning spoofed emails are still "
                        "delivered. The policy only sends reports to the rua/ruf addresses. "
                        "Upgrade to p=quarantine or p=reject."
                    ),
                    severity=Severity.MEDIUM,
                    source=self.NAME,
                    tags=["dmarc", "email-security", "weak-policy"],
                    raw_data={"dmarc_record": record},
                ))

    # ─── MX ───────────────────────────────────────────────────────────────────

    async def _check_mx(self, domain: str) -> None:
        """Enumerate MX records to identify email providers."""
        try:
            resolver = dns.asyncresolver.Resolver()
            answers = await resolver.resolve(domain, "MX")
            mx_hosts = [str(r.exchange).rstrip(".").lower() for r in answers]

            # Identify the email provider from MX hostnames
            provider = self._identify_email_provider(mx_hosts)

            self.add_finding(Finding(
                type=FindingType.INFO,
                title=f"Email provider identified: {provider}",
                description=(
                    f"MX records point to {', '.join(mx_hosts[:3])}. "
                    f"Identified provider: {provider}. "
                    f"Useful for targeting credential stuffing or social engineering."
                ),
                severity=Severity.INFO,
                source=self.NAME,
                tags=["mx", "email", "osint"],
                raw_data={"mx_hosts": mx_hosts, "provider": provider},
            ))
        except (dns.exception.DNSException, Exception) as exc:
            self.logger.debug(f"MX lookup failed: {exc}")

    def _identify_email_provider(self, mx_hosts: list[str]) -> str:
        providers = {
            "google": "Google Workspace",
            "googlemail": "Google Workspace",
            "outlook": "Microsoft 365",
            "hotmail": "Microsoft 365",
            "protection.outlook": "Microsoft 365",
            "protonmail": "ProtonMail",
            "mxroute": "MXRoute",
            "mailgun": "Mailgun",
            "sendgrid": "SendGrid",
            "amazonses": "Amazon SES",
        }
        for host in mx_hosts:
            for pattern, name in providers.items():
                if pattern in host:
                    return name
        return "Unknown / Self-hosted"

    # ─── NS ───────────────────────────────────────────────────────────────────

    async def _check_ns(self, domain: str) -> None:
        """Enumerate NS records."""
        try:
            resolver = dns.asyncresolver.Resolver()
            answers = await resolver.resolve(domain, "NS")
            ns_hosts = [str(r).rstrip(".").lower() for r in answers]

            self.add_finding(Finding(
                type=FindingType.INFO,
                title=f"DNS nameservers identified",
                description=f"Authoritative nameservers: {', '.join(ns_hosts)}",
                severity=Severity.INFO,
                source=self.NAME,
                tags=["ns", "dns", "infrastructure"],
                raw_data={"nameservers": ns_hosts},
            ))
        except Exception as exc:
            self.logger.debug(f"NS lookup failed: {exc}")

    # ─── Helpers ──────────────────────────────────────────────────────────────

    async def _resolve_txt(self, domain: str) -> list[str]:
        resolver = dns.asyncresolver.Resolver()
        answers = await resolver.resolve(domain, "TXT")
        records = []
        for rdata in answers:
            for string in rdata.strings:
                records.append(string.decode("utf-8", errors="replace"))
        return records
