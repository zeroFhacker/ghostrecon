"""
GhostRecon — Have I Been Pwned Module

Checks if email addresses associated with the target domain appear
in publicly known data breaches. Leaked credentials are one of the
most common initial access vectors attackers use.

HIBP API v3: https://haveibeenpwned.com/API/v3
Rate limit: 1 request/1500ms on free tier — rate limiter handles this.
"""

from __future__ import annotations
import asyncio
from typing import Any

import aiohttp

from ghostrecon.models import BaseModule, Finding, FindingType, Severity


class HIBPModule(BaseModule):
    NAME = "hibp"
    REQUIRES_API_KEY = True
    API_KEY_CONFIG = "hibp_api_key"

    HIBP_BASE = "https://haveibeenpwned.com/api/v3"
    RATE_LIMIT_DELAY = 1.6  # seconds between requests (HIBP enforces 1 req/1500ms)

    async def run(self) -> list[Finding]:
        api_key = self.config[self.API_KEY_CONFIG]

        # Build email list from emails already found by other modules
        # and generate common patterns like admin@, info@, security@
        emails = self._build_email_list()

        if not emails:
            self.logger.info("No email addresses to check against HIBP.")
            return self._findings

        self.logger.info(f"Checking {len(emails)} emails against HIBP...")
        breached: list[dict] = []

        for email in emails:
            result = await self._check_email(email, api_key)
            if result:
                breached.append({"email": email, "breaches": result})
            # Respect HIBP rate limit
            await asyncio.sleep(self.RATE_LIMIT_DELAY)

        if breached:
            total_breach_count = sum(len(b["breaches"]) for b in breached)
            self.add_finding(Finding(
                type=FindingType.BREACHED_ACCOUNT,
                title=f"{len(breached)} email addresses found in data breaches",
                description=(
                    f"{len(breached)} of {len(emails)} checked email addresses for "
                    f"{self.target.domain} appear in {total_breach_count} known data breaches. "
                    f"These credentials may be used for credential stuffing or phishing."
                ),
                severity=self._breach_severity(len(breached)),
                source=self.NAME,
                tags=["hibp", "breach", "credentials", "initial-access"],
                raw_data={"breached_accounts": breached},
                risk_weight=1.7,
            ))

            # Highlight the most severely breached accounts
            for account in breached[:5]:
                email = account["email"]
                breach_names = [b.get("Name", "Unknown") for b in account["breaches"]]
                self.add_finding(Finding(
                    type=FindingType.BREACHED_ACCOUNT,
                    title=f"Breached account: {email} ({len(breach_names)} breaches)",
                    description=(
                        f"{email} appeared in: {', '.join(breach_names[:5])}. "
                        f"This account's password(s) are likely available in credential dumps."
                    ),
                    severity=Severity.HIGH,
                    source=self.NAME,
                    tags=["hibp", "breached-email"],
                    raw_data={"email": email, "breaches": account["breaches"]},
                ))

        return self._findings

    async def _check_email(self, email: str, api_key: str) -> list[dict]:
        """Query HIBP for a single email address."""
        url = f"{self.HIBP_BASE}/breachedaccount/{email}"
        headers = {
            "hibp-api-key": api_key,
            "User-Agent": "GhostRecon/1.0",
        }
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    url,
                    headers=headers,
                    params={"truncateResponse": "false"},
                    timeout=aiohttp.ClientTimeout(total=15),
                ) as resp:
                    if resp.status == 200:
                        return await resp.json()
                    elif resp.status == 404:
                        return []  # Not found in any breach — good news
                    elif resp.status == 429:
                        self.logger.warning("HIBP rate limit hit — increase RATE_LIMIT_DELAY")
                        await asyncio.sleep(5)
                        return []
                    else:
                        self.logger.warning(f"HIBP returned {resp.status} for {email}")
                        return []
        except Exception as exc:
            self.logger.error(f"HIBP check failed for {email}: {exc}")
            return []

    def _build_email_list(self) -> list[str]:
        """
        Combine emails from target surface with common role-based addresses.
        Attackers always check these standard accounts.
        """
        domain = self.target.domain
        common_prefixes = [
            "admin", "administrator", "info", "contact", "security",
            "support", "help", "webmaster", "it", "ops", "devops",
            "cto", "ceo", "hr", "careers", "noreply",
        ]
        generated = [f"{prefix}@{domain}" for prefix in common_prefixes]
        # Merge with any emails found by other modules (e.g., from LinkedIn OSINT)
        all_emails = list(set(generated + self.target.emails))
        return all_emails[:50]  # Cap to avoid API abuse

    def _breach_severity(self, count: int) -> Severity:
        if count >= 10:
            return Severity.CRITICAL
        if count >= 5:
            return Severity.HIGH
        if count >= 2:
            return Severity.MEDIUM
        return Severity.LOW
