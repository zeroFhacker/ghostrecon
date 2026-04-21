"""
GhostRecon — Scan Engine

Orchestrates all modules concurrently via asyncio.gather().
Modules that fail don't kill the scan — errors are captured in the report.
"""

from __future__ import annotations
import asyncio
import logging
from datetime import datetime

from ghostrecon.models import ScanReport, Target
from ghostrecon.modules.ct_logs import CTLogsModule
from ghostrecon.modules.dns_recon import DNSReconModule
from ghostrecon.modules.shodan_scan import ShodanModule
from ghostrecon.modules.hibp import HIBPModule
from ghostrecon.utils.risk_scorer import compute_risk_score
from ghostrecon.utils.validator import validate_domain

logger = logging.getLogger("ghostrecon.engine")

# All available modules in execution order
ALL_MODULES = {
    "ct": CTLogsModule,
    "dns": DNSReconModule,
    "shodan": ShodanModule,
    "hibp": HIBPModule,
}


async def run_scan(
    domain: str,
    config: dict,
    modules: list[str] | None = None,
) -> ScanReport:
    """
    Execute a full passive scan against the given domain.

    Args:
        domain:  Target domain (e.g. 'example.com')
        config:  Dict of API keys and settings from config.yaml
        modules: Optional list of module names to run. Defaults to all.

    Returns:
        A populated ScanReport instance.
    """
    domain = validate_domain(domain)

    target = Target(domain=domain)
    report = ScanReport(
        target=target,
        scan_start=datetime.utcnow(),
    )

    # Determine which modules to run
    selected = modules or list(ALL_MODULES.keys())
    module_instances = []

    for name in selected:
        cls = ALL_MODULES.get(name)
        if not cls:
            logger.warning(f"Unknown module: {name}")
            continue
        instance = cls(config=config, report=report)
        module_instances.append(instance)
        report.modules_run.append(name)

    logger.info(f"Running {len(module_instances)} modules against {domain}...")

    # Run all modules concurrently
    await asyncio.gather(
        *[mod.safe_run() for mod in module_instances],
        return_exceptions=True,
    )

    # Score the results
    report.risk_score, report.risk_label = compute_risk_score(report)
    report.scan_end = datetime.utcnow()

    logger.info(
        f"Scan complete — {len(report.findings)} findings, "
        f"risk score: {report.risk_score}/100 ({report.risk_label})"
    )
    return report
