"""
GhostRecon — CLI entrypoint
Uses Click for argument parsing with a rich terminal UI via Rich.
"""

from __future__ import annotations
import asyncio
import logging
import os
import sys
from pathlib import Path

import click
import yaml
from rich.console import Console
from rich.table import Table
from rich import print as rprint
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn

from ghostrecon.engine import run_scan, ALL_MODULES
from ghostrecon.reporters.json_reporter import JSONReporter
from ghostrecon.reporters.md_reporter import MarkdownReporter

console = Console()

BANNER = """
[bold green]
  ██████  ██░ ██  ▒█████    ██████ ▄▄▄█████▓ ██▀███  ▓█████  ▄████▄   ▒█████   ███▄    █ 
[/bold green]
[green]  GhostRecon v1.0.0 — Passive OSINT Attack Surface Harvester[/green]
[dim]  Zero contact. Total visibility.[/dim]
"""


def load_config(config_path: str) -> dict:
    path = Path(config_path)
    if not path.exists():
        console.print(f"[yellow]Warning: config file not found at {config_path}. API-dependent modules will be skipped.[/yellow]")
        return {}
    with open(path) as f:
        return yaml.safe_load(f) or {}


@click.group()
def cli():
    """GhostRecon — Passive OSINT attack surface harvester."""
    pass


@cli.command()
@click.option("--target", "-t", help="Target domain (e.g. example.com)")
@click.option("--targets-file", "-f", type=click.Path(exists=True), help="File with one domain per line")
@click.option("--modules", "-m", default="all", help="Comma-separated modules to run (default: all)")
@click.option("--output", "-o", default="./reports", help="Output directory")
@click.option("--format", "fmt", default="json,md", help="Output formats: json,md,html")
@click.option("--config", default="config.yaml", help="Config file path")
@click.option("--quiet", is_flag=True, help="Suppress banner and progress output")
@click.option("--verbose", "-v", is_flag=True, help="Enable debug logging")
def scan(target, targets_file, modules, output, fmt, config, quiet, verbose):
    """Run a passive OSINT scan against one or more targets."""

    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.WARNING,
        format="%(name)s | %(levelname)s | %(message)s",
    )

    if not quiet:
        console.print(BANNER)

    if not target and not targets_file:
        console.print("[red]Error: provide --target or --targets-file[/red]")
        sys.exit(1)

    cfg = load_config(config)

    # Build target list
    targets = []
    if target:
        targets.append(target)
    if targets_file:
        with open(targets_file) as f:
            targets.extend(line.strip() for line in f if line.strip() and not line.startswith("#"))

    module_list = None if modules == "all" else [m.strip() for m in modules.split(",")]
    formats = [f.strip() for f in fmt.split(",")]
    output_dir = Path(output)
    output_dir.mkdir(parents=True, exist_ok=True)

    for t in targets:
        asyncio.run(_run_single(t, cfg, module_list, output_dir, formats, quiet))


async def _run_single(domain, config, modules, output_dir, formats, quiet):
    if not quiet:
        console.print(f"\n[bold]Target:[/bold] [cyan]{domain}[/cyan]")
        console.print(f"[dim]Mode: full-passive (zero contact with target)[/dim]\n")

    report = await run_scan(domain, config, modules)

    # Print summary table
    if not quiet:
        _print_summary(report)

    # Save reports
    from datetime import datetime
    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    report_dir = output_dir / f"{domain}_{ts}"
    report_dir.mkdir(parents=True, exist_ok=True)

    if "json" in formats:
        JSONReporter(report).save(report_dir / "report.json")
    if "md" in formats:
        MarkdownReporter(report).save(report_dir / "report.md")

    if not quiet:
        console.print(f"\n[green]Reports saved to[/green] {report_dir}/")


def _print_summary(report):
    from ghostrecon.models import Severity

    score = report.risk_score
    label = report.risk_label
    color = {"CRITICAL": "red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "cyan", "MINIMAL": "green"}.get(label, "white")

    console.print(Panel(
        f"[bold {color}]Risk Score: {score}/100 — {label}[/bold {color}]",
        title="[bold]Scan Complete[/bold]"
    ))

    table = Table(show_header=True, header_style="bold")
    table.add_column("Module", style="dim")
    table.add_column("Findings")

    by_source: dict[str, int] = {}
    for f in report.findings:
        by_source[f.source] = by_source.get(f.source, 0) + 1

    for src, count in sorted(by_source.items(), key=lambda x: -x[1]):
        table.add_row(src, str(count))

    console.print(table)

    crits = len([f for f in report.findings if f.severity == Severity.CRITICAL])
    highs = len([f for f in report.findings if f.severity == Severity.HIGH])
    if crits:
        console.print(f"[red bold]{crits} CRITICAL findings require immediate attention[/red bold]")
    if highs:
        console.print(f"[yellow]{highs} HIGH severity findings[/yellow]")


@cli.group()
def modules():
    """List and inspect available modules."""
    pass


@modules.command(name="list")
def list_modules():
    """List all available GhostRecon modules."""
    table = Table(show_header=True, header_style="bold")
    table.add_column("Module")
    table.add_column("Requires API Key")
    table.add_column("Description")

    descriptions = {
        "ct": "Certificate Transparency log harvester — subdomain enumeration",
        "dns": "DNS record analysis + SPF/DMARC misconfiguration audit",
        "shodan": "Shodan passive IP/service lookup",
        "hibp": "Have I Been Pwned email breach correlation",
    }

    for name, cls in ALL_MODULES.items():
        table.add_row(
            name,
            "Yes" if cls.REQUIRES_API_KEY else "No",
            descriptions.get(name, ""),
        )
    console.print(table)


if __name__ == "__main__":
    cli()
