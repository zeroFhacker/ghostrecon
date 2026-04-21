"""Tests for GhostRecon data models."""
import pytest
from ghostrecon.models import Finding, FindingType, Severity, Target, ScanReport
from ghostrecon.utils.validator import validate_domain
from ghostrecon.utils.risk_scorer import compute_risk_score


def test_target_deduplication():
    t = Target(domain="example.com")
    t.add_subdomain("api.example.com")
    t.add_subdomain("api.example.com")  # duplicate
    t.add_subdomain("API.EXAMPLE.COM")  # same when normalized
    assert len(t.subdomains) == 1


def test_validate_domain_strips_protocol():
    assert validate_domain("https://example.com") == "example.com"
    assert validate_domain("http://www.example.com/") == "example.com"


def test_validate_domain_rejects_invalid():
    with pytest.raises(ValueError):
        validate_domain("not a domain!!")


def test_risk_score_empty_report():
    target = Target(domain="example.com")
    report = ScanReport(target=target)
    score, label = compute_risk_score(report)
    assert score == 0
    assert label == "MINIMAL"


def test_risk_score_critical_findings():
    target = Target(domain="example.com")
    report = ScanReport(target=target)
    for _ in range(4):
        report.add_finding(Finding(
            type=FindingType.EXPOSED_SERVICE,
            title="Critical issue",
            description="Test",
            severity=Severity.CRITICAL,
            source="test",
            risk_weight=2.0,
        ))
    score, label = compute_risk_score(report)
    assert score > 50
    assert label in ("CRITICAL", "HIGH")


def test_report_serialization():
    target = Target(domain="example.com")
    report = ScanReport(target=target)
    data = report.to_dict()
    assert data["meta"]["target"] == "example.com"
    assert "findings" in data
    assert "risk" in data
