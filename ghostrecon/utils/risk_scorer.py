from ghostrecon.models import ScanReport, Severity
SEVERITY_POINTS = {Severity.CRITICAL: 25, Severity.HIGH: 12, Severity.MEDIUM: 5, Severity.LOW: 2, Severity.INFO: 0}
SCORE_LABELS = [(80,"CRITICAL"),(60,"HIGH"),(40,"MEDIUM"),(20,"LOW"),(0,"MINIMAL")]
def compute_risk_score(report):
    raw_score = sum(SEVERITY_POINTS.get(f.severity, 0) * f.risk_weight for f in report.findings)
    normalized = min(100, int((raw_score / 200) * 100))
    label = next(lbl for threshold, lbl in SCORE_LABELS if normalized >= threshold)
    return normalized, label
