"""Transparent heuristic risk scoring."""

from fim.models.alert import Detection

BASE_SCORES = {"Critical": 90, "High": 70, "Medium": 40, "Low": 15}


def calculate_risk_score(detection: Detection) -> int:
    """Calculate a bounded 0–100 heuristic score.

    This is deterministic expert-rule weighting, not machine learning or an
    AI-derived probability. Severity supplies the base score; web-root impact
    and membership in a bulk-change cluster each add 10 points, capped at 100.
    """

    score = BASE_SCORES.get(detection.severity, 0)
    if detection.in_web_root:
        score += 10
    if detection.bulk_cluster:
        score += 10
    return min(100, max(0, score))
