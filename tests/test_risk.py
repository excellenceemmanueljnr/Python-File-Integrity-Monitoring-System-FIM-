from fim.detections.risk import calculate_risk_score
from fim.models.alert import Detection


def _detection(severity: str, **values: bool) -> Detection:
    return Detection(
        rule_id="FIM-X",
        name="test",
        severity=severity,
        file_path="/tmp/file",
        change_type="NEW",
        recommended_action="inspect",
        **values,
    )


def test_severity_boundaries_and_modifiers() -> None:
    assert calculate_risk_score(_detection("Critical")) >= calculate_risk_score(_detection("High"))
    assert calculate_risk_score(_detection("High")) > calculate_risk_score(_detection("Medium"))
    assert calculate_risk_score(_detection("Low")) == 15
    assert calculate_risk_score(_detection("Critical", in_web_root=True)) == 100
    assert calculate_risk_score(_detection("High", bulk_cluster=True)) == 80
