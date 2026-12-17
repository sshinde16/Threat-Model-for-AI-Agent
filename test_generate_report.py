import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

from generate_report import build_report, main, risk_rating, risk_score, validate  # noqa: E402


def make_threat(**overrides):
    threat = {
        "id": "T99",
        "title": "Example",
        "stride": ["Spoofing"],
        "component": "API",
        "boundary": "TB1",
        "description": "Example threat",
        "likelihood": 3,
        "impact": 3,
        "status": "open",
        "mitigations": [{"control": "Do something", "status": "planned"}],
    }
    threat.update(overrides)
    return threat


def test_risk_score_and_rating():
    assert risk_score(make_threat(likelihood=5, impact=4)) == 20
    assert risk_rating(20) == "High"
    assert risk_rating(15) == "High"
    assert risk_rating(14) == "Medium"
    assert risk_rating(8) == "Medium"
    assert risk_rating(7) == "Low"


def test_valid_threat_has_no_errors():
    assert validate([make_threat()]) == []


def test_rejects_bad_stride_category():
    errors = validate([make_threat(stride=["Hacking"])])
    assert any("STRIDE" in e for e in errors)


def test_rejects_out_of_range_likelihood():
    errors = validate([make_threat(likelihood=9)])
    assert any("likelihood" in e for e in errors)


def test_rejects_duplicate_ids():
    errors = validate([make_threat(), make_threat()])
    assert any("duplicate" in e for e in errors)


def test_rejects_mitigated_with_planned_controls():
    errors = validate([make_threat(status="mitigated")])
    assert any("planned controls" in e for e in errors)


def test_report_sorted_by_risk():
    data = {"system": "S", "version": "1", "last_reviewed": "today",
            "threats": [make_threat(id="LOW", likelihood=1, impact=1),
                        make_threat(id="HIGH", likelihood=5, impact=5)]}
    report = build_report(data)
    assert report.index("| HIGH |") < report.index("| LOW |")


def test_real_register_is_valid_and_passes_gate(tmp_path):
    out = tmp_path / "report.md"
    assert main(["--output", str(out), "--fail-on-open-high"]) == 0
    assert "Threat Report" in out.read_text()
