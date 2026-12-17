"""
Threat model report generator.

Reads threats.yaml, checks that every threat is filled in correctly,
calculates a risk score for each one, and writes THREAT_REPORT.md.

Usage:
    python tools/generate_report.py
    python tools/generate_report.py --fail-on-open-high   # used in CI
"""

import argparse
import sys
from collections import Counter
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent

REQUIRED_FIELDS = ["id", "title", "stride", "component", "boundary",
                   "description", "likelihood", "impact", "status", "mitigations"]

STRIDE = ["Spoofing", "Tampering", "Repudiation", "Information Disclosure",
          "Denial of Service", "Elevation of Privilege"]

THREAT_STATUSES = ["open", "in-progress", "mitigated", "accepted"]
MITIGATION_STATUSES = ["implemented", "planned"]


def risk_score(threat):
    """Risk = likelihood x impact (each 1-5), so the score is 1-25."""
    return threat["likelihood"] * threat["impact"]


def risk_rating(score):
    """Turn a numeric score into High / Medium / Low."""
    if score >= 15:
        return "High"
    if score >= 8:
        return "Medium"
    return "Low"


def validate(threats):
    """Return a list of problems found. An empty list means the file is valid."""
    errors = []
    seen_ids = set()

    for t in threats:
        tid = t.get("id", "<missing id>")

        for field in REQUIRED_FIELDS:
            if field not in t:
                errors.append(f"{tid}: missing field '{field}'")
        if any(f not in t for f in REQUIRED_FIELDS):
            continue  # skip deeper checks if basic fields are missing

        if tid in seen_ids:
            errors.append(f"{tid}: duplicate id")
        seen_ids.add(tid)

        for category in t["stride"]:
            if category not in STRIDE:
                errors.append(f"{tid}: unknown STRIDE category '{category}'")

        for field in ("likelihood", "impact"):
            value = t[field]
            if not isinstance(value, int) or not 1 <= value <= 5:
                errors.append(f"{tid}: {field} must be a whole number from 1 to 5")

        if t["status"] not in THREAT_STATUSES:
            errors.append(f"{tid}: status must be one of {THREAT_STATUSES}")

        if not t["mitigations"]:
            errors.append(f"{tid}: needs at least one mitigation")
        for m in t["mitigations"]:
            if m.get("status") not in MITIGATION_STATUSES:
                errors.append(f"{tid}: mitigation status must be one of {MITIGATION_STATUSES}")

        # A threat can't be marked "mitigated" while its controls are still only planned.
        if t["status"] == "mitigated" and any(m.get("status") == "planned" for m in t["mitigations"]):
            errors.append(f"{tid}: marked mitigated but still has planned controls")

    return errors


def build_report(data):
    """Build the markdown report as a single string."""
    threats = sorted(data["threats"], key=risk_score, reverse=True)
    lines = []

    lines.append(f"# Threat Report: {data['system']}")
    lines.append("")
    lines.append(f"_Generated from `threats.yaml` (version {data['version']}, "
                 f"last reviewed {data['last_reviewed']}). Do not edit by hand._")
    lines.append("")

    # Summary counts
    ratings = Counter(risk_rating(risk_score(t)) for t in threats)
    statuses = Counter(t["status"] for t in threats)
    lines.append("## Summary")
    lines.append("")
    lines.append(f"**{len(threats)} threats**: "
                 f"{ratings['High']} High, {ratings['Medium']} Medium, {ratings['Low']} Low")
    lines.append("")
    lines.append("| Status | Count |")
    lines.append("|---|---|")
    for s in THREAT_STATUSES:
        lines.append(f"| {s} | {statuses[s]} |")
    lines.append("")

    # STRIDE coverage
    stride_counts = Counter(cat for t in threats for cat in t["stride"])
    lines.append("## STRIDE coverage")
    lines.append("")
    lines.append("| Category | Threats |")
    lines.append("|---|---|")
    for cat in STRIDE:
        ids = ", ".join(t["id"] for t in threats if cat in t["stride"])
        lines.append(f"| {cat} ({stride_counts[cat]}) | {ids or '-'} |")
    lines.append("")

    # Risk register table
    lines.append("## Risk register (highest risk first)")
    lines.append("")
    lines.append("| ID | Threat | STRIDE | L | I | Score | Rating | Status |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for t in threats:
        score = risk_score(t)
        stride_letters = "".join(c[0] for c in t["stride"])
        lines.append(f"| {t['id']} | {t['title']} | {stride_letters} | {t['likelihood']} | "
                     f"{t['impact']} | {score} | {risk_rating(score)} | {t['status']} |")
    lines.append("")

    # Open action items
    planned = [(t["id"], m["control"]) for t in threats for m in t["mitigations"]
               if m["status"] == "planned"]
    lines.append("## Open action items")
    lines.append("")
    for tid, control in planned:
        lines.append(f"- [ ] **{tid}**: {control}")
    lines.append("")

    # Detail per threat
    lines.append("## Threat details")
    lines.append("")
    for t in threats:
        score = risk_score(t)
        lines.append(f"### {t['id']}: {t['title']}")
        lines.append("")
        lines.append(f"- **STRIDE:** {', '.join(t['stride'])}")
        lines.append(f"- **Component:** {t['component']}  |  **Trust boundary:** {t['boundary']}")
        lines.append(f"- **Risk:** {t['likelihood']} × {t['impact']} = **{score} ({risk_rating(score)})**"
                     f"  |  **Status:** {t['status']}")
        if t.get("references"):
            lines.append(f"- **References:** {', '.join(t['references'])}")
        lines.append("")
        lines.append(t["description"].strip())
        lines.append("")
        lines.append("**Mitigations**")
        lines.append("")
        for m in t["mitigations"]:
            box = "x" if m["status"] == "implemented" else " "
            lines.append(f"- [{box}] {m['control']}")
        lines.append("")

    lines.append("---")
    lines.append("Reference keys: `OWASP-LLMxx` = OWASP Top 10 for LLM Applications (2025); "
                 "`ATTACK-Txxxx` = MITRE ATT&CK technique.")
    lines.append("")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Validate threats.yaml and generate THREAT_REPORT.md")
    parser.add_argument("--input", default=ROOT / "threats.yaml", type=Path)
    parser.add_argument("--output", default=ROOT / "THREAT_REPORT.md", type=Path)
    parser.add_argument("--fail-on-open-high", action="store_true",
                        help="exit with code 1 if any High risk has status 'open'")
    args = parser.parse_args(argv)

    data = yaml.safe_load(args.input.read_text())  # safe_load: never run code from YAML
    threats = data.get("threats", [])

    errors = validate(threats)
    if errors:
        print("threats.yaml has problems:")
        for e in errors:
            print(f"  - {e}")
        return 1

    args.output.write_text(build_report(data))
    print(f"Wrote {args.output.name} ({len(threats)} threats)")

    if args.fail_on_open_high:
        open_high = [t["id"] for t in threats
                     if risk_rating(risk_score(t)) == "High" and t["status"] == "open"]
        if open_high:
            print(f"FAIL: High risks still open: {', '.join(open_high)}")
            return 1
        print("OK: no High risks left open")

    return 0


if __name__ == "__main__":
    sys.exit(main())
