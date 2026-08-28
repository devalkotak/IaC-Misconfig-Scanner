from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import Finding, Status, TerraformConfig


def build_report(
    *,
    directory: str,
    config: TerraformConfig,
    findings: list[Finding],
    generated_at: str | None = None,
) -> dict[str, Any]:
    counts = {status.value: 0 for status in Status}
    for finding in findings:
        counts[finding.status.value] += 1

    scored = counts[Status.PASS.value] + counts[Status.FAIL.value]
    # UNKNOWN is excluded from the denominator for the same reason the CIS
    # Compliance Checker excludes ERROR: an unresolved variable is neither
    # evidence of compliance nor evidence of a violation, and folding it
    # into either side would misstate the result.
    compliance_percent = round(100 * counts[Status.PASS.value] / scored, 1) if scored else 0.0

    return {
        "generated_at": generated_at or datetime.now(timezone.utc).isoformat(),
        "directory": directory,
        "resource_count": len(config.resources),
        "parse_errors": list(config.parse_errors),
        "check_count": len(findings),
        "pass_count": counts[Status.PASS.value],
        "fail_count": counts[Status.FAIL.value],
        "unknown_count": counts[Status.UNKNOWN.value],
        "compliance_percent": compliance_percent,
        "findings": [f.to_dict() for f in findings],
    }


def write_json(document: dict[str, Any], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def format_terminal_summary(report: dict[str, Any]) -> str:
    lines = [
        f"Directory: {report['directory']}",
        f"Resources parsed: {report['resource_count']}",
        f"Checks run: {report['check_count']}",
        f"Pass: {report['pass_count']}  Fail: {report['fail_count']}  Unknown: {report['unknown_count']}",
        f"Compliance: {report['compliance_percent']}%",
    ]
    if report["parse_errors"]:
        lines.append(f"Parse errors: {len(report['parse_errors'])} file(s) skipped")
        for err in report["parse_errors"]:
            lines.append(f"  - {err}")
    lines.append("")

    marker = {"PASS": "PASS", "FAIL": "FAIL", "UNKNOWN": "UNK "}
    for finding in sorted(report["findings"], key=lambda f: (f["status"] != "FAIL", f["resource_address"])):
        lines.append(
            f"[{marker[finding['status']]}] {finding['rule_id']} {finding['resource_address']} "
            f"({finding['severity']})"
        )
        lines.append(f"       {finding['title']}")
        lines.append(f"       observed: {finding['observed']}")
        if finding["status"] == "FAIL":
            lines.append(f"       fix: {finding['remediation']}")
        if finding["detail"]:
            lines.append(f"       note: {finding['detail']}")

    return "\n".join(lines)
