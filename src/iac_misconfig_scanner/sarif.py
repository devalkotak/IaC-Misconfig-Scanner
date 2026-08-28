from __future__ import annotations

from typing import Any

from .rules import RULES

STATUS_LEVEL = {"FAIL": "error", "UNKNOWN": "warning"}


def build_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """SARIF 2.1.0, so a failing check lands as an inline PR annotation on
    the .tf line that caused it, the same reasoning behind the Reachability
    CVE Triage tool's SARIF output. PASS results are not emitted — a PR
    annotation exists to flag something to fix, not to confirm a control
    is fine.
    """
    rules_by_id = {rule.rule_id: rule for rule in RULES}
    sarif_rules = [
        {
            "id": rule.rule_id,
            "name": rule.title,
            "shortDescription": {"text": rule.title},
            "fullDescription": {"text": rule.description},
            "help": {"text": rule.remediation},
            "properties": {
                "cis_requirement": rule.cis_requirement,
                "iso27001": list(rule.iso27001),
                "severity": rule.severity.value,
            },
        }
        for rule in RULES
    ]

    results = []
    for finding in report["findings"]:
        if finding["status"] not in STATUS_LEVEL:
            continue
        rule = rules_by_id.get(finding["rule_id"])
        results.append(
            {
                "ruleId": finding["rule_id"],
                "level": STATUS_LEVEL[finding["status"]],
                "message": {"text": f"{finding['title']} — observed: {finding['observed']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding["source_file"]},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [{"fullyQualifiedName": finding["resource_address"]}],
                    }
                ],
            }
        )
        _ = rule  # kept for symmetry with the reachability tool's per-rule metadata pattern

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "iac-misconfig-scanner",
                        "informationUri": "https://github.com/devalkotak/IaC-Misconfig-Scanner",
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }
