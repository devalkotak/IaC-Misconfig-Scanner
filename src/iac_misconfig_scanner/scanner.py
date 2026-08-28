from __future__ import annotations

from pathlib import Path

from .models import Finding, TerraformConfig
from .parser import parse_directory
from .rules import RULES


def scan_config(config: TerraformConfig) -> list[Finding]:
    findings: list[Finding] = []
    for rule in RULES:
        for resource in config.of_type(rule.resource_type):
            outcome = rule.check(resource, config)
            findings.append(
                Finding(
                    rule=rule,
                    resource=resource,
                    status=outcome.status,
                    observed=outcome.observed,
                    detail=outcome.detail,
                )
            )
    return findings


def scan_directory(directory: str | Path) -> tuple[TerraformConfig, list[Finding]]:
    config = parse_directory(directory)
    findings = scan_config(config)
    return config, findings
