from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable


class Status(str, Enum):
    """Three states, on purpose — see docs/methodology.md.

    FAIL means the resource is provably non-compliant. PASS means it is
    provably compliant. UNKNOWN means the relevant attribute could not be
    resolved statically (it references a variable, a data source, or an
    unparsed HCL function like jsonencode(...)) — the scanner refuses to
    guess in either direction.
    """

    PASS = "PASS"
    FAIL = "FAIL"
    UNKNOWN = "UNKNOWN"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


@dataclass(frozen=True)
class ResourceBlock:
    """One `resource "type" "name" { ... }` block, with provenance."""

    resource_type: str
    resource_name: str
    attributes: dict[str, Any]
    source_file: str

    @property
    def address(self) -> str:
        return f"{self.resource_type}.{self.resource_name}"


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    resource_type: str
    cis_requirement: str
    iso27001: tuple[str, ...]
    severity: Severity
    description: str
    remediation: str
    check: Callable[["ResourceBlock", "TerraformConfig"], "CheckOutcome"]


@dataclass(frozen=True)
class CheckOutcome:
    status: Status
    observed: str
    detail: str = ""


@dataclass(frozen=True)
class Finding:
    rule: Rule
    resource: ResourceBlock
    status: Status
    observed: str
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule.rule_id,
            "title": self.rule.title,
            "severity": self.rule.severity.value,
            "cis_requirement": self.rule.cis_requirement,
            "iso27001": list(self.rule.iso27001),
            "resource_address": self.resource.address,
            "source_file": self.resource.source_file,
            "status": self.status.value,
            "observed": self.observed,
            "detail": self.detail,
            "remediation": self.rule.remediation,
        }


@dataclass
class TerraformConfig:
    """All resource blocks parsed from a directory, flattened across files."""

    resources: list[ResourceBlock] = field(default_factory=list)
    parse_errors: list[str] = field(default_factory=list)

    def of_type(self, resource_type: str) -> list[ResourceBlock]:
        return [r for r in self.resources if r.resource_type == resource_type]

    def find(self, resource_type: str, resource_name: str) -> ResourceBlock | None:
        for r in self.resources:
            if r.resource_type == resource_type and r.resource_name == resource_name:
                return r
        return None
