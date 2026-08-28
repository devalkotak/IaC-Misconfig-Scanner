from __future__ import annotations

from pathlib import Path

import hcl2

from .models import ResourceBlock, TerraformConfig

INTERPOLATION_PREFIX = "${"


def is_unresolved_reference(value: object) -> bool:
    """True if a value is an HCL interpolation (a variable, resource
    attribute, or function call) rather than a literal the scanner can
    reason about statically.

    python-hcl2 leaves `${...}` expressions as raw strings instead of
    evaluating them — there is no Terraform state or provider here to
    evaluate them against, so a rule must never guess PASS or FAIL for an
    attribute shaped like this. See Rule.check implementations in rules.py:
    every one of them checks this before comparing a value.
    """
    return isinstance(value, str) and INTERPOLATION_PREFIX in value


def _iter_resource_dicts(raw: dict) -> list[dict]:
    resource_entries = raw.get("resource", [])
    if not isinstance(resource_entries, list):
        return []
    return resource_entries


def parse_directory(directory: str | Path) -> TerraformConfig:
    """Parse every `*.tf` file in a directory (non-recursive by default
    scope — Terraform modules are typically one directory) into a single
    flattened TerraformConfig.

    A file that fails to parse (malformed HCL) is recorded in
    parse_errors and otherwise skipped — one broken file must not abort
    the scan of every other file, the same isolation principle the CIS
    Compliance Checker applies per-control.
    """
    directory = Path(directory)
    config = TerraformConfig()

    tf_files = sorted(directory.glob("*.tf"))
    for tf_file in tf_files:
        try:
            with tf_file.open(encoding="utf-8") as f:
                raw = hcl2.load(f)
        except Exception as exc:  # malformed HCL, bad encoding, etc.
            config.parse_errors.append(f"{tf_file}: {exc}")
            continue

        for resource_entry in _iter_resource_dicts(raw):
            for resource_type, named_blocks in resource_entry.items():
                if not isinstance(named_blocks, dict):
                    continue
                for resource_name, attributes in named_blocks.items():
                    config.resources.append(
                        ResourceBlock(
                            resource_type=resource_type,
                            resource_name=resource_name,
                            attributes=attributes if isinstance(attributes, dict) else {},
                            source_file=str(tf_file.relative_to(directory)),
                        )
                    )

    return config
