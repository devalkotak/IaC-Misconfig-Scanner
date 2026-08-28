from __future__ import annotations

import json

from .models import CheckOutcome, ResourceBlock, Rule, Severity, Status, TerraformConfig
from .parser import is_unresolved_reference

ADMIN_PORTS = (22, 3389)


def _references(value: object, resource: ResourceBlock) -> bool:
    """True if an interpolation string refers to a specific resource
    block, e.g. "${aws_s3_bucket.data.id}" referencing aws_s3_bucket.data.
    """
    return isinstance(value, str) and resource.address in value


def _find_companion(config: TerraformConfig, companion_type: str, bucket: ResourceBlock) -> ResourceBlock | None:
    for candidate in config.of_type(companion_type):
        if _references(candidate.attributes.get("bucket"), bucket):
            return candidate
    return None


def _first_block(attributes: dict, key: str) -> dict | None:
    """HCL nested blocks (ingress, metadata_options, ...) always come back
    from python-hcl2 as a list of dicts, even when only one block exists.
    """
    value = attributes.get(key)
    if isinstance(value, list) and value and isinstance(value[0], dict):
        return value[0]
    return None


def check_s3_block_public_access(bucket: ResourceBlock, config: TerraformConfig) -> CheckOutcome:
    companion = _find_companion(config, "aws_s3_bucket_public_access_block", bucket)
    if companion is None:
        return CheckOutcome(
            Status.FAIL,
            observed="no aws_s3_bucket_public_access_block resource references this bucket",
            detail="absence is non-compliant, not unknown — the provider default is not fully public-safe",
        )

    flags = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
    unresolved, disabled, missing = [], [], []
    for flag in flags:
        value = companion.attributes.get(flag)
        if flag not in companion.attributes:
            missing.append(flag)
        elif is_unresolved_reference(value):
            unresolved.append(flag)
        elif value is not True:
            disabled.append(flag)

    if disabled or missing:
        observed = f"{companion.address}: " + ", ".join(f"{f}=false" for f in disabled + missing)
        return CheckOutcome(Status.FAIL, observed=observed)
    if unresolved:
        return CheckOutcome(
            Status.UNKNOWN,
            observed=f"{companion.address}: {', '.join(unresolved)} set from a variable/expression",
        )
    return CheckOutcome(Status.PASS, observed=f"{companion.address}: all four flags true")


def check_s3_ssl_enforced(bucket: ResourceBlock, config: TerraformConfig) -> CheckOutcome:
    companion = _find_companion(config, "aws_s3_bucket_policy", bucket)
    if companion is None:
        return CheckOutcome(
            Status.FAIL,
            observed="no aws_s3_bucket_policy resource references this bucket",
            detail="no policy means no aws:SecureTransport deny condition can exist",
        )

    policy = companion.attributes.get("policy")
    if is_unresolved_reference(policy):
        return CheckOutcome(
            Status.UNKNOWN,
            observed=f"{companion.address}.policy is built with jsonencode(...) or a variable",
            detail="the scanner does not evaluate HCL functions; re-run against `terraform show -json` "
            "on planned state for a policy assembled this way",
        )
    if not isinstance(policy, str):
        return CheckOutcome(Status.UNKNOWN, observed=f"{companion.address}.policy is not a string literal")

    try:
        document = json.loads(policy)
    except json.JSONDecodeError:
        return CheckOutcome(Status.UNKNOWN, observed=f"{companion.address}.policy is not parseable JSON")

    for statement in document.get("Statement", []):
        if statement.get("Effect") != "Deny":
            continue
        condition = statement.get("Condition", {})
        for operator_block in condition.values():
            if not isinstance(operator_block, dict):
                continue
            for key, val in operator_block.items():
                if key.lower() == "aws:securetransport" and str(val).lower() == "false":
                    return CheckOutcome(Status.PASS, observed=f"{companion.address}: SecureTransport deny present")

    return CheckOutcome(Status.FAIL, observed=f"{companion.address}: no aws:SecureTransport deny statement found")


def check_s3_default_encryption(bucket: ResourceBlock, config: TerraformConfig) -> CheckOutcome:
    companion = _find_companion(config, "aws_s3_bucket_server_side_encryption_configuration", bucket)
    if companion is None:
        return CheckOutcome(Status.FAIL, observed="no server-side encryption configuration resource for this bucket")
    return CheckOutcome(
        Status.PASS,
        observed=f"{companion.address}: encryption configuration present",
        detail="checks that a configuration block exists, not which algorithm it specifies",
    )


def check_sg_no_public_admin_ingress(sg: ResourceBlock, config: TerraformConfig) -> CheckOutcome:
    ingress_rules = sg.attributes.get("ingress")
    if not isinstance(ingress_rules, list):
        return CheckOutcome(Status.PASS, observed="no inline ingress blocks")

    any_unknown = False
    for rule in ingress_rules:
        if not isinstance(rule, dict):
            continue
        cidrs = rule.get("cidr_blocks")
        from_port = rule.get("from_port")
        to_port = rule.get("to_port")
        protocol = rule.get("protocol")

        if any(is_unresolved_reference(v) for v in (cidrs, from_port, to_port, protocol)):
            any_unknown = True
            continue
        if not isinstance(cidrs, list) or "0.0.0.0/0" not in cidrs:
            continue
        if not isinstance(from_port, int) or not isinstance(to_port, int):
            continue

        covers_all_ports = protocol in ("-1", -1) or (from_port == 0 and to_port == 0)
        for admin_port in ADMIN_PORTS:
            if covers_all_ports or from_port <= admin_port <= to_port:
                return CheckOutcome(
                    Status.FAIL,
                    observed=f"ingress {from_port}-{to_port}/{protocol} from 0.0.0.0/0 covers admin port {admin_port}",
                )

    if any_unknown:
        return CheckOutcome(Status.UNKNOWN, observed="one or more ingress blocks reference a variable/expression")
    return CheckOutcome(Status.PASS, observed="no ingress rule opens an admin port to 0.0.0.0/0")


def check_ec2_imdsv2_required(instance: ResourceBlock, config: TerraformConfig) -> CheckOutcome:
    metadata_options = _first_block(instance.attributes, "metadata_options")
    if metadata_options is None:
        return CheckOutcome(
            Status.FAIL,
            observed="no metadata_options block",
            detail="without an explicit block the instance accepts IMDSv1 (a plain unauthenticated GET)",
        )

    http_tokens = metadata_options.get("http_tokens")
    if is_unresolved_reference(http_tokens):
        return CheckOutcome(Status.UNKNOWN, observed="http_tokens set from a variable/expression")
    if http_tokens == "required":
        return CheckOutcome(Status.PASS, observed="http_tokens = required")
    return CheckOutcome(Status.FAIL, observed=f"http_tokens = {http_tokens!r}")


RULES: tuple[Rule, ...] = (
    Rule(
        rule_id="IAC-S3-001",
        title="S3 bucket has Block Public Access enabled on all four settings",
        resource_type="aws_s3_bucket",
        cis_requirement="CIS AWS Foundations Benchmark v3.0.0 — 2.1.4",
        iso27001=("A.8.3 (Information access restriction)",),
        severity=Severity.HIGH,
        description="A bucket with any Block Public Access flag disabled (or the resource absent entirely) "
        "can be made public by a single subsequent ACL or bucket policy change.",
        remediation='Add an aws_s3_bucket_public_access_block resource with all four flags set to true.',
        check=check_s3_block_public_access,
    ),
    Rule(
        rule_id="IAC-S3-002",
        title="S3 bucket policy denies non-TLS requests",
        resource_type="aws_s3_bucket",
        cis_requirement="CIS AWS Foundations Benchmark v3.0.0 — 2.1.1",
        iso27001=("A.8.24 (Use of cryptography)",),
        severity=Severity.HIGH,
        description="Without a policy Deny statement keyed on aws:SecureTransport, objects can be requested "
        "over plain HTTP.",
        remediation="Attach an aws_s3_bucket_policy with a Deny statement on Bool aws:SecureTransport = false.",
        check=check_s3_ssl_enforced,
    ),
    Rule(
        rule_id="IAC-S3-003",
        title="S3 bucket has a server-side encryption configuration",
        resource_type="aws_s3_bucket",
        cis_requirement="Out of CIS AWS Foundations Benchmark scope",
        iso27001=("A.8.24 (Use of cryptography)",),
        severity=Severity.MEDIUM,
        description="No CIS AWS Foundations requirement covers default encryption directly; this is an "
        "ISO 27001 A.8.24 check applied to S3 specifically.",
        remediation="Add an aws_s3_bucket_server_side_encryption_configuration resource for the bucket.",
        check=check_s3_default_encryption,
    ),
    Rule(
        rule_id="IAC-SG-001",
        title="Security group does not expose an admin port to the internet",
        resource_type="aws_security_group",
        cis_requirement="CIS AWS Foundations Benchmark v3.0.0 — 5.2",
        iso27001=("A.8.20 (Networks security)",),
        severity=Severity.CRITICAL,
        description="An inline ingress rule allowing 0.0.0.0/0 on port 22 or 3389 exposes remote "
        "administration to the entire internet.",
        remediation="Scope the CIDR to a known admin range, or replace the rule with SSM Session Manager.",
        check=check_sg_no_public_admin_ingress,
    ),
    Rule(
        rule_id="IAC-EC2-001",
        title="EC2 instance requires IMDSv2",
        resource_type="aws_instance",
        cis_requirement="CIS AWS Foundations Benchmark v3.0.0 — 5.6",
        iso27001=("A.8.20 (Networks security)", "A.5.15 (Access control)"),
        severity=Severity.HIGH,
        description="Without http_tokens = required, an SSRF vulnerability in the application can retrieve "
        "the instance role's credentials from the metadata service with a plain GET.",
        remediation='Add a metadata_options block with http_tokens = "required".',
        check=check_ec2_imdsv2_required,
    ),
)
