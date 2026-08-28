import unittest
from pathlib import Path

from iac_misconfig_scanner.models import Status
from iac_misconfig_scanner.parser import parse_directory
from iac_misconfig_scanner.scanner import scan_config

FIXTURES = Path(__file__).parent / "fixtures"


def statuses_for(findings, rule_id):
    return {f.resource.address: f.status for f in findings if f.rule.rule_id == rule_id}


class TestCleanFixturePassesEverything(unittest.TestCase):
    def test_all_checks_pass(self):
        config = parse_directory(FIXTURES / "clean")
        findings = scan_config(config)
        self.assertEqual(len(findings), 5)
        non_pass = [f for f in findings if f.status != Status.PASS]
        self.assertEqual(non_pass, [], f"unexpected non-pass findings: {non_pass}")


class TestS3BlockPublicAccess(unittest.TestCase):
    def test_all_four_flags_false_fails(self):
        config = parse_directory(FIXTURES / "vulnerable")
        findings = scan_config(config)
        result = statuses_for(findings, "IAC-S3-001")
        self.assertEqual(result["aws_s3_bucket.leaky"], Status.FAIL)

    def test_missing_pab_resource_fails(self):
        config = parse_directory(FIXTURES / "vulnerable")
        findings = scan_config(config)
        result = statuses_for(findings, "IAC-S3-001")
        self.assertEqual(result["aws_s3_bucket.orphan"], Status.FAIL)

    def test_variable_driven_flag_is_unknown_not_guessed(self):
        config = parse_directory(FIXTURES / "unknown")
        findings = scan_config(config)
        result = statuses_for(findings, "IAC-S3-001")
        self.assertEqual(result["aws_s3_bucket.parameterized"], Status.UNKNOWN)


class TestS3SslEnforced(unittest.TestCase):
    def test_no_bucket_policy_fails(self):
        config = parse_directory(FIXTURES / "vulnerable")
        findings = scan_config(config)
        result = statuses_for(findings, "IAC-S3-002")
        self.assertEqual(result["aws_s3_bucket.cleartext"], Status.FAIL)

    def test_jsonencode_policy_is_unknown_not_guessed(self):
        config = parse_directory(FIXTURES / "vulnerable")
        findings = scan_config(config)
        result = statuses_for(findings, "IAC-S3-002")
        self.assertEqual(result["aws_s3_bucket.encoded"], Status.UNKNOWN)

    def test_literal_json_policy_with_deny_passes(self):
        config = parse_directory(FIXTURES / "clean")
        findings = scan_config(config)
        result = statuses_for(findings, "IAC-S3-002")
        self.assertEqual(result["aws_s3_bucket.docs"], Status.PASS)


class TestS3DefaultEncryption(unittest.TestCase):
    def test_missing_encryption_config_fails(self):
        config = parse_directory(FIXTURES / "vulnerable")
        findings = scan_config(config)
        result = statuses_for(findings, "IAC-S3-003")
        # every vulnerable-fixture bucket lacks a server-side encryption resource
        for address, status in result.items():
            self.assertEqual(status, Status.FAIL, address)


class TestSecurityGroupAdminPort(unittest.TestCase):
    def test_ssh_open_to_the_world_fails(self):
        config = parse_directory(FIXTURES / "vulnerable")
        findings = scan_config(config)
        result = statuses_for(findings, "IAC-SG-001")
        self.assertEqual(result["aws_security_group.wide_open"], Status.FAIL)

    def test_all_ports_protocol_minus_one_fails(self):
        config = parse_directory(FIXTURES / "vulnerable")
        findings = scan_config(config)
        result = statuses_for(findings, "IAC-SG-001")
        self.assertEqual(result["aws_security_group.all_traffic"], Status.FAIL)

    def test_restricted_ssh_and_public_web_port_passes(self):
        config = parse_directory(FIXTURES / "clean")
        findings = scan_config(config)
        result = statuses_for(findings, "IAC-SG-001")
        # port 443 is open to 0.0.0.0/0 in the clean fixture — that is not an
        # admin port, so this must not be flagged. Only 22/3389 count.
        self.assertEqual(result["aws_security_group.web"], Status.PASS)


class TestEc2Imdsv2(unittest.TestCase):
    def test_missing_metadata_options_fails(self):
        config = parse_directory(FIXTURES / "vulnerable")
        findings = scan_config(config)
        result = statuses_for(findings, "IAC-EC2-001")
        self.assertEqual(result["aws_instance.legacy"], Status.FAIL)

    def test_http_tokens_optional_fails(self):
        config = parse_directory(FIXTURES / "vulnerable")
        findings = scan_config(config)
        result = statuses_for(findings, "IAC-EC2-001")
        self.assertEqual(result["aws_instance.optional_tokens"], Status.FAIL)

    def test_http_tokens_required_passes(self):
        config = parse_directory(FIXTURES / "clean")
        findings = scan_config(config)
        result = statuses_for(findings, "IAC-EC2-001")
        self.assertEqual(result["aws_instance.app"], Status.PASS)

    def test_variable_driven_http_tokens_is_unknown(self):
        config = parse_directory(FIXTURES / "unknown")
        findings = scan_config(config)
        result = statuses_for(findings, "IAC-EC2-001")
        self.assertEqual(result["aws_instance.parameterized"], Status.UNKNOWN)


if __name__ == "__main__":
    unittest.main()
