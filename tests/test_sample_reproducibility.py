"""Re-runs the scanner against the checked-in samples and diffs the
output byte-for-byte against sample_results/*.json — the same
reproducibility guarantee Reachability CVE Triage uses. If this fails,
either a rule's behavior changed or the checked-in sample was hand-edited;
either way, the mismatch should never be silently ignored.
"""

import json
import unittest
from pathlib import Path

from iac_misconfig_scanner.report import build_report
from iac_misconfig_scanner.sarif import build_sarif
from iac_misconfig_scanner.scanner import scan_directory

ROOT = Path(__file__).parent.parent
GENERATED_AT = "2026-08-28T00:00:00+00:00"


class TestGrcAwsLabRecreationIsReproducible(unittest.TestCase):
    def _current_report(self) -> dict:
        directory = ROOT / "samples" / "grc-aws-lab-recreation"
        config, findings = scan_directory(directory)
        return build_report(
            directory="samples/grc-aws-lab-recreation",
            config=config,
            findings=findings,
            generated_at=GENERATED_AT,
        )

    def test_json_report_matches_checked_in_sample(self):
        expected = json.loads((ROOT / "sample_results" / "grc-aws-lab-recreation.json").read_text(encoding="utf-8"))
        self.assertEqual(self._current_report(), expected)

    def test_sarif_matches_checked_in_sample(self):
        expected = json.loads(
            (ROOT / "sample_results" / "grc-aws-lab-recreation.sarif.json").read_text(encoding="utf-8")
        )
        self.assertEqual(build_sarif(self._current_report()), expected)

    def test_reproduces_the_two_real_findings_and_three_true_negatives(self):
        report = self._current_report()
        by_rule_and_resource = {
            (f["rule_id"], f["resource_address"]): f["status"] for f in report["findings"]
        }
        # The two findings the manual GRC-AWS-Lab assessment caught by hand.
        self.assertEqual(by_rule_and_resource[("IAC-S3-001", "aws_s3_bucket.employee_docs")], "FAIL")
        self.assertEqual(by_rule_and_resource[("IAC-S3-002", "aws_s3_bucket.employee_docs")], "FAIL")
        # The controls the manual assessment recorded as passing.
        self.assertEqual(by_rule_and_resource[("IAC-EC2-001", "aws_instance.app")], "PASS")
        self.assertEqual(by_rule_and_resource[("IAC-SG-001", "aws_security_group.web_sg")], "PASS")
        self.assertEqual(by_rule_and_resource[("IAC-S3-003", "aws_s3_bucket.employee_docs")], "PASS")


if __name__ == "__main__":
    unittest.main()
