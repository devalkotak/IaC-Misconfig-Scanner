import unittest
from pathlib import Path

from iac_misconfig_scanner.parser import is_unresolved_reference, parse_directory

FIXTURES = Path(__file__).parent / "fixtures"


class TestIsUnresolvedReference(unittest.TestCase):
    def test_literal_values_are_resolved(self):
        self.assertFalse(is_unresolved_reference(True))
        self.assertFalse(is_unresolved_reference(False))
        self.assertFalse(is_unresolved_reference("required"))
        self.assertFalse(is_unresolved_reference(22))
        self.assertFalse(is_unresolved_reference(["0.0.0.0/0"]))

    def test_interpolations_are_unresolved(self):
        self.assertTrue(is_unresolved_reference("${aws_s3_bucket.data.id}"))
        self.assertTrue(is_unresolved_reference("${var.block_public}"))
        self.assertTrue(is_unresolved_reference("${jsonencode({'a': 1})}"))


class TestParseDirectory(unittest.TestCase):
    def test_parses_clean_fixture(self):
        config = parse_directory(FIXTURES / "clean")
        self.assertEqual(config.parse_errors, [])
        types = {r.resource_type for r in config.resources}
        self.assertIn("aws_s3_bucket", types)
        self.assertIn("aws_security_group", types)
        self.assertIn("aws_instance", types)

    def test_find_resolves_by_type_and_name(self):
        config = parse_directory(FIXTURES / "clean")
        bucket = config.find("aws_s3_bucket", "docs")
        self.assertIsNotNone(bucket)
        self.assertEqual(bucket.address, "aws_s3_bucket.docs")

    def test_malformed_hcl_is_isolated_not_fatal(self):
        broken_dir = FIXTURES / "_malformed_scratch"
        broken_dir.mkdir(exist_ok=True)
        (broken_dir / "broken.tf").write_text("resource \"aws_s3_bucket\" \"x\" {\n  bucket = \n", encoding="utf-8")
        (broken_dir / "ok.tf").write_text(
            'resource "aws_instance" "y" {\n  ami = "ami-1"\n  instance_type = "t3.micro"\n}\n',
            encoding="utf-8",
        )
        try:
            config = parse_directory(broken_dir)
            self.assertEqual(len(config.parse_errors), 1)
            self.assertTrue(any("broken.tf" in err for err in config.parse_errors))
            self.assertEqual(len(config.resources), 1)
            self.assertEqual(config.resources[0].resource_type, "aws_instance")
        finally:
            (broken_dir / "broken.tf").unlink(missing_ok=True)
            (broken_dir / "ok.tf").unlink(missing_ok=True)
            broken_dir.rmdir()


if __name__ == "__main__":
    unittest.main()
