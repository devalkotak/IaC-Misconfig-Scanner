from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .report import build_report, format_terminal_summary, write_json
from .sarif import build_sarif
from .scanner import scan_directory


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="iac-misconfig-scanner",
        description="Parse Terraform in a directory and flag misconfigurations against "
        "CIS AWS Foundations Benchmark controls before deployment.",
    )
    parser.add_argument("directory", help="directory containing .tf files")
    parser.add_argument("--json-output", type=Path, default=None, help="write the JSON report here")
    parser.add_argument("--sarif-output", type=Path, default=None, help="write a SARIF 2.1.0 report here")
    parser.add_argument("--generated-at", default=None, help="override timestamp (used by tests for reproducible output)")
    parser.add_argument(
        "--fail-on-unknown",
        action="store_true",
        help="also exit non-zero if any check could not be resolved statically",
    )
    args = parser.parse_args(argv)

    if not Path(args.directory).is_dir():
        parser.error(f"not a directory: {args.directory}")

    config, findings = scan_directory(args.directory)
    report = build_report(
        directory=args.directory,
        config=config,
        findings=findings,
        generated_at=args.generated_at,
    )

    print(format_terminal_summary(report))

    if args.json_output:
        write_json(report, args.json_output)
    if args.sarif_output:
        write_json(build_sarif(report), args.sarif_output)

    if report["fail_count"] > 0:
        return 1
    if args.fail_on_unknown and report["unknown_count"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
