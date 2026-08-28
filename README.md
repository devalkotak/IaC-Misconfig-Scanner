# 🚧 IaC Misconfig Scanner

CIS-Compliance-Checker asks whether a machine, right now, is configured
correctly. This tool asks the same question one step earlier: is the
Terraform that's about to *build* that machine already wrong, before a
single `apply` runs. Same policy-as-code idea, moved left.

It parses `.tf` files in a directory and evaluates each resource against
real CIS AWS Foundations Benchmark v3.0.0 requirements — the same version
[GRC-AWS-Lab](https://github.com/devalkotak/GRC-AWS-Lab) cites, on
purpose, so a control number here means the same thing there.

## What it checks

Five rules, each mapped to a real, version-pinned requirement:

| Rule | Resource | Requirement |
|---|---|---|
| `IAC-S3-001` | `aws_s3_bucket` | CIS AWS Foundations v3.0.0 — 2.1.4 (Block Public Access) |
| `IAC-S3-002` | `aws_s3_bucket` | CIS AWS Foundations v3.0.0 — 2.1.1 (TLS-enforcing bucket policy) |
| `IAC-S3-003` | `aws_s3_bucket` | Out of CIS scope — ISO 27001 A.8.24 (default encryption) |
| `IAC-SG-001` | `aws_security_group` | CIS AWS Foundations v3.0.0 — 5.2 (no admin port to `0.0.0.0/0`) |
| `IAC-EC2-001` | `aws_instance` | CIS AWS Foundations v3.0.0 — 5.6 (IMDSv2 required) |

Five rules is not a real CIS AWS Foundations coverage claim — there are
roughly 64 requirements in v3.0.0, and this project checks four of them
plus one that sits outside the benchmark entirely. `IAC-S3-003` is labeled
"out of CIS scope" rather than given a number it doesn't have, the same
honesty discipline GRC-AWS-Lab's control mapping applies to its own
out-of-scope findings.

## Three states, not two

Every check returns `PASS`, `FAIL`, or `UNKNOWN` — never a guess. `UNKNOWN`
means the relevant attribute is set from a variable, a data source, or an
HCL function call (`jsonencode(...)`) rather than a literal, and the
scanner has no Terraform state or provider to resolve it against. This is
the same discipline CIS-Compliance-Checker applies with `ERROR`: "can't
tell" and "non-compliant" are different findings, and folding one into
the other in either direction is how a compliance tool becomes untrustworthy.

```
$ iac-misconfig-scanner samples/grc-aws-lab-recreation
[FAIL] IAC-S3-001 aws_s3_bucket.employee_docs (HIGH)
       observed: aws_s3_bucket_public_access_block.employee_docs: block_public_acls=false, ...
[FAIL] IAC-S3-002 aws_s3_bucket.employee_docs (HIGH)
       observed: no aws_s3_bucket_policy resource references this bucket
[PASS] IAC-EC2-001 aws_instance.app (HIGH)
       observed: http_tokens = required
[PASS] IAC-S3-003 aws_s3_bucket.employee_docs (MEDIUM)
[PASS] IAC-SG-001 aws_security_group.private_sg (CRITICAL)
[PASS] IAC-SG-001 aws_security_group.web_sg (CRITICAL)
```

## Tested against real infrastructure, not just synthetic fixtures

GRC-AWS-Lab was built with raw AWS CLI in PowerShell, so there was no
`.tf` file to point this scanner at directly. `samples/grc-aws-lab-recreation/`
is a Terraform recreation of that environment's state as the manual
assessment found it, written from the risk register and control mapping,
not from memory — see the README in that directory for exactly which
source backs each line.

Run against it, the scanner reproduces both real findings the manual
assessment caught (the planted Block Public Access misconfiguration, and
the missing TLS-enforcing bucket policy) and confirms the three controls
the manual assessment recorded as passing (IMDSv2, the security group
scoping, and default encryption). `tests/test_sample_reproducibility.py`
pins this: the checked-in JSON and SARIF reports are diffed byte-for-byte
against a fresh run, so the claim above stays true as the code changes,
not just true the day it was written.

## What it can't see

- **Application-level findings are invisible.** GRC-AWS-Lab's actual
  Critical finding — the application enforcing no authentication — isn't
  a Terraform resource attribute. No config scanner catches it, which is
  the same scoping gap the manual assessment's own README calls out about
  CIS AWS Foundations itself.
- **`jsonencode(...)` and variable-driven attributes resolve to `UNKNOWN`,
  not a guess.** A bucket policy built with `jsonencode()` is extremely
  common in real Terraform and this scanner cannot evaluate it — only a
  literal string or heredoc JSON is checked. Re-running against
  `terraform show -json` on planned state would resolve this, and isn't
  implemented.
- **Only inline `ingress`/`egress` blocks on `aws_security_group` are
  checked.** The newer `aws_security_group_rule` / `aws_vpc_security_group_ingress_rule`
  resource types are a separate code path this scanner doesn't walk yet.
- **No line numbers in SARIF output.** `python-hcl2` is pinned below its
  8.x rewrite (see below) specifically because the 8.x API changes what
  `.load()` returns, but even the stable 4.x line used here doesn't
  surface source line numbers through the plain dict API — SARIF results
  anchor to the file, not the exact line. Reachability CVE Triage's SARIF
  output anchors to an exact line because its own parser tracks that
  during the AST walk; this scanner's parser doesn't have the equivalent
  yet.
- **A resource missing entirely is treated as non-compliant, not
  unknown.** No `aws_s3_bucket_public_access_block` block for a bucket
  fails `IAC-S3-001` rather than being skipped — deliberate, since a
  Terraform module reviewer cannot verify a control that was never even
  attempted, and silence would be indistinguishable from "not applicable."

## A real dependency gotcha, left in the README on purpose

`python-hcl2` shipped a rewrite in 8.x that returns raw parse-tree
strings (`'"data"'`, with the quote marks still attached) instead of
plain Python values from `hcl2.load()`. Every rule in this project
assumes clean values, so `pyproject.toml` pins `python-hcl2>=4.3,<5` —
the last major line with the API every existing example, blog post, and
Checkov/tfsec-adjacent tutorial online still assumes. Same lesson
GRC-AWS-Lab's own postmortem draws about pinning the CIS benchmark
version: an unpinned dependency is not a reference, it's a coin flip.

## Quick start

```bash
python -m pip install -e .
iac-misconfig-scanner path/to/terraform/dir --json-output report.json --sarif-output report.sarif.json
```

Exit code is `1` if any check fails, `0` otherwise. `--fail-on-unknown`
also fails the run on any unresolved check, for a stricter CI gate.

## Tests

`python -m unittest discover -s tests`. Per-rule fixtures for every
`PASS`/`FAIL`/`UNKNOWN` branch in `tests/fixtures/`, plus the
reproducibility test against the GRC-AWS-Lab recreation described above.
