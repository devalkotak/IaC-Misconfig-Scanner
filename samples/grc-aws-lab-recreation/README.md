# GRC-AWS-Lab, recreated in Terraform

[GRC-AWS-Lab](https://github.com/devalkotak/GRC-AWS-Lab) was built with raw
AWS CLI in PowerShell, not Terraform — there was no `.tf` file to point
this scanner at. This directory is a Terraform recreation of that
environment's state **as it was found during the assessment**, written
from the risk register, the control mapping, and the infrastructure
runbook, not from memory. It exists to answer one question honestly: does
a static scan of the infrastructure-as-code equivalent catch the same
things the manual assessment caught by hand?

## What this recreates

Every resource and setting here traces to a specific source in the other
repo:

| This file | Recreates | Source |
|---|---|---|
| `s3.tf` | The bucket, with Block Public Access **disabled on all four flags** (the planted misconfiguration) and no bucket policy, but SSE-S3 encryption configured | `GRC-AWS-Lab/README.md` environment description; `risk-register/risk-register.csv` R-01; `control-mapping/control-mapping.csv` C-01, C-03 |
| `security_group.tf` | `web-sg` (22 from a single admin `/32`, 80/443 from `0.0.0.0/0`) and `private-sg` (default-deny) | `control-mapping/control-mapping.csv` C-04; `docs/01-infrastructure-runbook.md` |
| `ec2.tf` | The instance, with `metadata_options.http_tokens = "required"` (IMDSv2 enforced) | `control-mapping/control-mapping.csv` C-06 |

## Running it

```bash
iac-misconfig-scanner samples/grc-aws-lab-recreation --json-output result.json
```

## What the scanner found vs. what the manual assessment found

| Rule | This scanner | The manual assessment |
|---|---|---|
| `IAC-S3-001` (Block Public Access) | **FAIL** | R-01 / C-03 — High, later remediated |
| `IAC-S3-002` (TLS-enforcing bucket policy) | **FAIL** | C-01 — Fail, Not Remediated (R-12/R-15) |
| `IAC-S3-003` (default encryption) | **PASS** | Not a register finding — the bucket had SSE-S3 configured |
| `IAC-SG-001` (admin port not public) | **PASS** | C-04 — Pass (SSH scoped to a `/32`, not `0.0.0.0/0`) |
| `IAC-EC2-001` (IMDSv2 required) | **PASS** | C-06 — Pass |

Two real findings reproduced, three true negatives confirmed. The two
findings this scanner would have caught *before* the environment was ever
deployed — the whole reason a pre-deploy scanner earns its place next to
a post-deploy risk assessment rather than replacing it.

## What this scanner would **not** have caught

Everything in GRC-AWS-Lab's register that isn't a Terraform-expressible
setting: the application having no authentication (R-09, the actual
Critical), the stored XSS in `server.js` (R-10), the unhandled promise
rejection (R-18). A configuration scanner cannot see into application
code — that's the same scoping gap the manual assessment's own README
calls out about CIS AWS Foundations itself, one level down.
