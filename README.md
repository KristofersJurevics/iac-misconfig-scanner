# iacscan: IaC Misconfiguration Scanner

**Catch public buckets, open SSH/RDP, admin IAM policies and weakened audit logs in a Terraform plan before `apply`, with each finding mapped to CIS, NIST 800-53 and ATT&CK.**

[![ci](https://github.com/Saivignesh-1177/iac-misconfig-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Saivignesh-1177/iac-misconfig-scanner/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/Saivignesh-1177/iac-misconfig-scanner)](https://github.com/Saivignesh-1177/iac-misconfig-scanner/releases)
[![license](https://img.shields.io/github/license/Saivignesh-1177/iac-misconfig-scanner)](LICENSE)
![python](https://img.shields.io/badge/python-3.9%2B-blue)
![dependencies](https://img.shields.io/badge/dependencies-none%20(stdlib)-lightgrey)

<p align="center">
  <img src="docs/demo/demo.svg" alt="iacscan scanning a plan from a real terraform plan run: 9 findings on the vulnerable config, 0 on the hardened one" width="100%">
</p>

<sub>The animation above is rendered from a real run by [`tools/render_demo.py`](tools/render_demo.py) (spec in
[`docs/demo/demo.json`](docs/demo/demo.json)). The plans were produced by `terraform plan` with the
`hashicorp/aws` 5.100.0 provider and mock credentials; see [`examples/real-aws/`](examples/real-aws).</sub>

## Quickstart (about a minute)

Python 3.9 or newer. Standard library only, so there is nothing to `pip install`.

```bash
git clone https://github.com/Saivignesh-1177/iac-misconfig-scanner
cd iac-misconfig-scanner
python -m iacscan examples/vulnerable/tfplan.json    # 17 findings across all 13 rules, exit code 1
python -m iacscan examples/hardened/tfplan.json      # 0 findings, exit code 0
python -m unittest                                   # 58 tests
```

On your own Terraform:

```bash
terraform plan -out tfplan
terraform show -json tfplan > tfplan.json
python -m iacscan tfplan.json --format sarif -o iacscan.sarif
```

## Results

Measured on 2026-12-07 with Python 3.13 on Windows 11, from a fresh clone. Command for each row:
`python -m iacscan <plan> --format json` (and `--format sarif` for the SARIF column).

| Plan | Source | Findings | critical / high / medium | Rules hit | SARIF results | Exit | Wall time |
|---|---|---|---|---|---|---|---|
| `examples/vulnerable/tfplan.json` | hand-modelled, AWS + Azure | 17 | 2 / 10 / 5 | 13 of 13 | 17 | 1 | 0.4 s |
| `examples/hardened/tfplan.json` | hand-modelled, AWS + Azure | 0 | 0 / 0 / 0 | 0 | 0 | 0 | 0.4 s |
| `examples/real-aws/vulnerable/tfplan.json` | real `terraform plan`, hashicorp/aws 5.100.0 | 9 | 2 / 5 / 2 | 7 of 7 AWS | 9 | 1 | 0.5 s |
| `examples/real-aws/hardened/tfplan.json` | real `terraform plan`, includes a child module | 0 | 0 / 0 / 0 | 0 | 0 | 0 | 0.8 s |

- The real AWS plan gives exactly the same 9 AWS findings as the hand-modelled plan of the same HCL, which is
  the check I wanted on my model of the plan format. `tests/test_real_plans.py` pins that result in CI.
- Unit tests: 58, run in about 3 s (`python -m unittest`). Every rule has at least one true-positive and one
  true-negative case, enforced by a test.
- Wall time is the whole process, mostly Python start-up. These plans have 9 to 16 resources; I have not
  measured large plans.

## Why this exists

Most cloud breaches I have read about start with a configuration choice, not an exploit: a public bucket,
SSH open to the internet, an admin policy on a CI role, a trail that was turned off. If the infrastructure is
in Terraform, those choices are visible in the plan before anything is created. `iacscan` reads the plan,
checks it against 13 rules for AWS and Azure, and reports in text, JSON or SARIF so the findings show up in
GitHub code scanning.

I wrote it to have a scanner I could read end to end in an afternoon: one Python function per rule, the
control mapping next to the check, no guessing about values Terraform does not know yet, and exceptions that
expire instead of piling up.

## How it works

```mermaid
flowchart LR
  tf[main.tf] -->|terraform plan + show -json| pj[tfplan.json]
  pj --> load[plan.py: load, walk modules, keep config references]
  load --> rules[rules.py: 13 checks + CIS / NIST / ATT&CK]
  rules --> sup[suppress.py: tags or file, expiry + reason]
  sup --> rep[report.py]
  rep --> out[text / JSON / SARIF + exit code]
  classDef accent stroke:#d9480f,stroke-width:2px;
  class rules accent;
```

More detail, including what is generated and checked in CI, in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
and [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md).

## Design choices

| Choice | Why | Tradeoff |
|---|---|---|
| Scan `terraform show -json` output, not `.tf` files | The plan has variables, locals, `for_each` and module inputs already resolved. Parsing HCL myself would mean re-implementing Terraform's evaluator, or taking a dependency. | You need a `terraform plan` first, which needs provider credentials. Findings point at the plan JSON, not at a line in a `.tf` file. |
| Values unknown at plan time are never guessed | If `encrypted` is not set on an EBS volume, the account default decides. I would rather miss that than report something that may be false. | Some real problems only show up after apply. |
| Link resources through `configuration` references | A public access block usually points at `aws_s3_bucket.x.id`, which is unknown until apply. The reference in the configuration section is still there, so I match on that, and on literal values for imported resources. | References that go through module outputs are not followed (see Limitations). |
| Suppressions need an expiry date and a written reason | An ignore list with no end date only grows. A suppression that expires fails the run whatever `--fail-on` says, so somebody has to look at it again. | Teams have to renew exceptions, which is the point. |
| Inline suppressions are resource tags | Plan JSON has no comments. A tag survives into the plan and also into the cloud console, so the exception is visible on the resource itself. | Some resources cannot be tagged. Those use a `--suppressions` JSON file with the same required fields. |
| One Python function per rule, metadata next to it | A reviewer can read the check and its CIS / NIST / ATT&CK mapping in one place. `docs/controls.md` is generated from the same registry. | No rule DSL, so non-Python users cannot add rules without code. |

## Rules

| Rule | Severity | What it flags | CIS | NIST 800-53 | ATT&CK |
|---|---|---|---|---|---|
| IAC-AWS-001 | high | S3 bucket without all four Block Public Access settings (account-level block counts) | AWS 2.1.4 | AC-3, AC-21, SC-7 | T1530 |
| IAC-AWS-002 | critical | S3 canned ACL `public-read` / `public-read-write` / `authenticated-read`, or a grant to AllUsers | AWS 2.1.4 | AC-3, AC-6 | T1530 |
| IAC-AWS-003 | medium | EBS volume or instance block device with `encrypted = false` | AWS 2.2.1 | SC-28 | - |
| IAC-AWS-004 | medium | RDS instance or cluster with `storage_encrypted = false` | AWS 2.3.1 | SC-28 | - |
| IAC-AWS-005 | high | Security group ingress from `0.0.0.0/0` or `::/0` to 22, 3389, 5985 or 5986 (three resource styles) | AWS 5.2, 5.3 | SC-7, AC-17 | T1133 |
| IAC-AWS-006 | critical | IAM policy statement allowing Action `*` on Resource `*` | AWS 1.16 | AC-6 | T1078.004 |
| IAC-AWS-007 | high | CloudTrail with logging off, single-region, or no log file validation | AWS 3.1, 3.2 | AU-2, AU-9, AU-12 | T1562.008 |
| IAC-AZ-001 | high | Storage account allows public nested items, or container access type `blob` / `container` | Azure 3.7 | AC-3, SC-7 | T1530 |
| IAC-AZ-002 | medium | Storage account allows HTTP or TLS below 1.2 | Azure 3.1, 3.15 | SC-8 | T1557 |
| IAC-AZ-003 | high | NSG rule allowing `*` / `Internet` / `0.0.0.0/0` inbound to 22, 3389, 5985 or 5986 | Azure 6.1, 6.2 | SC-7, AC-17 | T1133 |
| IAC-AZ-004 | medium | Key Vault with `purge_protection_enabled = false` | Azure 8.5 | CP-9, SC-12 | T1485 |
| IAC-AZ-005 | medium | Key Vault with no diagnostic setting, or one that sends metrics only | Azure 5.1.5 | AU-2, AU-12 | - |
| IAC-AZ-006 | high | Azure SQL firewall rule covering a /8 or wider (e.g. 0.0.0.0-255.255.255.255) | Azure 4.1.2 | SC-7, AC-3 | - |

CIS sections are from CIS AWS Foundations Benchmark v3.0.0 and CIS Microsoft Azure Foundations Benchmark v2.0.0.
CIS renumbers sections between releases, so check them against the version your auditors use. I left ATT&CK
empty where no technique honestly fits. Encryption at rest and missing logs are hygiene gaps, not attacker
behaviour. The rationale and fix for each rule are in [`docs/controls.md`](docs/controls.md), which is
generated by `tools/gen_controls.py` and never edited by hand.

## Full demo output

[`examples/vulnerable/`](examples/vulnerable) breaks every rule. [`examples/hardened/`](examples/hardened) is the
fixed version. Each folder has the `main.tf` and the `tfplan.json` that models it.

```
$ python -m iacscan examples/vulnerable/tfplan.json
examples/vulnerable/tfplan.json: 17 finding(s), 0 suppressed
  CRITICAL IAC-AWS-002 aws_s3_bucket.public_assets
           Canned ACL 'public-read' grants access to everyone (or every AWS account).
  CRITICAL IAC-AWS-006 aws_iam_policy.ci_deploy
           Statement 0 allows Action '*' on Resource '*' (full administrator).
  HIGH     IAC-AWS-001 aws_s3_bucket.logs
           Public access block is attached but these settings are not true: block_public_policy, restrict_public_buckets.
  HIGH     IAC-AWS-001 aws_s3_bucket.public_assets
           No aws_s3_bucket_public_access_block is attached to this bucket.
  HIGH     IAC-AWS-005 aws_security_group.admin
           Ingress from 0.0.0.0/0 to port(s) 22.
  HIGH     IAC-AWS-005 aws_vpc_security_group_ingress_rule.rdp
           Ingress from 0.0.0.0/0 to port(s) 3389.
  HIGH     IAC-AWS-007 aws_cloudtrail.main
           Trail is weakened: is_multi_region_trail = false, enable_log_file_validation = false.
  HIGH     IAC-AZ-001  azurerm_storage_account.data
           allow_nested_items_to_be_public = true lets containers be made anonymously readable.
  HIGH     IAC-AZ-001  azurerm_storage_container.reports
           container_access_type = 'blob' allows anonymous reads.
  HIGH     IAC-AZ-003  azurerm_network_security_group.web
           Rule 'ssh' allows inbound from '*' to port(s) 22.
  HIGH     IAC-AZ-003  azurerm_network_security_rule.rdp
           Rule 'rdp' allows inbound from 'Internet' to port(s) 3389.
  HIGH     IAC-AZ-006  azurerm_mssql_firewall_rule.anywhere
           Firewall rule allows 0.0.0.0 - 255.255.255.255.
  MEDIUM   IAC-AWS-003 aws_ebs_volume.data
           EBS volume is created with encrypted = false.
  MEDIUM   IAC-AWS-004 aws_db_instance.orders
           storage_encrypted = false. RDS encryption cannot be turned on after creation without a snapshot restore.
  MEDIUM   IAC-AZ-002  azurerm_storage_account.data
           Insecure transport allowed: https_traffic_only_enabled = false, min_tls_version = TLS1_0.
  MEDIUM   IAC-AZ-004  azurerm_key_vault.app
           purge_protection_enabled = false. A deleted vault and its keys can be purged before the retention period ends.
  MEDIUM   IAC-AZ-005  azurerm_key_vault.app
           No azurerm_monitor_diagnostic_setting targets this vault, so AuditEvent logs are not kept.
$ echo $?
1
$ python -m iacscan examples/hardened/tfplan.json
examples/hardened/tfplan.json: 0 finding(s), 0 suppressed
$ echo $?
0
```

The `aws_s3_bucket.logs` finding is the case I care most about. Its public access block exists and points at the
bucket only through `aws_s3_bucket.logs.id`, which is unknown in the plan. The scanner still pairs them through
the configuration reference and reports the two settings that are off. In the hardened plan the security group
sits inside `module.network`, which checks that child modules are scanned.

Suppressions, on a small scratch plan (path shortened):

```
$ python -m iacscan tfplan.json --today 2026-12-07
tfplan.json: 1 finding(s), 1 suppressed
  HIGH     IAC-AWS-005 aws_security_group.bastion
           Ingress from 0.0.0.0/0 to port(s) 22.
           suppression expired 2026-11-30: Vendor migration window, ticket CHG-2291
  suppressed IAC-AWS-003 aws_ebs_volume.scratch until 2027-03-31: CI scratch disk, holds no customer data, wiped per job
$ echo $?
1
```

## Usage

```bash
python -m iacscan tfplan.json                                  # text, exit 1 on any finding
python -m iacscan tfplan.json --fail-on high                   # only high and critical fail the run
python -m iacscan tfplan.json --format sarif -o iacscan.sarif  # for github/codeql-action/upload-sarif
python -m iacscan tfplan.json --format json
python -m iacscan tfplan.json --suppressions iacscan-suppressions.json
python -m iacscan --list-rules
python -m unittest -v
```

Exit codes: `0` nothing at or above `--fail-on`. `1` findings at or above it, or any finding whose suppression
has expired. `2` input error: unreadable file, not Terraform JSON, or a malformed suppression.

### Suppressing a finding

As a tag on the resource the finding is reported on. The key names the rule. The value is the expiry date and
the reason, at least 10 characters:

```hcl
tags = {
  "iacscan:suppress:IAC-AWS-005" = "2027-03-31 Bastion SG, source restricted upstream by WAF, ticket SEC-1234"
}
```

For resources without tags (`aws_security_group_rule`, `azurerm_network_security_rule`, `aws_iam_role_policy`):

```json
{"suppressions": [{"rule": "IAC-AZ-003", "resource": "azurerm_network_security_rule.ssh",
                   "expires": "2027-03-31", "justification": "Break-glass rule, removal tracked in CHG-2291"}]}
```

A suppression is valid through its expiry date. An unknown rule ID, a bad date or a missing reason exits 2. A
suppression that matches no finding prints a warning so stale entries get cleaned up.

## How it compares

There are mature open-source scanners for this. Facts below are from their public docs and are meant as
scope differences, not a scorecard.

| | iacscan | Checkov | Trivy (`trivy config`) | KICS |
|---|---|---|---|---|
| Terraform input | plan JSON only | HCL and plan JSON | HCL and plan JSON | HCL (plus many other IaC formats) |
| Other formats | none | CloudFormation, Kubernetes, Helm, Dockerfile, more | Kubernetes, Dockerfile, CloudFormation, more | CloudFormation, Kubernetes, Ansible, Dockerfile, more |
| Built-in checks | 13 (AWS, Azure) | hundreds | hundreds (tfsec's checks moved here) | hundreds |
| How checks are written | Python functions | Python or YAML | Rego | Rego |
| Install | none, stdlib Python | `pip install checkov` | single binary | binary or container |
| SARIF output | yes | yes | yes | yes |

What iacscan does differently, on purpose: it only reads the plan (resolved variables, `for_each`, module
inputs), it never reports a value Terraform marks unknown, every rule carries a CIS / NIST 800-53 / ATT&CK
mapping in the same place as the check, and a suppression without an expiry date and a written reason is
rejected.

## When not to use it

- **You want coverage.** 13 rules is a teaching-sized pack. For a real pipeline, Checkov or Trivy will catch
  far more, across more providers and formats.
- **You cannot run `terraform plan` in CI.** A plan needs provider credentials. HCL scanners work on the
  source alone.
- **You need live posture.** This sees the plan, not what changed in the console after apply. That is a CSPM
  job (for example Prowler against a real account).
- **You need findings annotated on `.tf` lines in pull requests.** SARIF locations point at the plan JSON.
- **You run Azure and want a gate today.** The Azure rules are tested only against hand-modelled plans, not
  against real azurerm provider output yet.

## Limitations

- **The main example plans are hand-built, not captured from `terraform plan`.** `tools/build_examples.py`
  writes them in the `format_version` 1.2 layout (planned_values, resource_changes, configuration). Real
  provider output can carry attributes or defaults that differ from mine. The AWS half now also has plans from
  real `terraform plan` runs ([`examples/real-aws/`](examples/real-aws), hashicorp/aws 5.100.0, mock
  credentials), and they give the same findings. The Azure half has not been checked against real azurerm
  output, because the azurerm provider wants credentials even to plan.
- **Plan only, not live state.** Something changed in the console after apply is invisible. That is a CSPM job.
- **No cross-module references.** If a public access block lives in a different module from its bucket and is
  wired through module outputs, the link is not followed and IAC-AWS-001 will report the bucket. Use a
  suppression or keep the pair in one module.
- **Context outside the plan is not seen.** A CloudTrail organization trail, an Azure Policy that deploys
  diagnostic settings, or an SCP that blocks public buckets all live elsewhere. Rules that look for a missing
  companion resource (IAC-AWS-001, IAC-AZ-005) will report in those setups.
- **IAM is pattern matching, not evaluation.** It catches `*` on `*`. It does not catch `NotAction`,
  `iam:PassRole` escalation paths, or `s3:*` on a bucket policy. Policies from `data.aws_iam_policy_document`
  are only checked when their JSON is known at plan time.
- **Management ports are SSH (22), RDP (3389) and WinRM (5985/5986).** Database ports and Kubernetes API are not covered.
- **SARIF locations point at the plan JSON,** since the plan has no source positions. Line numbers are only
  useful when the JSON is pretty-printed; `terraform show -json` writes one line. I have not checked how GitHub
  displays results whose plan file is not committed, or whether it honours SARIF `suppressions`.
- **CI runs on the runner's Python 3.12 only.** The code is written for 3.9+ and the test suite checks it
  parses under the 3.9 grammar, but no 3.9 interpreter runs it in CI.

## Next steps

- [x] Run against real plans from the AWS provider and keep them as fixtures (`examples/real-aws/`)
- [ ] Same for the azurerm provider
- [ ] Follow references through module outputs
- [ ] Map findings back to `.tf` file and line using `terraform show -json` plus a light HCL block index
- [ ] Rules for KMS key rotation, RDS public access, AKS API server exposure

## Contributing

Bug reports, rule ideas and fixtures from real provider output are all welcome. See
[CONTRIBUTING.md](CONTRIBUTING.md) for setup and how to add a rule, and the
[good first issues](https://github.com/Saivignesh-1177/iac-misconfig-scanner/labels/good%20first%20issue)
for places to start. Security problems: [SECURITY.md](SECURITY.md).

Regenerating the demo animation after an output change: `python tools/render_demo.py docs/demo/demo.json`.

MIT licensed.
