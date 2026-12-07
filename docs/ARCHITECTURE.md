# Architecture

`iacscan` is a pipeline of four small stages over one input file. There is no daemon, no cache, no network
access and no third-party code. The longer notes, including design questions I expect, are in
[WALKTHROUGH.md](WALKTHROUGH.md).

```mermaid
flowchart LR
  tf[main.tf + variables] -->|terraform plan -out tfplan| tp[(tfplan)]
  tp -->|terraform show -json| pj[tfplan.json]
  pj --> load

  subgraph iacscan["iacscan (Python stdlib)"]
    load["plan.py<br/>load_plan(): planned_values or values<br/>walk child_modules<br/>collect configuration references"]
    rules["rules.py<br/>13 check functions<br/>RULES registry with CIS / NIST / ATT&CK"]
    sup["suppress.py<br/>tags iacscan:suppress:RULE<br/>--suppressions file<br/>expiry date + reason required"]
    rep["report.py<br/>text / JSON / SARIF 2.1.0"]
    load --> rules --> sup --> rep
  end

  rep --> term[terminal + exit code 0/1/2]
  rep --> sarif[iacscan.sarif] --> cs[GitHub code scanning]
  rules -. tools/gen_controls.py .-> docs[docs/controls.md]
```

## Stages

| Stage | File | Input | Output | Notes |
|---|---|---|---|---|
| Load | `iacscan/plan.py` | `terraform show -json` of a plan (or of state) | `Plan` with a flat list of `Resource` | Unknown-at-apply values are absent, and rules treat them as unknown, not as bad. References from the `configuration` section are kept per resource so that `linked()` can pair a bucket with its public access block even when the bucket ID is unknown. |
| Check | `iacscan/rules.py` | `Plan` | `Finding` list | One function per rule. Metadata (severity, rationale, remediation, mappings) sits next to the function in `RULES`. |
| Suppress | `iacscan/suppress.py` | findings, resource tags, optional JSON file, today's date | findings marked suppressed or expired, warnings | A malformed suppression exits 2. An expired one fails the run regardless of `--fail-on`. |
| Report | `iacscan/report.py` | findings | text, JSON or SARIF | SARIF locations point at the plan JSON because the plan has no `.tf` positions. |

## Exit codes

`0` nothing at or above `--fail-on`. `1` findings at or above it, or an expired suppression. `2` input error.

## What is generated and checked in CI

| File | Generator | CI check |
|---|---|---|
| `examples/vulnerable/tfplan.json`, `examples/hardened/tfplan.json` | `tools/build_examples.py` (hand-modelled plans) | regenerate, `git diff --exit-code` |
| `docs/controls.md` | `tools/gen_controls.py` from `RULES` | regenerate, `git diff --exit-code` |
| `examples/real-aws/*/tfplan.json` | `terraform plan` + `terraform show -json` with the real `hashicorp/aws` provider and mock credentials (see [examples/real-aws/README.md](../examples/real-aws/README.md)) | scanned in CI, expected finding counts asserted in `tests/test_real_plans.py` |
| `docs/demo/demo.svg` | `tools/render_demo.py docs/demo/demo.json`, which runs the real commands | not regenerated in CI; rerun by hand after output changes |

## Trust boundaries

The scanner reads one JSON file and optionally one suppressions file, both treated as untrusted. A file
that is unreadable, is not Terraform JSON, or has a malformed suppression exits 2 with a message. Finding
messages can quote attribute values from the plan (an ACL name, an NSG rule name), so treat the text and
SARIF output as carrying content from whoever wrote the Terraform.
