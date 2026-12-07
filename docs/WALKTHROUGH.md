# Walkthrough

My notes on how `iacscan` is put together, the questions I expect about it, and how to extend it.

## How the code is organised

```
iacscan/
  __init__.py       version string
  plan.py           load plan/state JSON -> list of Resource; resolve config references; linked()
  rules.py          Rule and Finding dataclasses, helpers, 13 check functions, RULES registry, run_rules()
  suppress.py       read suppressions from tags and from a JSON file, validate, apply with expiry
  report.py         text, JSON and SARIF 2.1.0 output
  __main__.py       argparse CLI and exit codes
tools/
  build_examples.py writes examples/*/tfplan.json from Python lists
  gen_controls.py   writes docs/controls.md from RULES (--check for CI)
  render_demo.py    runs the demo commands and renders docs/demo/demo.svg
examples/
  vulnerable/       main.tf + tfplan.json, breaks every rule
  hardened/         main.tf + tfplan.json, clean
  real-aws/         AWS half of both, planned by real terraform + hashicorp/aws (mock credentials)
tests/
  helpers.py        r() and plan_doc() build minimal plans in memory
  test_rules.py     CASES: one true positive and one true negative per rule, plus edge cases
  test_cli.py       loading, suppressions, exit codes, output formats, generated files
  test_real_plans.py  expected findings on the real-provider plans
.github/workflows/ci.yml
```

Data flow for one run:

1. `__main__.main` calls `plan.load_plan(path)`. It reads the JSON and picks `planned_values` (plan) or
   `values` (state).
2. `parse_plan` walks `root_module` and every `child_modules` entry. Each managed resource becomes a
   `Resource` with its `values` and its module path with instance keys stripped (`module.net[0]` becomes
   `module.net`).
3. `_config_refs` walks the `configuration` tree, including `module_calls`, and records for each resource block
   which addresses each attribute references. Module-relative references get the module prefix so they compare
   with `Resource.config_address`.
4. `rules.run_rules` calls every `Rule.check(plan)`. A check yields `(resource, message)` pairs and
   `run_rules` turns them into `Finding` objects with the JSON line number.
5. `suppress.from_tags` and `suppress.from_file` build `Suppression` objects or error strings.
   `suppress.apply` marks findings as suppressed, or records an expired suppression on them.
6. `report.*` formats the result. `main` picks the exit code: 2 if there were input errors, 1 if any active
   finding is at or above `--fail-on` or has an expired suppression, else 0.

## Five design decisions I expect to be asked about

**1. Why scan the plan JSON and not the `.tf` files?**
The plan is what Terraform will actually do. Variables, `count`, `for_each`, locals and module inputs are already
evaluated. A `.tf` scanner has to guess at all of that or re-implement HCL evaluation. The cost is that a plan needs credentials, and findings point at the plan, not a source
line. In a pipeline the plan already exists, so I think the cost is worth paying.

**2. What happens with values that are unknown until apply?**
Terraform leaves them out of `planned_values` and marks them in `after_unknown`. My rules use `is False` /
`is True` checks, so a missing attribute never matches. Example: an EBS volume without `encrypted` might be
encrypted by the account default, so I do not flag it. `test_ebs_unknown_encryption_is_not_guessed` covers
this. I chose false negatives over false positives because a gate that cries wolf gets switched off.

**3. How do you know a public access block belongs to a bucket when the bucket id is unknown?**
`plan.linked()` tries two things. First, the `configuration` section keeps `references` for each expression even
when the value is unknown, so `bucket = aws_s3_bucket.logs.id` shows up as `["aws_s3_bucket.logs.id",
"aws_s3_bucket.logs"]`. I compare that with the bucket's config address. Second, for imported buckets the BPA's
`bucket` is a literal name, so I compare values. What it cannot do is follow a reference through a module output.
That is in the README limitations.

**4. Why tags for inline suppressions, and why must they expire?**
Plan JSON has no comments, so there is nowhere else on the resource to put them. Tags also reach the deployed
resource, so the exception is visible in the console. Expiry exists because suppression lists only ever grow.
An expired suppression fails the run regardless of `--fail-on`. A malformed one (bad date, no reason, unknown
rule) is exit 2, because silently ignoring a broken suppression would hide the mistake.

**5. Why these mappings, and why are some ATT&CK cells empty?**
CIS sections are pinned to AWS v3.0.0 and Azure v2.0.0 because CIS renumbers between versions. NIST is the
control the misconfiguration fails: SC-7 for exposed ports, AC-6 for wildcards, SC-28 for encryption at rest,
AU-2/AU-12 for logging. ATT&CK describes attacker behaviour. A public bucket maps to T1530 and open SSH to
T1133, but an unencrypted volume is not a technique, so I left it empty rather than force a mapping. If asked
about T1562.008 on IAC-AWS-007: a plan that sets `enable_logging = false` is the IaC form of that technique.

Other questions worth preparing: why stdlib only (no install step in CI, nothing to audit in the supply chain);
why `--fail-on low` is the default (a policy gate should fail on anything unless you decide otherwise); why the
SARIF has `security-severity` (GitHub uses it to sort alerts into critical/high/medium/low).

## Three extension exercises

**A. Add IAC-AWS-008: RDS instance publicly accessible.**
- In `rules.py`, write `check_rds_public(plan)` that yields for `aws_db_instance` where
  `r.get("publicly_accessible") is True`.
- Add a `Rule(...)` to `RULES`. CIS AWS v3.0.0 2.3.3, NIST SC-7. Think about whether an ATT&CK technique fits.
- Add a TP/TN pair to `CASES` in `tests/test_rules.py`. `test_every_rule_has_cases` fails until you do.
- Add a public instance to `VULNERABLE` in `tools/build_examples.py`, run it, then run `tools/gen_controls.py`.
  `test_vulnerable_example_hits_every_rule` checks the example still covers every rule.

**B. Make the management port list configurable.**
- Add `--mgmt-ports 22,3389,5985,5986` to the CLI.
- `MGMT_PORTS` is a module constant used by `_aws_rule_exposes` and `_nsg_rule_hit`. The clean way is to pass it
  through. Either give `Rule.check` an options argument, or set it on the `Plan` object before running the rules.
- Test: WinRM 5985 open to the internet is flagged only when the option includes it.

**C. Follow references through module outputs.**
- In real plans, `configuration.root_module.module_calls.<name>.module.outputs.<out>.expression.references`
  says what an output points at. A root reference like `module.storage.bucket_id` can be resolved to
  `module.storage.aws_s3_bucket.x`.
- Extend `_config_refs` to rewrite `module.<name>.<output>` references into the resource addresses behind them.
- Test with `plan_doc` by adding an `outputs` block to the module call. Then delete the cross-module line from
  the README limitations.

## Commands to re-run every demo

```bash
python -m unittest -v                                   # 54 tests
python -m iacscan examples/vulnerable/tfplan.json       # 17 findings, exit 1
python -m iacscan examples/hardened/tfplan.json         # 0 findings, exit 0
python -m iacscan examples/vulnerable/tfplan.json --format json
python -m iacscan examples/vulnerable/tfplan.json --format sarif -o vulnerable.sarif
python -m iacscan --list-rules
python tools/build_examples.py                          # rewrite the example plans
python tools/gen_controls.py                            # rewrite docs/controls.md
python tools/gen_controls.py --check                    # what CI runs
```

To try it on a real plan:

```bash
terraform init
terraform plan -out tfplan
terraform show -json tfplan > tfplan.json
python -m iacscan tfplan.json
```
