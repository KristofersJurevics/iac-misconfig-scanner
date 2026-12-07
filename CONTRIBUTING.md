# Contributing

Thanks for looking. This is a small scanner and I would like it to stay small and easy to review, so the
bar for a change is: it has a test, it does not add a runtime dependency, and it does not guess at values
Terraform does not know yet.

Everyone taking part is expected to follow the [Contributor Covenant 2.1](https://www.contributor-covenant.org/version/2/1/code_of_conduct/)
(see [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)).

## Dev setup

Python 3.9 or newer, standard library only. Nothing to install.

```bash
git clone https://github.com/Saivignesh-1177/iac-misconfig-scanner
cd iac-misconfig-scanner
python -m unittest -v                                # 54+ tests, a few seconds
python -m iacscan examples/vulnerable/tfplan.json    # 17 findings, exit 1
python -m iacscan examples/hardened/tfplan.json      # 0 findings, exit 0
```

CI also regenerates the example plans and `docs/controls.md` and fails on any diff, so run these before you push:

```bash
python tools/build_examples.py
python tools/gen_controls.py
git diff --exit-code
```

## Adding a rule

1. Write a `check_*` function in [`iacscan/rules.py`](iacscan/rules.py). It takes a `Plan` and yields
   `(resource, message)` pairs. Look at `check_ebs_unencrypted` for the smallest example and
   `check_s3_public_access_block` for one that links two resources.
2. Add a `Rule(...)` entry to `RULES` with the ID (`IAC-AWS-0NN` / `IAC-AZ-0NN`), severity, rationale,
   remediation, and CIS / NIST 800-53 / ATT&CK mappings. Leave ATT&CK empty if no technique honestly fits.
3. Add at least one true-positive and one true-negative resource to `CASES` in
   [`tests/test_rules.py`](tests/test_rules.py). `test_every_rule_has_cases` fails without both.
4. If the rule belongs in the demo, add a resource to `tools/build_examples.py` and the matching HCL to
   `examples/*/main.tf`, then regenerate.
5. Run `python tools/gen_controls.py` so `docs/controls.md` picks up the new rule.

Rules of thumb I follow:

- A value that is unknown at plan time is never treated as bad. Missing a finding is better than a false one.
- Messages say what is wrong on that resource, with the attribute name and value.
- No network calls, no new dependencies.

## Pull requests

Keep one change per PR, fill in the template, and say how you tested it. If you are changing behaviour on
real provider output, a trimmed `terraform show -json` fixture is the most useful thing you can include
(strip account IDs and names first).

## Security issues

Please do not open a public issue. See [SECURITY.md](SECURITY.md).
