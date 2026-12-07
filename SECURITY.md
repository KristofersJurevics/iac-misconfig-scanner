# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub Security Advisories:
[open a private report](https://github.com/Saivignesh-1177/iac-misconfig-scanner/security/advisories/new)
(Security tab, then "Report a vulnerability"). Do not open a public issue for a suspected vulnerability.

A useful report has the commit or release you tested, the steps or input file that reproduce the problem,
and what you observed.

## Scope

This repository is a policy-as-code scanner for Terraform plans. It is a portfolio project, not a hosted service.

In scope:

- Code in `iacscan/`: a crafted plan JSON or suppressions file that crashes the scanner, makes it hang, or injects content into the SARIF output.
- A misconfiguration one of the 13 rules claims to catch but misses, or a way to suppress a finding without an expiry date and reason.

Out of scope:

- `examples/vulnerable/` is insecure on purpose.
- Gaps already listed under Limitations in the README (plan-only scanning, no cross-module references).

## What to expect

- An acknowledgement within 5 business days.
- A first assessment within 14 days, with a severity and a plan.
- A fix, or a written decision to accept the risk, published as a GitHub Security Advisory. You are credited
  unless you ask not to be.

Only the `main` branch and the latest release are supported. There is no bug bounty.
