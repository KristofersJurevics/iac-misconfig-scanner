"""CLI.

  python -m iacscan tfplan.json                     text report
  python -m iacscan tfplan.json --format sarif -o iacscan.sarif
  python -m iacscan tfplan.json --suppressions iacscan-suppressions.json
  python -m iacscan --list-rules

Exit codes
  0  no unsuppressed finding at or above --fail-on
  1  at least one such finding, or any finding whose suppression has expired
  2  input error: unreadable plan, not Terraform JSON, malformed suppression
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from typing import List, Optional

from . import __version__, report, suppress
from .plan import PlanError, load_plan
from .rules import RULES, SEVERITIES, run_rules


def _list_rules() -> str:
    rows = [f"{r.id:12} {r.severity:9} {r.title}" for r in RULES]
    return "\n".join(rows) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="iacscan", description="Policy-as-code scanner for Terraform plan JSON")
    ap.add_argument("plans", nargs="*", help="output of `terraform show -json <planfile>`")
    ap.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    ap.add_argument("-o", "--output", help="write the report here instead of stdout")
    ap.add_argument("--fail-on", choices=SEVERITIES, default="low",
                    help="lowest severity that makes the exit code 1 (default: low)")
    ap.add_argument("--suppressions", help="JSON file with suppressions for untaggable resources")
    ap.add_argument("--today", help=argparse.SUPPRESS)  # fixed date for tests
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--version", action="version", version=f"iacscan {__version__}")
    args = ap.parse_args(argv)

    if args.list_rules:
        sys.stdout.write(_list_rules())
        return 0
    if not args.plans:
        ap.error("at least one plan file is required")

    errors: List[str] = []
    try:
        today = dt.date.fromisoformat(args.today) if args.today else dt.date.today()
    except ValueError:
        ap.error("--today must be YYYY-MM-DD")

    findings, sups, paths = [], [], []
    for p in args.plans:
        try:
            plan = load_plan(p)
        except PlanError as e:
            errors.append(str(e))
            continue
        paths.append(plan.path)
        findings += run_rules(plan)
        s, errs = suppress.from_tags(plan)
        sups += s
        errors += errs
    if args.suppressions:
        s, errs = suppress.from_file(args.suppressions)
        sups += s
        errors += errs
    warnings = suppress.apply(findings, sups, today)

    if args.format == "text":
        out = report.text(findings, paths)
    elif args.format == "json":
        out = json.dumps(report.as_json(findings, paths, warnings), indent=2) + "\n"
    else:
        out = json.dumps(report.sarif(findings), indent=2) + "\n"
    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(out)
    else:
        sys.stdout.write(out)

    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    for e in errors:
        print(f"error: {e}", file=sys.stderr)
    if errors:
        return 2
    threshold = report.ORDER[args.fail_on]
    active = [f for f in findings if not f.suppression]
    if any(f.expired_suppression for f in active) or any(report.ORDER[f.severity] >= threshold for f in active):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
