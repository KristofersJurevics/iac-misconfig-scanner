"""Suppressions. Every one needs a rule ID, an expiry date and a written justification.

Inline, as a tag on the resource the finding is reported on:

    tags = {
      "iacscan:suppress:IAC-AWS-005" = "2027-03-31 Bastion SG. Source restricted upstream by WAF-1234"
    }

The tag key names the rule; the value is "<YYYY-MM-DD> <justification>". Tags are used because the
plan JSON carries no comments, and a tag also travels to the deployed resource, so the exception is
visible in the cloud console too.

For resources that cannot be tagged (aws_security_group_rule, azurerm_network_security_rule,
aws_iam_role_policy, ...) the same fields go in a JSON file passed with --suppressions:

    {"suppressions": [{"rule": "IAC-AZ-003", "resource": "azurerm_network_security_rule.ssh",
                       "expires": "2027-03-31", "justification": "..."}]}

Expired suppressions stop suppressing, and the finding then fails the run whatever --fail-on says.
Malformed suppressions (bad date, missing justification, unknown rule) are input errors: exit 2.
"""
from __future__ import annotations

import datetime as dt
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .plan import Plan
from .rules import RULES_BY_ID, Finding

TAG_PREFIX = "iacscan:suppress:"
MIN_JUSTIFICATION = 10
_VALUE = re.compile(r"^\s*(\d{4}-\d{2}-\d{2})\s+(.*\S)\s*$", re.S)


@dataclass
class Suppression:
    rule: str
    resource: str
    expires: dt.date
    justification: str
    source: str  # "tag" or the suppressions file path

    def as_dict(self) -> Dict[str, str]:
        return {"rule": self.rule, "resource": self.resource, "expires": self.expires.isoformat(),
                "justification": self.justification, "source": self.source}


def _validate(rule: str, resource: str, expires: str, justification: str, where: str
              ) -> Tuple[Optional[Suppression], Optional[str]]:
    if rule not in RULES_BY_ID:
        return None, f"{where}: unknown rule '{rule}'"
    try:
        date = dt.date.fromisoformat(str(expires))
    except ValueError:
        return None, f"{where}: expiry '{expires}' is not a YYYY-MM-DD date"
    justification = (justification or "").strip()
    if len(justification) < MIN_JUSTIFICATION:
        return None, f"{where}: justification is required (at least {MIN_JUSTIFICATION} characters)"
    src = "tag" if where.startswith("tag ") else where.split(":", 1)[0]
    return Suppression(rule, resource, date, justification, src), None


def from_tags(plan: Plan) -> Tuple[List[Suppression], List[str]]:
    out, errors = [], []
    for res in plan.resources:
        for key, value in res.tags().items():
            if not key.startswith(TAG_PREFIX):
                continue
            rule = key[len(TAG_PREFIX):]
            where = f"tag '{key}' on {res.address}"
            m = _VALUE.match(str(value or ""))
            if not m:
                errors.append(f"{where}: value must be '<YYYY-MM-DD> <justification>'")
                continue
            s, err = _validate(rule, res.address, m.group(1), m.group(2), where)
            out.append(s) if s else errors.append(err)
    return out, errors


def from_file(path: str) -> Tuple[List[Suppression], List[str]]:
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as e:
        return [], [f"{path}: cannot read suppressions file ({e})"]
    entries = doc.get("suppressions") if isinstance(doc, dict) else None
    if not isinstance(entries, list):
        return [], [f"{path}: expected an object with a 'suppressions' list"]
    out, errors = [], []
    for i, e in enumerate(entries):
        where = f"{path}: suppressions[{i}]"
        if not isinstance(e, dict) or not e.get("rule") or not e.get("resource"):
            errors.append(f"{where}: 'rule' and 'resource' are required")
            continue
        s, err = _validate(e["rule"], e["resource"], e.get("expires", ""), e.get("justification", ""), where)
        out.append(s) if s else errors.append(err)
    return out, errors


def apply(findings: List[Finding], suppressions: List[Suppression], today: dt.date) -> List[str]:
    """Mark suppressed findings in place. Returns warnings for suppressions that matched nothing."""
    used = set()
    for f in findings:
        for i, s in enumerate(suppressions):
            if s.rule == f.rule_id and s.resource == f.address:
                used.add(i)
                if s.expires < today:
                    f.expired_suppression = s.as_dict()
                else:
                    f.suppression = s.as_dict()
                    f.expired_suppression = None
                    break
    return [f"suppression for {s.rule} on {s.resource} ({s.source}) matched no finding"
            for i, s in enumerate(suppressions) if i not in used]
