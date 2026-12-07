"""Scan plans produced by real `terraform plan` runs (hashicorp/aws provider, mock credentials).

The hand-built plans in examples/vulnerable and examples/hardened are shaped like provider output.
These two were captured from Terraform itself, so they catch drift between my model of the plan
format and what the provider actually writes. See examples/real-aws/README.md for how they were made.
"""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REAL = ROOT / "examples" / "real-aws"

EXPECTED_VULNERABLE = sorted([
    ("IAC-AWS-001", "aws_s3_bucket.logs"),
    ("IAC-AWS-001", "aws_s3_bucket.public_assets"),
    ("IAC-AWS-002", "aws_s3_bucket.public_assets"),
    ("IAC-AWS-003", "aws_ebs_volume.data"),
    ("IAC-AWS-004", "aws_db_instance.orders"),
    ("IAC-AWS-005", "aws_security_group.admin"),
    ("IAC-AWS-005", "aws_vpc_security_group_ingress_rule.rdp"),
    ("IAC-AWS-006", "aws_iam_policy.ci_deploy"),
    ("IAC-AWS-007", "aws_cloudtrail.main"),
])


def scan(path):
    p = subprocess.run([sys.executable, "-m", "iacscan", str(path), "--format", "json"],
                       cwd=ROOT, capture_output=True, text=True)
    return p.returncode, json.loads(p.stdout)


class RealPlanTests(unittest.TestCase):
    def test_plans_come_from_terraform(self):
        for name in ("vulnerable", "hardened"):
            doc = json.loads((REAL / name / "tfplan.json").read_text(encoding="utf-8"))
            self.assertIn("terraform_version", doc)
            self.assertIn("resource_changes", doc)
            providers = {r["provider_name"] for r in doc["resource_changes"]}
            self.assertEqual(providers, {"registry.terraform.io/hashicorp/aws"})

    def test_vulnerable_real_plan(self):
        code, out = scan(REAL / "vulnerable" / "tfplan.json")
        self.assertEqual(code, 1)
        got = sorted((f["rule"], f["resource"]) for f in out["findings"])
        self.assertEqual(got, EXPECTED_VULNERABLE)

    def test_hardened_real_plan_is_clean(self):
        code, out = scan(REAL / "hardened" / "tfplan.json")
        self.assertEqual(code, 0)
        self.assertEqual(out["findings"], [])

    def test_hardened_real_plan_has_child_module(self):
        doc = json.loads((REAL / "hardened" / "tfplan.json").read_text(encoding="utf-8"))
        addrs = [r["address"] for r in doc["resource_changes"]]
        self.assertIn("module.network.aws_security_group.admin", addrs)


if __name__ == "__main__":
    unittest.main()
