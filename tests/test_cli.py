"""Plan loading, suppressions, output formats, exit codes, examples and generated docs."""
import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from iacscan.__main__ import main
from iacscan.plan import PlanError, load_plan, parse_plan
from iacscan.rules import RULES, run_rules

from .helpers import plan_doc, r

ROOT = Path(__file__).resolve().parents[1]
VULN = str(ROOT / "examples" / "vulnerable" / "tfplan.json")
HARD = str(ROOT / "examples" / "hardened" / "tfplan.json")
OPEN_SG = r("aws_security_group_rule", "ssh", {"type": "ingress", "protocol": "tcp", "from_port": 22,
                                               "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]})


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(args))
    return code, out.getvalue(), err.getvalue()


class TempFiles(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, name, obj):
        p = self.tmp / name
        p.write_text(obj if isinstance(obj, str) else json.dumps(obj, indent=2), encoding="utf-8")
        return str(p)


class Examples(unittest.TestCase):
    def test_vulnerable_example_hits_every_rule(self):
        found = {f.rule_id for f in run_rules(load_plan(VULN))}
        self.assertEqual(found, {rule.id for rule in RULES})

    def test_hardened_example_is_clean(self):
        self.assertEqual(run_rules(load_plan(HARD)), [])

    def test_cli_exit_codes_on_examples(self):
        self.assertEqual(run_cli(VULN)[0], 1)
        self.assertEqual(run_cli(HARD)[0], 0)

    def test_examples_are_up_to_date(self):
        before = {p: Path(p).read_bytes() for p in (VULN, HARD)}
        subprocess.run([sys.executable, str(ROOT / "tools" / "build_examples.py")], check=True, capture_output=True)
        for p, data in before.items():
            self.assertEqual(Path(p).read_bytes(), data, f"{p} is stale. Run tools/build_examples.py")

    def test_source_parses_as_python_39(self):
        import ast
        for path in sorted(ROOT.rglob("*.py")):
            with self.subTest(path=path.name):
                ast.parse(path.read_text(encoding="utf-8"), feature_version=(3, 9))

    def test_controls_doc_is_up_to_date(self):
        res = subprocess.run([sys.executable, str(ROOT / "tools" / "gen_controls.py"), "--check"], capture_output=True)
        self.assertEqual(res.returncode, 0, res.stderr.decode())


class PlanLoading(TempFiles):
    def test_state_json_is_accepted(self):
        doc = {"format_version": "1.0", "values": {"root_module": {"resources": [
            {"address": "aws_ebs_volume.v", "mode": "managed", "type": "aws_ebs_volume", "name": "v",
             "values": {"encrypted": False}}]}}}
        self.assertEqual([f.rule_id for f in run_rules(parse_plan(doc))], ["IAC-AWS-003"])

    def test_data_sources_are_ignored(self):
        doc = plan_doc()
        doc["planned_values"]["root_module"]["resources"] = [
            {"address": "data.aws_ebs_volume.v", "mode": "data", "type": "aws_ebs_volume", "name": "v",
             "values": {"encrypted": False}}]
        self.assertEqual(run_rules(parse_plan(doc)), [])

    def test_not_a_plan(self):
        with self.assertRaises(PlanError):
            parse_plan({"resource": {}})

    def test_invalid_json_exits_2(self):
        code, _, err = run_cli(self.write("bad.json", "{not json"))
        self.assertEqual(code, 2)
        self.assertIn("invalid JSON", err)

    def test_missing_file_exits_2(self):
        self.assertEqual(run_cli(str(self.tmp / "nope.json"))[0], 2)

    def test_fail_on_threshold(self):
        p = self.write("p.json", plan_doc(r("aws_ebs_volume", "v", {"encrypted": False})))  # medium
        self.assertEqual(run_cli(p, "--fail-on", "high")[0], 0)
        self.assertEqual(run_cli(p, "--fail-on", "medium")[0], 1)

    def test_line_numbers_point_at_resource(self):
        plan = load_plan(VULN)
        line = plan.line_of("aws_iam_policy.ci_deploy")
        self.assertIn('"aws_iam_policy.ci_deploy"', plan.raw_text.splitlines()[line - 1])


class Suppressions(TempFiles):
    TODAY = "2026-12-07"

    def tagged(self, value, rule="IAC-AWS-003"):
        return self.write("p.json", plan_doc(r("aws_ebs_volume", "v", {
            "encrypted": False, "tags": {f"iacscan:suppress:{rule}": value}})))

    def test_valid_tag_suppresses(self):
        code, out, _ = run_cli(self.tagged("2027-01-31 Scratch volume, wiped nightly, ticket SEC-42"),
                               "--today", self.TODAY)
        self.assertEqual(code, 0)
        self.assertIn("0 finding(s), 1 suppressed", out)

    def test_expiry_day_is_still_valid(self):
        self.assertEqual(run_cli(self.tagged("2026-12-07 Scratch volume, wiped nightly"), "--today", self.TODAY)[0], 0)

    def test_expired_tag_fails_even_below_fail_on(self):
        code, out, _ = run_cli(self.tagged("2026-12-06 Scratch volume, wiped nightly"),
                               "--today", self.TODAY, "--fail-on", "critical")
        self.assertEqual(code, 1)
        self.assertIn("suppression expired 2026-12-06", out)

    def test_missing_justification_is_an_error(self):
        code, _, err = run_cli(self.tagged("2027-01-31"), "--today", self.TODAY)
        self.assertEqual(code, 2)
        self.assertIn("<YYYY-MM-DD> <justification>", err)

    def test_short_justification_is_an_error(self):
        self.assertEqual(run_cli(self.tagged("2027-01-31 ok"), "--today", self.TODAY)[0], 2)

    def test_bad_date_is_an_error(self):
        self.assertEqual(run_cli(self.tagged("2027-13-01 Scratch volume, wiped nightly"), "--today", self.TODAY)[0], 2)

    def test_unknown_rule_is_an_error(self):
        code, _, err = run_cli(self.tagged("2027-01-31 Scratch volume, wiped nightly", rule="IAC-AWS-999"),
                               "--today", self.TODAY)
        self.assertEqual(code, 2)
        self.assertIn("unknown rule", err)

    def test_tag_only_suppresses_its_own_rule(self):
        code, _, _ = run_cli(self.tagged("2027-01-31 Wrong rule on purpose here", rule="IAC-AWS-004"),
                             "--today", self.TODAY)
        self.assertEqual(code, 1)

    def test_suppressions_file_for_untaggable_resource(self):
        p = self.write("p.json", plan_doc(OPEN_SG))
        s = self.write("s.json", {"suppressions": [{
            "rule": "IAC-AWS-005", "resource": "aws_security_group_rule.ssh", "expires": "2027-02-01",
            "justification": "Break-glass rule, removed by INC-881 follow-up"}]})
        self.assertEqual(run_cli(p, "--suppressions", s, "--today", self.TODAY)[0], 0)

    def test_suppressions_file_missing_fields(self):
        p = self.write("p.json", plan_doc(OPEN_SG))
        s = self.write("s.json", {"suppressions": [{"rule": "IAC-AWS-005", "resource": "aws_security_group_rule.ssh",
                                                    "expires": "2027-02-01"}]})
        self.assertEqual(run_cli(p, "--suppressions", s, "--today", self.TODAY)[0], 2)

    def test_unused_suppression_warns(self):
        p = self.write("p.json", plan_doc())
        s = self.write("s.json", {"suppressions": [{"rule": "IAC-AWS-005", "resource": "aws_security_group_rule.gone",
                                                    "expires": "2027-02-01", "justification": "Left over from a removed rule"}]})
        code, _, err = run_cli(p, "--suppressions", s, "--today", self.TODAY)
        self.assertEqual(code, 0)
        self.assertIn("matched no finding", err)


class OutputFormats(TempFiles):
    def test_json_output(self):
        code, out, _ = run_cli(VULN, "--format", "json")
        doc = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(doc["summary"]["findings"], len(doc["findings"]))
        self.assertEqual({f["rule"] for f in doc["findings"]}, {rule.id for rule in RULES})

    def test_sarif_shape(self):
        out = self.tmp / "out.sarif"
        run_cli(VULN, "--format", "sarif", "-o", str(out))
        sarif = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        rule_ids = [x["id"] for x in run["tool"]["driver"]["rules"]]
        self.assertEqual(rule_ids, [rule.id for rule in RULES])
        for res in run["results"]:
            self.assertEqual(rule_ids[res["ruleIndex"]], res["ruleId"])
            self.assertIn(res["level"], {"note", "warning", "error"})
            loc = res["locations"][0]["physicalLocation"]
            self.assertGreater(loc["region"]["startLine"], 1)
        for rule in run["tool"]["driver"]["rules"]:
            self.assertIn("security-severity", rule["properties"])

    def test_sarif_marks_suppressed_results(self):
        p = self.write("p.json", plan_doc(r("aws_ebs_volume", "v", {
            "encrypted": False, "tags": {"iacscan:suppress:IAC-AWS-003": "2027-01-31 Scratch volume, wiped nightly"}})))
        code, out, _ = run_cli(p, "--format", "sarif", "--today", "2026-12-07")
        res = json.loads(out)["runs"][0]["results"]
        self.assertEqual(code, 0)
        self.assertEqual(res[0]["suppressions"][0]["kind"], "inSource")

    def test_list_rules(self):
        code, out, _ = run_cli("--list-rules")
        self.assertEqual(code, 0)
        self.assertEqual(len(out.strip().splitlines()), len(RULES))


if __name__ == "__main__":
    unittest.main()
