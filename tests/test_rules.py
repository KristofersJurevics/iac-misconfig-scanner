"""Every rule ships with at least one true positive and one true negative.

CASES maps rule ID -> (true-positive resources, true-negative resources). test_every_rule_has_cases
fails if a rule is added to the registry without both.
"""
import json
import unittest

from iacscan.rules import RULES

from .helpers import hits, r, plan

BPA_ALL = {"block_public_acls": True, "block_public_policy": True, "ignore_public_acls": True,
           "restrict_public_buckets": True}
BUCKET = r("aws_s3_bucket", "b", {"bucket": "acme-b"})


def policy(effect, action, resource):
    return json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": effect, "Action": action, "Resource": resource}]})


def nsg_rule(**kw):
    base = {"name": "x", "direction": "Inbound", "access": "Allow", "protocol": "Tcp",
            "destination_port_range": "22", "source_address_prefix": "*"}
    base.update(kw)
    return base


CASES = {
    "IAC-AWS-001": (
        [BUCKET],
        [BUCKET, r("aws_s3_bucket_public_access_block", "b", BPA_ALL, refs={"bucket": ["aws_s3_bucket.b.id", "aws_s3_bucket.b"]})],
    ),
    "IAC-AWS-002": (
        [r("aws_s3_bucket_acl", "a", {"acl": "public-read-write"})],
        [r("aws_s3_bucket_acl", "a", {"acl": "private"})],
    ),
    "IAC-AWS-003": (
        [r("aws_ebs_volume", "v", {"encrypted": False})],
        [r("aws_ebs_volume", "v", {"encrypted": True})],
    ),
    "IAC-AWS-004": (
        [r("aws_db_instance", "d", {"storage_encrypted": False})],
        [r("aws_db_instance", "d", {"storage_encrypted": True})],
    ),
    "IAC-AWS-005": (
        [r("aws_security_group_rule", "s", {"type": "ingress", "protocol": "tcp", "from_port": 3380,
                                             "to_port": 3390, "cidr_blocks": ["0.0.0.0/0"]}),
         r("aws_security_group_rule", "winrm", {"type": "ingress", "protocol": "tcp", "from_port": 5985,
                                                "to_port": 5985, "cidr_blocks": ["0.0.0.0/0"]})],
        [r("aws_security_group_rule", "s", {"type": "ingress", "protocol": "tcp", "from_port": 22,
                                             "to_port": 22, "cidr_blocks": ["10.0.0.0/8"]}),
         r("aws_security_group_rule", "winrm", {"type": "ingress", "protocol": "tcp", "from_port": 5985,
                                                "to_port": 5986, "cidr_blocks": ["10.0.0.0/8"]})],
    ),
    "IAC-AWS-006": (
        [r("aws_iam_role_policy", "p", {"policy": policy("Allow", ["*"], "*")})],
        [r("aws_iam_role_policy", "p", {"policy": policy("Allow", "s3:GetObject", "*")})],
    ),
    "IAC-AWS-007": (
        [r("aws_cloudtrail", "t", {"enable_logging": False, "is_multi_region_trail": True,
                                   "enable_log_file_validation": True})],
        [r("aws_cloudtrail", "t", {"enable_logging": True, "is_multi_region_trail": True,
                                   "enable_log_file_validation": True})],
    ),
    "IAC-AZ-001": (
        [r("azurerm_storage_account", "s", {"allow_nested_items_to_be_public": True})],
        [r("azurerm_storage_account", "s", {"allow_nested_items_to_be_public": False}),
         r("azurerm_storage_container", "c", {"container_access_type": "private"})],
    ),
    "IAC-AZ-002": (
        [r("azurerm_storage_account", "s", {"https_traffic_only_enabled": True, "min_tls_version": "TLS1_1"})],
        [r("azurerm_storage_account", "s", {"https_traffic_only_enabled": True, "min_tls_version": "TLS1_2"})],
    ),
    "IAC-AZ-003": (
        [r("azurerm_network_security_rule", "n", nsg_rule(destination_port_range="*")),
         r("azurerm_network_security_rule", "winrm", nsg_rule(destination_port_range="5985-5986",
                                                              source_address_prefix="Internet"))],
        [r("azurerm_network_security_rule", "n", nsg_rule(source_address_prefix="VirtualNetwork")),
         r("azurerm_network_security_rule", "winrm", nsg_rule(destination_port_range="5985-5986",
                                                              source_address_prefix="10.0.0.0/8"))],
    ),
    "IAC-AZ-004": (
        [r("azurerm_key_vault", "k", {"purge_protection_enabled": False})],
        [r("azurerm_key_vault", "k", {"purge_protection_enabled": True}),
         r("azurerm_monitor_diagnostic_setting", "d", {"enabled_log": [{"category_group": "audit"}]},
           refs={"target_resource_id": ["azurerm_key_vault.k.id"]})],
    ),
    "IAC-AZ-005": (
        [r("azurerm_key_vault", "k", {"purge_protection_enabled": True})],
        [r("azurerm_key_vault", "k", {"purge_protection_enabled": True}),
         r("azurerm_monitor_diagnostic_setting", "d", {"enabled_log": [{"category_group": "audit"}]},
           refs={"target_resource_id": ["azurerm_key_vault.k.id", "azurerm_key_vault.k"]})],
    ),
    "IAC-AZ-006": (
        [r("azurerm_mssql_firewall_rule", "f", {"start_ip_address": "0.0.0.0", "end_ip_address": "255.255.255.255"})],
        [r("azurerm_mssql_firewall_rule", "f", {"start_ip_address": "203.0.113.0", "end_ip_address": "203.0.113.255"})],
    ),
}


class RuleCases(unittest.TestCase):
    def test_every_rule_has_cases(self):
        self.assertEqual(set(CASES), {rule.id for rule in RULES})

    def test_true_positives(self):
        for rid, (tp, _) in CASES.items():
            with self.subTest(rule=rid):
                self.assertTrue(hits(rid, *tp), f"{rid} missed its true positive")

    def test_true_negatives(self):
        for rid, (_, tn) in CASES.items():
            with self.subTest(rule=rid):
                self.assertEqual(hits(rid, *tn), [], f"{rid} fired on its true negative")

    def test_rule_metadata(self):
        for rule in RULES:
            with self.subTest(rule=rule.id):
                self.assertIn(rule.severity, {"low", "medium", "high", "critical"})
                self.assertTrue(rule.rationale and rule.remediation)
                self.assertTrue(rule.cis, "CIS mapping required")
                self.assertTrue(rule.nist, "NIST 800-53 mapping required")


class RuleEdgeCases(unittest.TestCase):
    """Behaviour that is easy to get wrong, one assertion each."""

    def test_s3_bpa_linked_by_literal_bucket_name(self):
        # Existing bucket imported by name: no config reference, but the value matches.
        bpa = r("aws_s3_bucket_public_access_block", "b", {**BPA_ALL, "bucket": "acme-b"})
        self.assertEqual(hits("IAC-AWS-001", BUCKET, bpa), [])

    def test_s3_bpa_for_another_bucket_does_not_count(self):
        other = r("aws_s3_bucket", "other", {"bucket": "acme-other"})
        bpa = r("aws_s3_bucket_public_access_block", "o", BPA_ALL, refs={"bucket": ["aws_s3_bucket.other.id"]})
        self.assertEqual(hits("IAC-AWS-001", BUCKET, other, bpa), ["aws_s3_bucket.b"])

    def test_s3_account_level_block_covers_buckets(self):
        acct = r("aws_s3_account_public_access_block", "a", BPA_ALL)
        self.assertEqual(hits("IAC-AWS-001", BUCKET, acct), [])

    def test_s3_public_grant_to_all_users(self):
        acl = r("aws_s3_bucket_acl", "a", {"access_control_policy": [{"grant": [{
            "permission": "READ", "grantee": [{"type": "Group", "uri": "http://acs.amazonaws.com/groups/global/AllUsers"}]}]}]})
        self.assertEqual(hits("IAC-AWS-002", acl), ["aws_s3_bucket_acl.a"])

    def test_ebs_unknown_encryption_is_not_guessed(self):
        # `encrypted` omitted = unknown until apply (account default may encrypt). No finding.
        self.assertEqual(hits("IAC-AWS-003", r("aws_ebs_volume", "v", {"size": 10})), [])

    def test_ebs_instance_root_block_device(self):
        inst = r("aws_instance", "i", {"root_block_device": [{"encrypted": False}]})
        self.assertEqual(hits("IAC-AWS-003", inst), ["aws_instance.i"])

    def test_sg_winrm_all_resource_styles(self):
        rule = next(rule for rule in RULES if rule.id == "IAC-AWS-005")
        for port in (5985, 5986):
            ingress = {"protocol": "tcp", "from_port": port, "to_port": port, "cidr_blocks": ["0.0.0.0/0"]}
            resources = [r("aws_security_group", "inline", {"ingress": [ingress]}),
                         r("aws_security_group_rule", "rule", {**ingress, "type": "ingress"}),
                         r("aws_vpc_security_group_ingress_rule", "vpc", {
                             "ip_protocol": "tcp", "from_port": port, "to_port": port, "cidr_ipv6": "::/0"})]
            for resource in resources:
                with self.subTest(port=port, style=resource["type"]):
                    findings = list(rule.check(plan(resource)))
                    self.assertEqual(len(findings), 1)
                    self.assertIn(str(port), findings[0][1])
            private = r("aws_security_group_rule", "private", {**ingress, "type": "ingress",
                                                              "cidr_blocks": ["10.0.0.0/8"]})
            self.assertEqual(hits(rule.id, private), [])

    def test_nsg_winrm_range_and_private_source(self):
        rule = next(rule for rule in RULES if rule.id == "IAC-AZ-003")
        values = nsg_rule(destination_port_range="5985-5986", source_address_prefix="Internet")
        for resource in (r("azurerm_network_security_rule", "rule", values),
                         r("azurerm_network_security_group", "inline", {"security_rule": [values]})):
            with self.subTest(style=resource["type"]):
                findings = list(rule.check(plan(resource)))
                self.assertEqual(len(findings), 1)
                self.assertIn("5985, 5986", findings[0][1])
        private = r("azurerm_network_security_rule", "private", {**values, "source_address_prefix": "10.0.0.0/8"})
        self.assertEqual(hits(rule.id, private), [])

    def test_sg_all_traffic_protocol(self):
        sg = r("aws_security_group", "s", {"ingress": [{"protocol": "-1", "from_port": 0, "to_port": 0,
                                                         "cidr_blocks": [], "ipv6_cidr_blocks": ["::/0"]}]})
        self.assertEqual(hits("IAC-AWS-005", sg), ["aws_security_group.s"])

    def test_sg_https_open_is_fine(self):
        rule = r("aws_vpc_security_group_ingress_rule", "h", {"cidr_ipv4": "0.0.0.0/0", "ip_protocol": "tcp",
                                                              "from_port": 443, "to_port": 443})
        self.assertEqual(hits("IAC-AWS-005", rule), [])

    def test_sg_udp_on_22_not_flagged(self):
        rule = r("aws_security_group_rule", "u", {"type": "ingress", "protocol": "udp", "from_port": 22,
                                                  "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]})
        self.assertEqual(hits("IAC-AWS-005", rule), [])

    def test_iam_deny_star_is_fine(self):
        self.assertEqual(hits("IAC-AWS-006", r("aws_iam_policy", "p", {"policy": policy("Deny", "*", "*")})), [])

    def test_iam_star_on_scoped_resource_not_flagged(self):
        p = r("aws_iam_policy", "p", {"policy": policy("Allow", "*", "arn:aws:s3:::b/*")})
        self.assertEqual(hits("IAC-AWS-006", p), [])

    def test_iam_unknown_policy_is_skipped(self):
        self.assertEqual(hits("IAC-AWS-006", r("aws_iam_policy", "p", {})), [])

    def test_iam_role_inline_policy(self):
        role = r("aws_iam_role", "x", {"inline_policy": [{"name": "admin", "policy": policy("Allow", "*:*", ["*"])}]})
        self.assertEqual(hits("IAC-AWS-006", role), ["aws_iam_role.x"])

    def test_nsg_port_range_and_prefix_list(self):
        rule = r("azurerm_network_security_rule", "n", nsg_rule(destination_port_range="",
                                                                destination_port_ranges=["3000-3500"],
                                                                source_address_prefix="",
                                                                source_address_prefixes=["10.0.0.0/8", "0.0.0.0/0"]))
        self.assertEqual(hits("IAC-AZ-003", rule), ["azurerm_network_security_rule.n"])

    def test_nsg_deny_rule_ignored(self):
        self.assertEqual(hits("IAC-AZ-003", r("azurerm_network_security_rule", "n", nsg_rule(access="Deny"))), [])

    def test_nsg_inline_rules(self):
        nsg = r("azurerm_network_security_group", "g", {"security_rule": [nsg_rule(source_address_prefix="Internet")]})
        self.assertEqual(hits("IAC-AZ-003", nsg), ["azurerm_network_security_group.g"])

    def test_storage_container_public(self):
        c = r("azurerm_storage_container", "c", {"container_access_type": "container"})
        self.assertEqual(hits("IAC-AZ-001", c), ["azurerm_storage_container.c"])

    def test_storage_v3_https_attribute(self):
        s = r("azurerm_storage_account", "s", {"enable_https_traffic_only": False})
        self.assertEqual(hits("IAC-AZ-002", s), ["azurerm_storage_account.s"])

    def test_kv_diag_with_metrics_only(self):
        kv = r("azurerm_key_vault", "k", {})
        diag = r("azurerm_monitor_diagnostic_setting", "d", {"enabled_log": [], "metric": [{"category": "AllMetrics"}]},
                 refs={"target_resource_id": ["azurerm_key_vault.k.id"]})
        self.assertEqual(hits("IAC-AZ-005", kv, diag), ["azurerm_key_vault.k"])

    def test_kv_diag_for_other_vault_does_not_count(self):
        kv, other = r("azurerm_key_vault", "k", {}), r("azurerm_key_vault", "other", {})
        diag = r("azurerm_monitor_diagnostic_setting", "d", {"enabled_log": [{"category_group": "audit"}]},
                 refs={"target_resource_id": ["azurerm_key_vault.other.id"]})
        self.assertEqual(hits("IAC-AZ-005", kv, other, diag), ["azurerm_key_vault.k"])

    def test_sql_allow_azure_services_rule_not_flagged(self):
        f = r("azurerm_mssql_firewall_rule", "azure", {"start_ip_address": "0.0.0.0", "end_ip_address": "0.0.0.0"})
        self.assertEqual(hits("IAC-AZ-006", f), [])

    def test_module_resources_are_scanned_and_linked(self):
        b = r("aws_s3_bucket", "b", {"bucket": "m-b"}, module="module.storage")
        bpa = r("aws_s3_bucket_public_access_block", "b", BPA_ALL, refs={"bucket": ["aws_s3_bucket.b.id"]},
                module="module.storage")
        self.assertEqual(hits("IAC-AWS-001", b), ["module.storage.aws_s3_bucket.b"])
        self.assertEqual(hits("IAC-AWS-001", b, bpa), [])


if __name__ == "__main__":
    unittest.main()
