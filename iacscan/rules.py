"""The rule pack. Each rule is metadata plus one check function over a parsed plan.

Mapping conventions
  cis    : section numbers from CIS AWS Foundations Benchmark v3.0.0 and CIS Microsoft Azure
           Foundations Benchmark v2.0.0. Sections get renumbered between benchmark releases.
  nist   : NIST SP 800-53 Rev. 5 base controls.
  attack : MITRE ATT&CK Enterprise technique IDs. Left empty where no technique honestly fits
           (encryption at rest and missing logging are hygiene gaps, not adversary behaviour).
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from .plan import Plan, Resource, linked

SEVERITIES = ("low", "medium", "high", "critical")
MGMT_PORTS = (22, 3389, 5985, 5986)
OPEN_CIDRS = {"0.0.0.0/0", "::/0"}
AZ_ANY_SOURCES = {"*", "0.0.0.0", "0.0.0.0/0", "::/0", "internet", "any"}

Hit = Tuple[Resource, str]  # (resource the finding is reported on, specific message)


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    provider: str
    resource_types: Tuple[str, ...]
    rationale: str
    remediation: str
    check: Callable[[Plan], Iterable[Hit]]
    cis: Tuple[str, ...] = ()
    nist: Tuple[str, ...] = ()
    attack: Tuple[str, ...] = ()


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    address: str
    resource_type: str
    message: str
    plan_path: str
    line: int = 1
    suppression: Optional[Dict[str, Any]] = field(default=None)  # set when suppressed
    expired_suppression: Optional[Dict[str, Any]] = field(default=None)


# --------------------------------------------------------------------------------------------- helpers

def _is_true(v: Any) -> bool:
    return v is True


def _as_list(v: Any) -> List[Any]:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _port_in_range(port: int, lo: Any, hi: Any) -> bool:
    try:
        return int(lo) <= port <= int(hi)
    except (TypeError, ValueError):
        return False


def _aws_rule_exposes(protocol: Any, from_port: Any, to_port: Any) -> List[int]:
    """Management ports covered by one AWS ingress rule (protocol "-1" means all traffic)."""
    proto = str(protocol).lower() if protocol is not None else ""
    if proto in ("-1", "all"):
        return list(MGMT_PORTS)
    if proto not in ("tcp", "6"):
        return []
    return [p for p in MGMT_PORTS if _port_in_range(p, from_port, to_port)]


def _az_port_spec_covers(spec: str, port: int) -> bool:
    spec = str(spec).strip()
    if spec == "*":
        return True
    if "-" in spec:
        lo, _, hi = spec.partition("-")
        return _port_in_range(port, lo, hi)
    return spec == str(port)


# --------------------------------------------------------------------------------------------- AWS

def check_s3_public_access_block(plan: Plan) -> Iterable[Hit]:
    flags = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
    for acct in plan.of_type("aws_s3_account_public_access_block"):
        if all(_is_true(acct.get(f)) for f in flags):
            return  # account-wide block covers every bucket
    blocks = plan.of_type("aws_s3_bucket_public_access_block")
    for bucket in plan.of_type("aws_s3_bucket"):
        mine = [b for b in blocks if linked(b, "bucket", bucket, "bucket", "id")]
        if not mine:
            yield bucket, "No aws_s3_bucket_public_access_block is attached to this bucket."
            continue
        off = sorted({f for b in mine for f in flags if not _is_true(b.get(f))})
        if off:
            yield bucket, "Public access block is attached but these settings are not true: " + ", ".join(off) + "."


PUBLIC_ACLS = {"public-read", "public-read-write", "authenticated-read"}
PUBLIC_GRANTEES = ("http://acs.amazonaws.com/groups/global/AllUsers",
                   "http://acs.amazonaws.com/groups/global/AuthenticatedUsers")


def check_s3_public_acl(plan: Plan) -> Iterable[Hit]:
    for r in plan.of_type("aws_s3_bucket", "aws_s3_bucket_acl"):
        acl = r.get("acl")
        if acl in PUBLIC_ACLS:
            yield r, f"Canned ACL '{acl}' grants access to everyone (or every AWS account)."
            continue
        for policy in _as_list(r.get("access_control_policy")):
            for grant in _as_list((policy or {}).get("grant")):
                for grantee in _as_list((grant or {}).get("grantee")):
                    uri = (grantee or {}).get("uri") or ""
                    if uri in PUBLIC_GRANTEES:
                        yield r, f"ACL grant '{grant.get('permission')}' to {uri.rsplit('/', 1)[-1]}."


def check_ebs_unencrypted(plan: Plan) -> Iterable[Hit]:
    for r in plan.of_type("aws_ebs_volume"):
        if r.get("encrypted") is False:
            yield r, "EBS volume is created with encrypted = false."
    for r in plan.of_type("aws_instance"):
        for bd in _as_list(r.get("root_block_device")) + _as_list(r.get("ebs_block_device")):
            if isinstance(bd, dict) and bd.get("encrypted") is False:
                yield r, f"Block device '{bd.get('device_name') or 'root'}' has encrypted = false."


def check_rds_unencrypted(plan: Plan) -> Iterable[Hit]:
    for r in plan.of_type("aws_db_instance", "aws_rds_cluster"):
        if r.get("storage_encrypted") is False:
            yield r, "storage_encrypted = false. RDS encryption cannot be turned on after creation without a snapshot restore."


def check_sg_mgmt_open(plan: Plan) -> Iterable[Hit]:
    def report(r: Resource, cidrs: Iterable[str], ports: List[int]) -> Iterable[Hit]:
        open_ = sorted(set(cidrs) & OPEN_CIDRS)
        if open_ and ports:
            yield r, f"Ingress from {', '.join(open_)} to port(s) {', '.join(map(str, ports))}."

    for sg in plan.of_type("aws_security_group"):
        for rule in _as_list(sg.get("ingress")):
            if not isinstance(rule, dict):
                continue
            ports = _aws_rule_exposes(rule.get("protocol"), rule.get("from_port"), rule.get("to_port"))
            yield from report(sg, _as_list(rule.get("cidr_blocks")) + _as_list(rule.get("ipv6_cidr_blocks")), ports)
    for r in plan.of_type("aws_security_group_rule"):
        if r.get("type") == "ingress":
            ports = _aws_rule_exposes(r.get("protocol"), r.get("from_port"), r.get("to_port"))
            yield from report(r, _as_list(r.get("cidr_blocks")) + _as_list(r.get("ipv6_cidr_blocks")), ports)
    for r in plan.of_type("aws_vpc_security_group_ingress_rule"):
        ports = _aws_rule_exposes(r.get("ip_protocol"), r.get("from_port"), r.get("to_port"))
        yield from report(r, [c for c in (r.get("cidr_ipv4"), r.get("cidr_ipv6")) if c], ports)


IAM_POLICY_TYPES = ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy")


def _admin_statements(policy_json: Any) -> List[int]:
    """Indexes of Allow statements with Action '*' (or '*:*') on Resource '*'."""
    if not isinstance(policy_json, str) or not policy_json.strip():
        return []  # unknown at plan time, or empty
    try:
        doc = json.loads(policy_json)
    except json.JSONDecodeError:
        return []
    hits = []
    for i, st in enumerate(_as_list(doc.get("Statement") if isinstance(doc, dict) else None)):
        if not isinstance(st, dict) or st.get("Effect") != "Allow":
            continue
        actions = _as_list(st.get("Action"))
        resources = _as_list(st.get("Resource"))
        if any(a in ("*", "*:*") for a in actions) and "*" in resources:
            hits.append(i)
    return hits


def check_iam_wildcard(plan: Plan) -> Iterable[Hit]:
    for r in plan.of_type(*IAM_POLICY_TYPES):
        for i in _admin_statements(r.get("policy")):
            yield r, f"Statement {i} allows Action '*' on Resource '*' (full administrator)."
    for r in plan.of_type("aws_iam_role"):
        for inline in _as_list(r.get("inline_policy")):
            if isinstance(inline, dict):
                for i in _admin_statements(inline.get("policy")):
                    yield r, f"Inline policy '{inline.get('name')}' statement {i} allows '*' on '*'."


def check_cloudtrail(plan: Plan) -> Iterable[Hit]:
    for r in plan.of_type("aws_cloudtrail"):
        problems = []
        if r.get("enable_logging") is False:
            problems.append("enable_logging = false")
        if r.get("is_multi_region_trail") is False:
            problems.append("is_multi_region_trail = false")
        if r.get("enable_log_file_validation") is False:
            problems.append("enable_log_file_validation = false")
        if problems:
            yield r, "Trail is weakened: " + ", ".join(problems) + "."


# --------------------------------------------------------------------------------------------- Azure

def check_az_storage_public_blob(plan: Plan) -> Iterable[Hit]:
    for r in plan.of_type("azurerm_storage_account"):
        for attr in ("allow_nested_items_to_be_public", "allow_blob_public_access"):  # v3/v4, v2
            if r.get(attr) is True:
                yield r, f"{attr} = true lets containers be made anonymously readable."
                break
    for r in plan.of_type("azurerm_storage_container"):
        level = r.get("container_access_type")
        if level in ("blob", "container"):
            yield r, f"container_access_type = '{level}' allows anonymous reads."


def check_az_storage_transport(plan: Plan) -> Iterable[Hit]:
    for r in plan.of_type("azurerm_storage_account"):
        problems = []
        for attr in ("https_traffic_only_enabled", "enable_https_traffic_only"):  # v4, v3
            if r.get(attr) is False:
                problems.append(f"{attr} = false")
        if r.get("min_tls_version") in ("TLS1_0", "TLS1_1"):
            problems.append(f"min_tls_version = {r.get('min_tls_version')}")
        if problems:
            yield r, "Insecure transport allowed: " + ", ".join(problems) + "."


def _nsg_rule_hit(rule: Dict[str, Any]) -> Optional[str]:
    if str(rule.get("direction", "")).lower() != "inbound" or str(rule.get("access", "")).lower() != "allow":
        return None
    if str(rule.get("protocol", "")).lower() not in ("tcp", "udp", "*"):
        return None
    sources = [s for s in [rule.get("source_address_prefix")] + _as_list(rule.get("source_address_prefixes")) if s]
    open_src = [s for s in sources if str(s).lower() in AZ_ANY_SOURCES]
    if not open_src:
        return None
    specs = [s for s in [rule.get("destination_port_range")] + _as_list(rule.get("destination_port_ranges")) if s]
    ports = [p for p in MGMT_PORTS if any(_az_port_spec_covers(s, p) for s in specs)]
    if not ports:
        return None
    return (f"Rule '{rule.get('name')}' allows inbound from '{open_src[0]}' to port(s) "
            f"{', '.join(map(str, ports))}.")


def check_az_nsg_mgmt_open(plan: Plan) -> Iterable[Hit]:
    for nsg in plan.of_type("azurerm_network_security_group"):
        for rule in _as_list(nsg.get("security_rule")):
            msg = _nsg_rule_hit(rule) if isinstance(rule, dict) else None
            if msg:
                yield nsg, msg
    for r in plan.of_type("azurerm_network_security_rule"):
        msg = _nsg_rule_hit(r.values)
        if msg:
            yield r, msg


def check_az_keyvault_purge(plan: Plan) -> Iterable[Hit]:
    for r in plan.of_type("azurerm_key_vault"):
        if r.get("purge_protection_enabled") is False:
            yield r, "purge_protection_enabled = false. A deleted vault and its keys can be purged before the retention period ends."


def check_az_keyvault_diagnostics(plan: Plan) -> Iterable[Hit]:
    settings = plan.of_type("azurerm_monitor_diagnostic_setting")
    for kv in plan.of_type("azurerm_key_vault"):
        mine = [s for s in settings if linked(s, "target_resource_id", kv, "id")]
        if not mine:
            yield kv, "No azurerm_monitor_diagnostic_setting targets this vault, so AuditEvent logs are not kept."
            continue
        has_logs = any(
            _as_list(s.get("enabled_log"))
            or any(isinstance(l, dict) and l.get("enabled") is not False for l in _as_list(s.get("log")))
            for s in mine)
        if not has_logs:
            yield kv, "A diagnostic setting targets this vault but enables no log categories (metrics only)."


def check_az_sql_firewall_any(plan: Plan) -> Iterable[Hit]:
    for r in plan.of_type("azurerm_mssql_firewall_rule", "azurerm_sql_firewall_rule"):
        start, end = r.get("start_ip_address"), r.get("end_ip_address")
        try:
            lo, hi = ipaddress.IPv4Address(start), ipaddress.IPv4Address(end)
        except (ipaddress.AddressValueError, ValueError):
            continue
        if int(lo) == 0 and int(hi) == 0:
            continue  # the special 0.0.0.0-0.0.0.0 "allow Azure services" rule. Not flagged here.
        if int(hi) - int(lo) + 1 >= 2 ** 24:  # a /8 or wider is treated as "the internet"
            yield r, f"Firewall rule allows {start} - {end}."


# --------------------------------------------------------------------------------------------- registry

RULES: List[Rule] = [
    Rule("IAC-AWS-001", "S3 bucket without a full public access block", "high", "aws",
         ("aws_s3_bucket", "aws_s3_bucket_public_access_block", "aws_s3_account_public_access_block"),
         "Block Public Access is the guard rail that stops a later ACL or bucket policy change from "
         "exposing the bucket. Without all four settings, one bad policy edit is enough to leak data.",
         "Attach aws_s3_bucket_public_access_block with all four settings true, or set "
         "aws_s3_account_public_access_block for the whole account.",
         check_s3_public_access_block, cis=("AWS 2.1.4",), nist=("AC-3", "AC-21", "SC-7"), attack=("T1530",)),
    Rule("IAC-AWS-002", "S3 bucket ACL grants public access", "critical", "aws",
         ("aws_s3_bucket", "aws_s3_bucket_acl"),
         "A public-read or public-read-write ACL makes objects readable (or writable) by anyone on the "
         "internet. This is the classic cause of S3 data exposures.",
         "Remove the public canned ACL or grant. Set object_ownership = BucketOwnerEnforced so ACLs are disabled.",
         check_s3_public_acl, cis=("AWS 2.1.4",), nist=("AC-3", "AC-6"), attack=("T1530",)),
    Rule("IAC-AWS-003", "EBS volume not encrypted", "medium", "aws", ("aws_ebs_volume", "aws_instance"),
         "Unencrypted volumes and their snapshots can be read by anyone who gets the snapshot, "
         "including through an accidental public or cross-account share.",
         "Set encrypted = true (optionally with kms_key_id), and turn on aws_ebs_encryption_by_default.",
         check_ebs_unencrypted, cis=("AWS 2.2.1",), nist=("SC-28",)),
    Rule("IAC-AWS-004", "RDS storage not encrypted", "medium", "aws", ("aws_db_instance", "aws_rds_cluster"),
         "Database storage, automated backups, replicas and snapshots stay in plaintext. Fixing this "
         "later needs a snapshot copy and restore, so it is cheapest to catch before the first apply.",
         "Set storage_encrypted = true and choose a kms_key_id.",
         check_rds_unencrypted, cis=("AWS 2.3.1",), nist=("SC-28",)),
    Rule("IAC-AWS-005", "Security group opens SSH/RDP/WinRM to the internet", "high", "aws",
         ("aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule"),
         "SSH, RDP and WinRM exposed to 0.0.0.0/0 or ::/0 are scanned within minutes of going live and are a "
         "common entry point for brute force and exploitation.",
         "Restrict the source to a known admin CIDR, or remove the rule and use SSM Session Manager or a bastion.",
         check_sg_mgmt_open, cis=("AWS 5.2", "AWS 5.3"), nist=("SC-7", "AC-17"), attack=("T1133",)),
    Rule("IAC-AWS-006", "IAM policy grants Action '*' on Resource '*'", "critical", "aws",
         IAM_POLICY_TYPES + ("aws_iam_role",),
         "A full-admin policy turns any compromise of the attached principal into a compromise of the "
         "whole account, including the ability to disable logging and create new credentials.",
         "Replace the wildcard with the specific actions and resource ARNs the workload needs.",
         check_iam_wildcard, cis=("AWS 1.16",), nist=("AC-6",), attack=("T1078.004",)),
    Rule("IAC-AWS-007", "CloudTrail trail disabled, single-region, or without log validation", "high", "aws",
         ("aws_cloudtrail",),
         "A stopped trail leaves no record of API activity. A single-region trail misses activity in "
         "regions nobody watches. Without log file validation, tampering with delivered logs is undetectable.",
         "Set enable_logging = true, is_multi_region_trail = true and enable_log_file_validation = true.",
         check_cloudtrail, cis=("AWS 3.1", "AWS 3.2"), nist=("AU-2", "AU-9", "AU-12"), attack=("T1562.008",)),
    Rule("IAC-AZ-001", "Storage account or container allows anonymous blob access", "high", "azure",
         ("azurerm_storage_account", "azurerm_storage_container"),
         "With nested items allowed to be public, any container can be switched to anonymous read. "
         "Azure equivalent of a public S3 bucket.",
         "Set allow_nested_items_to_be_public = false and container_access_type = \"private\".",
         check_az_storage_public_blob, cis=("Azure 3.7",), nist=("AC-3", "SC-7"), attack=("T1530",)),
    Rule("IAC-AZ-002", "Storage account allows HTTP or TLS below 1.2", "medium", "azure",
         ("azurerm_storage_account",),
         "Plain HTTP and old TLS versions expose shared keys, SAS tokens and data to anyone on the network path.",
         "Set https_traffic_only_enabled = true (enable_https_traffic_only in azurerm v3) and min_tls_version = \"TLS1_2\".",
         check_az_storage_transport, cis=("Azure 3.1", "Azure 3.15"), nist=("SC-8",), attack=("T1557",)),
    Rule("IAC-AZ-003", "NSG allows SSH/RDP/WinRM from the internet", "high", "azure",
         ("azurerm_network_security_group", "azurerm_network_security_rule"),
         "Same exposure as IAC-AWS-005. Source '*', 'Internet' or 0.0.0.0/0 on 22, 3389, 5985 or 5986.",
         "Restrict source_address_prefix to an admin range, or use Azure Bastion or just-in-time VM access.",
         check_az_nsg_mgmt_open, cis=("Azure 6.1", "Azure 6.2"), nist=("SC-7", "AC-17"), attack=("T1133",)),
    Rule("IAC-AZ-004", "Key Vault without purge protection", "medium", "azure", ("azurerm_key_vault",),
         "Without purge protection, an attacker or a mistake with delete rights can permanently destroy "
         "keys, which can make data encrypted with them unrecoverable.",
         "Set purge_protection_enabled = true (and keep soft_delete_retention_days at 7-90). This cannot be turned off later.",
         check_az_keyvault_purge, cis=("Azure 8.5",), nist=("CP-9", "SC-12"), attack=("T1485",)),
    Rule("IAC-AZ-005", "Key Vault without diagnostic logging", "medium", "azure",
         ("azurerm_key_vault", "azurerm_monitor_diagnostic_setting"),
         "Key Vault AuditEvent logs are the only record of who read which secret. Without a diagnostic "
         "setting they are not kept anywhere.",
         "Add azurerm_monitor_diagnostic_setting with target_resource_id = the vault id and an "
         "enabled_log { category_group = \"audit\" } block.",
         check_az_keyvault_diagnostics, cis=("Azure 5.1.5",), nist=("AU-2", "AU-12")),
    Rule("IAC-AZ-006", "Azure SQL firewall open to the internet", "high", "azure",
         ("azurerm_mssql_firewall_rule", "azurerm_sql_firewall_rule"),
         "A 0.0.0.0-255.255.255.255 rule exposes the SQL endpoint to password spraying from anywhere.",
         "Remove the rule. Use private endpoints, or firewall rules for specific client ranges.",
         check_az_sql_firewall_any, cis=("Azure 4.1.2",), nist=("SC-7", "AC-3")),
]

RULES_BY_ID: Dict[str, Rule] = {r.id: r for r in RULES}


def run_rules(plan: Plan, rules: Optional[List[Rule]] = None) -> List[Finding]:
    findings = []
    for rule in rules or RULES:
        for res, msg in rule.check(plan):
            findings.append(Finding(rule_id=rule.id, severity=rule.severity, title=rule.title,
                                    address=res.address, resource_type=res.type, message=msg,
                                    plan_path=plan.path, line=plan.line_of(res.address)))
    return findings
