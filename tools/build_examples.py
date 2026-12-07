"""Write examples/{vulnerable,hardened}/tfplan.json.

These files have the shape of `terraform show -json tfplan` (format_version 1.2): planned_values,
resource_changes and configuration. I built them by hand rather than running `terraform plan`, because
that needs provider downloads and cloud credentials. The matching HCL is in each folder's main.tf.

Attributes listed in `unknown` are left out of planned_values and marked in after_unknown, the way
Terraform reports values it only learns at apply time (ids, ARNs). Their configuration references are
still recorded, which is what the scanner uses to link resources together.

Run: python tools/build_examples.py   (CI checks the committed files match)
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROVIDERS = {"aws": "registry.terraform.io/hashicorp/aws", "azurerm": "registry.terraform.io/hashicorp/azurerm"}


def res(rtype, name, values, refs=None, unknown=(), module=""):
    return {"type": rtype, "name": name, "values": values, "refs": refs or {}, "unknown": list(unknown),
            "module": module}


def _provider(rtype):
    return PROVIDERS["azurerm" if rtype.startswith("azurerm_") else "aws"]


def build(resources):
    modules = {}
    for r in resources:
        modules.setdefault(r["module"], []).append(r)

    def planned(r):
        addr = f"{r['module']}.{r['type']}.{r['name']}" if r["module"] else f"{r['type']}.{r['name']}"
        return addr, {"address": addr, "mode": "managed", "type": r["type"], "name": r["name"],
                      "provider_name": _provider(r["type"]), "schema_version": 0,
                      "values": r["values"], "sensitive_values": {}}

    root = {"resources": [planned(r)[1] for r in modules.get("", [])]}
    children = [{"address": m, "resources": [planned(r)[1] for r in rs]} for m, rs in modules.items() if m]
    if children:
        root["child_modules"] = children

    changes = []
    for r in resources:
        addr, p = planned(r)
        after_unknown = {k: True for k in r["unknown"]}
        changes.append({"address": addr, **({"module_address": r["module"]} if r["module"] else {}),
                        "mode": "managed", "type": r["type"], "name": r["name"],
                        "provider_name": p["provider_name"],
                        "change": {"actions": ["create"], "before": None, "after": r["values"],
                                   "after_unknown": after_unknown, "before_sensitive": False,
                                   "after_sensitive": {}}})

    def config_resources(rs):
        out = []
        for r in rs:
            expressions = {k: {"constant_value": v} for k, v in r["values"].items()}
            for attr, refs in r["refs"].items():
                expressions[attr] = {"references": refs}
            out.append({"address": f"{r['type']}.{r['name']}", "mode": "managed", "type": r["type"],
                        "name": r["name"], "provider_config_key": r["type"].split("_")[0],
                        "expressions": expressions, "schema_version": 0})
        return out

    config_root = {"resources": config_resources(modules.get("", []))}
    calls = {m.split(".", 1)[1]: {"source": f"./modules/{m.split('.', 1)[1]}",
                                  "module": {"resources": config_resources(rs)}}
             for m, rs in modules.items() if m}
    if calls:
        config_root["module_calls"] = calls
    return {
        "format_version": "1.2", "terraform_version": "1.9.1",
        "planned_values": {"root_module": root},
        "resource_changes": changes,
        "configuration": {"provider_config": {"aws": {"name": "aws", "full_name": PROVIDERS["aws"]},
                                              "azurerm": {"name": "azurerm", "full_name": PROVIDERS["azurerm"]}},
                          "root_module": config_root},
        "timestamp": "2026-12-07T00:00:00Z", "errored": False,
    }


ADMIN_POLICY = json.dumps({"Version": "2012-10-17",
                           "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
SCOPED_POLICY = json.dumps({"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": ["s3:PutObject", "s3:GetObject"],
     "Resource": "arn:aws:s3:::acme-app-artifacts/*"},
    {"Effect": "Deny", "Action": "*", "Resource": "*",
     "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]})
RG = {"resource_group_name": "rg-app-prod", "location": "westeurope"}


def sg_ingress(port, cidrs, desc):
    return {"from_port": port, "to_port": port, "protocol": "tcp", "cidr_blocks": cidrs,
            "ipv6_cidr_blocks": [], "description": desc, "prefix_list_ids": [], "security_groups": [],
            "self": False}


def nsg_rule(name, port, source, priority):
    return {"name": name, "priority": priority, "direction": "Inbound", "access": "Allow", "protocol": "Tcp",
            "source_port_range": "*", "destination_port_range": str(port), "source_address_prefix": source,
            "destination_address_prefix": "*", "source_address_prefixes": [], "destination_port_ranges": [],
            "destination_address_prefixes": [], "description": ""}


VULNERABLE = [
    res("aws_s3_bucket", "public_assets", {"bucket": "acme-public-assets", "acl": "public-read",
                                           "force_destroy": False, "tags": {"env": "prod"}},
        unknown=["id", "arn"]),
    res("aws_s3_bucket", "logs", {"bucket": "acme-app-logs", "force_destroy": False, "tags": {"env": "prod"}},
        unknown=["id", "arn"]),
    res("aws_s3_bucket_public_access_block", "logs",
        {"block_public_acls": True, "block_public_policy": False, "ignore_public_acls": True,
         "restrict_public_buckets": False},
        refs={"bucket": ["aws_s3_bucket.logs.id", "aws_s3_bucket.logs"]}, unknown=["bucket", "id"]),
    res("aws_ebs_volume", "data", {"availability_zone": "eu-west-1a", "size": 100, "type": "gp3",
                                   "encrypted": False, "tags": {"env": "prod"}}, unknown=["id", "kms_key_id"]),
    res("aws_db_instance", "orders", {"identifier": "orders", "engine": "postgres", "instance_class": "db.t4g.medium",
                                      "allocated_storage": 50, "storage_encrypted": False,
                                      "publicly_accessible": False, "tags": {"env": "prod"}},
        unknown=["id", "arn", "endpoint"]),
    res("aws_security_group", "admin", {"name": "admin", "description": "admin access",
                                        "ingress": [sg_ingress(22, ["0.0.0.0/0"], "ssh")], "tags": {}},
        unknown=["id", "arn", "vpc_id"]),
    res("aws_vpc_security_group_ingress_rule", "rdp",
        {"cidr_ipv4": "0.0.0.0/0", "from_port": 3389, "to_port": 3389, "ip_protocol": "tcp",
         "description": "rdp for vendor"},
        refs={"security_group_id": ["aws_security_group.admin.id", "aws_security_group.admin"]},
        unknown=["id", "security_group_id"]),
    res("aws_iam_policy", "ci_deploy", {"name": "ci-deploy", "path": "/", "policy": ADMIN_POLICY, "tags": {}},
        unknown=["id", "arn"]),
    res("aws_cloudtrail", "main", {"name": "main", "s3_bucket_name": "acme-app-logs", "enable_logging": True,
                                   "is_multi_region_trail": False, "enable_log_file_validation": False,
                                   "include_global_service_events": True}, unknown=["id", "arn"]),
    res("azurerm_storage_account", "data", {"name": "acmedataprod", **RG, "account_tier": "Standard",
                                            "account_replication_type": "LRS",
                                            "allow_nested_items_to_be_public": True,
                                            "https_traffic_only_enabled": False, "min_tls_version": "TLS1_0",
                                            "tags": {"env": "prod"}}, unknown=["id", "primary_access_key"]),
    res("azurerm_storage_container", "reports", {"name": "reports", "container_access_type": "blob"},
        refs={"storage_account_id": ["azurerm_storage_account.data.id", "azurerm_storage_account.data"]},
        unknown=["id", "storage_account_id"]),
    res("azurerm_network_security_group", "web", {"name": "nsg-web", **RG,
                                                  "security_rule": [nsg_rule("ssh", 22, "*", 100)], "tags": {}},
        unknown=["id"]),
    res("azurerm_network_security_rule", "rdp", {**nsg_rule("rdp", 3389, "Internet", 110),
                                                 "resource_group_name": "rg-app-prod",
                                                 "network_security_group_name": "nsg-web"}, unknown=["id"]),
    res("azurerm_key_vault", "app", {"name": "kv-app-prod", **RG, "sku_name": "standard",
                                     "tenant_id": "00000000-0000-0000-0000-000000000000",
                                     "purge_protection_enabled": False, "soft_delete_retention_days": 7,
                                     "tags": {"env": "prod"}}, unknown=["id", "vault_uri"]),
    res("azurerm_mssql_firewall_rule", "anywhere", {"name": "anywhere", "start_ip_address": "0.0.0.0",
                                                    "end_ip_address": "255.255.255.255"},
        refs={"server_id": ["azurerm_mssql_server.main.id", "azurerm_mssql_server.main"]},
        unknown=["id", "server_id"]),
]

BPA_ON = {"block_public_acls": True, "block_public_policy": True, "ignore_public_acls": True,
          "restrict_public_buckets": True}

HARDENED = [
    res("aws_s3_bucket", "public_assets", {"bucket": "acme-public-assets", "force_destroy": False,
                                           "tags": {"env": "prod"}}, unknown=["id", "arn"]),
    res("aws_s3_bucket_ownership_controls", "public_assets",
        {"rule": [{"object_ownership": "BucketOwnerEnforced"}]},
        refs={"bucket": ["aws_s3_bucket.public_assets.id", "aws_s3_bucket.public_assets"]},
        unknown=["bucket", "id"]),
    res("aws_s3_bucket_public_access_block", "public_assets", dict(BPA_ON),
        refs={"bucket": ["aws_s3_bucket.public_assets.id", "aws_s3_bucket.public_assets"]},
        unknown=["bucket", "id"]),
    res("aws_s3_bucket", "logs", {"bucket": "acme-app-logs", "force_destroy": False, "tags": {"env": "prod"}},
        unknown=["id", "arn"]),
    res("aws_s3_bucket_public_access_block", "logs", dict(BPA_ON),
        refs={"bucket": ["aws_s3_bucket.logs.id", "aws_s3_bucket.logs"]}, unknown=["bucket", "id"]),
    res("aws_ebs_volume", "data", {"availability_zone": "eu-west-1a", "size": 100, "type": "gp3",
                                   "encrypted": True, "tags": {"env": "prod"}}, unknown=["id", "kms_key_id"]),
    res("aws_db_instance", "orders", {"identifier": "orders", "engine": "postgres", "instance_class": "db.t4g.medium",
                                      "allocated_storage": 50, "storage_encrypted": True,
                                      "publicly_accessible": False, "tags": {"env": "prod"}},
        unknown=["id", "arn", "endpoint", "kms_key_id"]),
    res("aws_security_group", "admin", {"name": "admin", "description": "admin access from the VPN range",
                                        "ingress": [sg_ingress(22, ["203.0.113.0/24"], "ssh from vpn"),
                                                    sg_ingress(443, ["0.0.0.0/0"], "https")], "tags": {}},
        unknown=["id", "arn", "vpc_id"], module="module.network"),
    res("aws_iam_policy", "ci_deploy", {"name": "ci-deploy", "path": "/", "policy": SCOPED_POLICY, "tags": {}},
        unknown=["id", "arn"]),
    res("aws_cloudtrail", "main", {"name": "main", "s3_bucket_name": "acme-app-logs", "enable_logging": True,
                                   "is_multi_region_trail": True, "enable_log_file_validation": True,
                                   "include_global_service_events": True}, unknown=["id", "arn"]),
    res("azurerm_storage_account", "data", {"name": "acmedataprod", **RG, "account_tier": "Standard",
                                            "account_replication_type": "LRS",
                                            "allow_nested_items_to_be_public": False,
                                            "https_traffic_only_enabled": True, "min_tls_version": "TLS1_2",
                                            "tags": {"env": "prod"}}, unknown=["id", "primary_access_key"]),
    res("azurerm_storage_container", "reports", {"name": "reports", "container_access_type": "private"},
        refs={"storage_account_id": ["azurerm_storage_account.data.id", "azurerm_storage_account.data"]},
        unknown=["id", "storage_account_id"]),
    res("azurerm_network_security_group", "web", {"name": "nsg-web", **RG, "security_rule": [
        nsg_rule("ssh-from-vpn", 22, "203.0.113.0/24", 100), nsg_rule("https", 443, "Internet", 110)],
        "tags": {}}, unknown=["id"]),
    res("azurerm_key_vault", "app", {"name": "kv-app-prod", **RG, "sku_name": "standard",
                                     "tenant_id": "00000000-0000-0000-0000-000000000000",
                                     "purge_protection_enabled": True, "soft_delete_retention_days": 90,
                                     "tags": {"env": "prod"}}, unknown=["id", "vault_uri"]),
    res("azurerm_monitor_diagnostic_setting", "kv_audit",
        {"name": "kv-audit", "enabled_log": [{"category": "", "category_group": "audit"}], "metric": []},
        refs={"target_resource_id": ["azurerm_key_vault.app.id", "azurerm_key_vault.app"],
              "log_analytics_workspace_id": ["azurerm_log_analytics_workspace.sec.id",
                                             "azurerm_log_analytics_workspace.sec"]},
        unknown=["id", "target_resource_id", "log_analytics_workspace_id"]),
    res("azurerm_mssql_firewall_rule", "office", {"name": "office", "start_ip_address": "203.0.113.0",
                                                  "end_ip_address": "203.0.113.255"},
        refs={"server_id": ["azurerm_mssql_server.main.id", "azurerm_mssql_server.main"]},
        unknown=["id", "server_id"]),
]


def main():
    for name, resources in (("vulnerable", VULNERABLE), ("hardened", HARDENED)):
        out = ROOT / "examples" / name / "tfplan.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(build(resources), indent=2) + "\n", encoding="utf-8", newline="\n")
        print(f"wrote {out.relative_to(ROOT).as_posix()}")


if __name__ == "__main__":
    main()
