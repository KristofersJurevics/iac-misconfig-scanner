"""Build minimal `terraform show -json` documents for tests."""
from iacscan.plan import parse_plan
from iacscan.rules import RULES_BY_ID


def r(rtype, name, values=None, refs=None, module=""):
    return {"type": rtype, "name": name, "values": values or {}, "refs": refs or {}, "module": module}


def plan_doc(*resources):
    root, children, cfg_root, calls = [], {}, [], {}
    for x in resources:
        addr = f"{x['module']}.{x['type']}.{x['name']}" if x["module"] else f"{x['type']}.{x['name']}"
        entry = {"address": addr, "mode": "managed", "type": x["type"], "name": x["name"], "values": x["values"]}
        cfg = {"address": f"{x['type']}.{x['name']}", "mode": "managed", "type": x["type"], "name": x["name"],
               "expressions": {k: {"references": v} for k, v in x["refs"].items()}}
        if x["module"]:
            children.setdefault(x["module"], []).append(entry)
            calls.setdefault(x["module"].split(".", 1)[1], {"module": {"resources": []}})["module"]["resources"].append(cfg)
        else:
            root.append(entry)
            cfg_root.append(cfg)
    rm = {"resources": root}
    if children:
        rm["child_modules"] = [{"address": m, "resources": rs} for m, rs in children.items()]
    return {"format_version": "1.2", "planned_values": {"root_module": rm},
            "configuration": {"root_module": {"resources": cfg_root, "module_calls": calls}}}


def plan(*resources):
    return parse_plan(plan_doc(*resources))


def hits(rule_id, *resources):
    """Addresses the given rule reports on for a plan made of `resources`."""
    return [res.address for res, _ in RULES_BY_ID[rule_id].check(plan(*resources))]
