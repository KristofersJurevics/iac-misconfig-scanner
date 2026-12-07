"""Load `terraform show -json` output and turn it into a flat list of resources.

Two inputs are accepted:
  * a plan:  terraform plan -out tfplan && terraform show -json tfplan   (uses `planned_values`)
  * a state: terraform show -json                                       (uses `values`)

Values that Terraform cannot know until apply (for example the ARN of a bucket created in the same
plan) are left out of `planned_values`. Rules therefore treat a missing attribute as "unknown" and do
not guess. Cross-resource links (bucket <-> public access block, key vault <-> diagnostic setting)
are resolved from the `configuration` section, which records the references in each expression even
when the referenced value is still unknown.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

_INDEX = re.compile(r"\[[^\]]*\]")


class PlanError(ValueError):
    """The input is not readable Terraform JSON."""


def strip_index(address: str) -> str:
    """module.net[0].aws_instance.web["a"] -> module.net.aws_instance.web"""
    return _INDEX.sub("", address)


@dataclass
class Resource:
    address: str                      # full instance address, e.g. module.net.aws_s3_bucket.logs[0]
    type: str
    name: str
    values: Dict[str, Any]
    module: str = ""                  # module path without indexes, "" for the root module
    references: Dict[str, List[str]] = field(default_factory=dict)  # attr -> absolute config refs

    @property
    def config_address(self) -> str:
        """Address of the resource block in configuration (no instance keys)."""
        return f"{self.module}.{self.type}.{self.name}" if self.module else f"{self.type}.{self.name}"

    def get(self, key: str, default: Any = None) -> Any:
        return self.values.get(key, default)

    def tags(self) -> Dict[str, str]:
        tags = self.values.get("tags") or self.values.get("tags_all") or {}
        return tags if isinstance(tags, dict) else {}

    def refers_to(self, attr: str, other: "Resource") -> bool:
        """True if expression `attr` of this resource references `other` in configuration."""
        target = other.config_address
        for ref in self.references.get(attr, []):
            if ref == target or ref.startswith(target + ".") or ref.startswith(target + "["):
                return True
        return False


@dataclass
class Plan:
    path: str
    resources: List[Resource]
    raw_text: str = ""

    def of_type(self, *types: str) -> List[Resource]:
        return [r for r in self.resources if r.type in types]

    def line_of(self, address: str) -> int:
        """1-based line of the first `"address": "<address>"` in the file, or 1 if not found."""
        needle = json.dumps(address)
        for i, line in enumerate(self.raw_text.splitlines(), start=1):
            if '"address"' in line and needle in line:
                return i
        return 1


def _walk_modules(module: Dict[str, Any]) -> Iterator[Dict[str, Any]]:
    yield module
    for child in module.get("child_modules") or []:
        yield from _walk_modules(child)


def _collect_refs(expr: Any) -> List[str]:
    """Pull every `references` list out of a (possibly nested) expression object."""
    out: List[str] = []
    if isinstance(expr, dict):
        out.extend(expr.get("references") or [])
        for k, v in expr.items():
            if k != "references":
                out.extend(_collect_refs(v))
    elif isinstance(expr, list):
        for v in expr:
            out.extend(_collect_refs(v))
    return out


def _config_refs(config_module: Dict[str, Any], prefix: str, out: Dict[str, Dict[str, List[str]]]) -> None:
    """Map config address -> {attr: [absolute refs]} for every resource in the configuration tree."""
    for res in config_module.get("resources") or []:
        if res.get("mode", "managed") != "managed":
            continue
        addr = f"{prefix}.{res['address']}" if prefix else res["address"]
        refs = {}
        for attr, expr in (res.get("expressions") or {}).items():
            found = _collect_refs(expr)
            if found:
                refs[attr] = [f"{prefix}.{r}" if prefix else r for r in found]
        out[addr] = refs
    for name, call in (config_module.get("module_calls") or {}).items():
        child_prefix = f"{prefix}.module.{name}" if prefix else f"module.{name}"
        _config_refs(call.get("module") or {}, child_prefix, out)


def parse_plan(doc: Dict[str, Any], path: str = "<memory>", raw_text: str = "") -> Plan:
    if not isinstance(doc, dict):
        raise PlanError(f"{path}: top-level JSON value is not an object")
    if "planned_values" in doc:
        root = (doc["planned_values"] or {}).get("root_module") or {}
    elif "values" in doc:
        root = (doc["values"] or {}).get("root_module") or {}
    else:
        raise PlanError(f"{path}: no 'planned_values' or 'values' key. "
                        "Expected the output of `terraform show -json`.")

    refs_by_config: Dict[str, Dict[str, List[str]]] = {}
    _config_refs(((doc.get("configuration") or {}).get("root_module") or {}), "", refs_by_config)

    resources = []
    for module in _walk_modules(root):
        mod_path = strip_index(module.get("address", ""))
        for r in module.get("resources") or []:
            if r.get("mode", "managed") != "managed":
                continue
            res = Resource(address=r["address"], type=r["type"], name=r["name"],
                           values=r.get("values") or {}, module=mod_path)
            res.references = refs_by_config.get(res.config_address, {})
            resources.append(res)
    return Plan(path=path, resources=resources, raw_text=raw_text)


def load_plan(path: str) -> Plan:
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8-sig")
    except OSError as e:
        raise PlanError(f"{path}: {e.strerror or e}") from e
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as e:
        raise PlanError(f"{path}: invalid JSON ({e.msg} at line {e.lineno})") from e
    return parse_plan(doc, path=p.as_posix(), raw_text=text)


def linked(source: Resource, attr: str, target: Resource, *target_keys: str) -> bool:
    """Does `source.attr` point at `target`?

    Either through a configuration reference (the usual case when both are created together) or
    because the literal value equals one of the target's identifying attributes (bucket name, id).
    """
    if source.refers_to(attr, target):
        return True
    value: Optional[Any] = source.get(attr)
    if value in (None, ""):
        return False
    return any(target.get(k) == value for k in target_keys if target.get(k) not in (None, ""))
