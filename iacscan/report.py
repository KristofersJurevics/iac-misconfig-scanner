"""Output formats: human text, JSON, SARIF 2.1.0."""
from __future__ import annotations

from typing import Any, Dict, List

from . import __version__
from .rules import RULES, Finding, Rule

ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
SARIF_LEVEL = {"low": "note", "medium": "warning", "high": "error", "critical": "error"}
# GitHub code scanning reads properties.security-severity (0-10) to bucket alerts.
SECURITY_SEVERITY = {"low": "3.0", "medium": "5.5", "high": "8.0", "critical": "9.5"}
REPO_URL = "https://github.com/Saivignesh-1177/iac-misconfig-scanner"


def _sorted(findings: List[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: (f.plan_path, -ORDER[f.severity], f.rule_id, f.address))


def text(findings: List[Finding], plans: List[str]) -> str:
    lines = []
    for path in plans:
        mine = [f for f in findings if f.plan_path == path]
        active = [f for f in mine if not f.suppression]
        lines.append(f"{path}: {len(active)} finding(s), {len(mine) - len(active)} suppressed")
        for f in _sorted(active):
            lines.append(f"  {f.severity.upper():8} {f.rule_id:11} {f.address}")
            lines.append(f"           {f.message}")
            if f.expired_suppression:
                s = f.expired_suppression
                lines.append(f"           suppression expired {s['expires']}: {s['justification']}")
        for f in _sorted([f for f in mine if f.suppression]):
            s = f.suppression
            lines.append(f"  suppressed {f.rule_id} {f.address} until {s['expires']}: {s['justification']}")
    return "\n".join(lines) + "\n"


def _finding_dict(f: Finding) -> Dict[str, Any]:
    return {"rule": f.rule_id, "severity": f.severity, "title": f.title, "resource": f.address,
            "resource_type": f.resource_type, "message": f.message, "plan": f.plan_path, "line": f.line,
            "suppression": f.suppression, "expired_suppression": f.expired_suppression}


def as_json(findings: List[Finding], plans: List[str], warnings: List[str]) -> Dict[str, Any]:
    active = [f for f in findings if not f.suppression]
    by_sev = {s: sum(1 for f in active if f.severity == s) for s in ORDER}
    return {"tool": "iacscan", "version": __version__, "plans": plans,
            "summary": {"findings": len(active), "suppressed": len(findings) - len(active), "by_severity": by_sev},
            "findings": [_finding_dict(f) for f in _sorted(active)],
            "suppressed": [_finding_dict(f) for f in _sorted(findings) if f.suppression],
            "warnings": warnings}


def _sarif_rule(r: Rule) -> Dict[str, Any]:
    tags = ["security", f"provider/{r.provider}"]
    tags += [f"CIS {c}" for c in r.cis] + [f"NIST-800-53 {n}" for n in r.nist] + [f"ATT&CK {a}" for a in r.attack]
    return {
        "id": r.id, "name": r.id.replace("-", ""),
        "shortDescription": {"text": r.title},
        "fullDescription": {"text": r.rationale},
        "help": {"text": f"{r.rationale}\n\nRemediation: {r.remediation}",
                 "markdown": f"{r.rationale}\n\n**Remediation:** {r.remediation}\n\n"
                             f"CIS: {', '.join(r.cis) or '-'} | NIST 800-53: {', '.join(r.nist) or '-'} | "
                             f"ATT&CK: {', '.join(r.attack) or '-'}"},
        "helpUri": f"{REPO_URL}/blob/main/docs/controls.md#{r.id.lower()}",
        "defaultConfiguration": {"level": SARIF_LEVEL[r.severity]},
        "properties": {"tags": tags, "security-severity": SECURITY_SEVERITY[r.severity], "precision": "high"},
    }


def sarif(findings: List[Finding]) -> Dict[str, Any]:
    index = {r.id: i for i, r in enumerate(RULES)}
    results = []
    for f in _sorted(findings):
        res = {
            "ruleId": f.rule_id, "ruleIndex": index[f.rule_id], "level": SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.address}: {f.message}"},
            "locations": [{
                "physicalLocation": {"artifactLocation": {"uri": f.plan_path},
                                     "region": {"startLine": f.line}},
                "logicalLocations": [{"fullyQualifiedName": f.address, "kind": "resource"}],
            }],
            "partialFingerprints": {"iacscan/v1": f"{f.rule_id}:{f.address}"},
        }
        if f.suppression:
            res["suppressions"] = [{"kind": "inSource" if f.suppression["source"] == "tag" else "external",
                                    "justification": f.suppression["justification"]}]
        results.append(res)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "iacscan", "version": __version__, "informationUri": REPO_URL,
                                "rules": [_sarif_rule(r) for r in RULES]}},
            "results": results,
        }],
    }
