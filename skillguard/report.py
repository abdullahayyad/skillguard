"""Output formats: human-readable text, JSON, and SARIF 2.1.0 (GitHub code scanning)."""

from __future__ import annotations

import json

from . import __version__
from .models import ScanReport, Severity
from .rules import RULES

_COLORS = {
    Severity.CRITICAL: "\033[1;31m",
    Severity.HIGH: "\033[31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[37m",
}
_RESET = "\033[0m"
_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def to_text(report: ScanReport, color: bool = True, footprint=None) -> str:
    def paint(sev: Severity, s: str) -> str:
        return f"{_COLORS[sev]}{s}{_RESET}" if color else s

    lines = [
        f"SkillGuard {__version__}  |  {report.metadata.name or report.skill_path}",
        f"Files scanned: {report.files_scanned}   Findings: {len(report.findings)}   "
        f"Trust score: {report.score}/100   Verdict: {report.verdict.upper()}",
    ]
    if footprint is not None:
        lines.append(
            f"Token footprint: ~{footprint.metadata_tokens} always loaded, ~{footprint.body_tokens} on trigger, "
            f"~{footprint.reference_tokens} in references ({footprint.rating})"
        )
    lines.append("")
    for f in report.findings:
        tag = paint(f.severity, f"[{f.severity.name}]")
        lines.append(f"{tag} {f.rule_id} {f.title}  ({f.file}:{f.line})")
        lines.append(f"    evidence: {f.evidence}")
        lines.append(f"    fix:      {f.remediation}")
    if not report.findings:
        lines.append("No issues found.")
    return "\n".join(lines)


def to_json(report: ScanReport, footprint=None) -> str:
    data = report.to_dict()
    if footprint is not None:
        data["token_footprint"] = footprint.to_dict()
    return json.dumps(data, indent=2)


def to_sarif(reports: list[ScanReport]) -> str:
    rules_meta = [
        {
            "id": r.id,
            "name": r.title,
            "shortDescription": {"text": r.title},
            "help": {"text": r.remediation},
            "properties": {"category": r.category, "severity": r.severity.name.lower()},
        }
        for r in RULES
    ]
    results = []
    for report in reports:
        for f in report.findings:
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": _SARIF_LEVEL[f.severity],
                    "message": {"text": f"{f.title}: {f.evidence}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.file},
                                "region": {"startLine": max(1, f.line)},
                            }
                        }
                    ],
                }
            )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "SkillGuard", "version": __version__, "rules": rules_meta}},
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
