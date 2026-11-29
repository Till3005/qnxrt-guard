"""SARIF 2.1.0 output — GitHub code scanning compatible."""
from __future__ import annotations

import json
from typing import List

from .model import Finding, Severity
from .rules import RULES

_SARIF_LEVEL = {
    Severity.INFO: "note",
    Severity.WARNING: "warning",
    Severity.ERROR: "error",
    Severity.CRITICAL: "error",
}


def to_sarif(findings: List[Finding], tool_version: str = "0.1.0") -> str:
    rules = []
    for meta in RULES:
        rules.append({
            "id": meta.rule_id,
            "name": meta.title.replace(" ", ""),
            "shortDescription": {"text": meta.title},
            "fullDescription": {"text": meta.summary},
            "helpUri": meta.qnx_doc,
            "properties": {"pack": meta.pack},
        })
    results = []
    for f in findings:
        results.append({
            "ruleId": f.rule_id,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.message}\n\n{f.rationale}" + (f"\n\nFix: {f.fix}" if f.fix else "")},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.path.replace("\\", "/")},
                    "region": {"startLine": max(1, f.line), "startColumn": max(1, f.col)},
                }
            }],
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "qnxrt-guard",
                    "version": tool_version,
                    "informationUri": "https://github.com/Till3005/qnxrt-guard",
                    "rules": rules,
                }
            },
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2)
