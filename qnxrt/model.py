"""Core data model for qnxrt findings."""
from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import List, Optional


class Severity(enum.IntEnum):
    INFO = 0
    WARNING = 1
    ERROR = 2
    CRITICAL = 3

    @classmethod
    def label(cls, v: "Severity") -> str:
        return {0: "info", 1: "warning", 2: "error", 3: "critical"}[int(v)]


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    path: str
    line: int
    col: int
    message: str
    rationale: str
    fix: Optional[str] = None
    qnx_doc: Optional[str] = None  # documentation anchor proving QNX semantics
    snippet: str = ""

    def as_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "severity": Severity.label(self.severity),
            "path": self.path,
            "line": self.line,
            "col": self.col,
            "message": self.message,
            "rationale": self.rationale,
            "fix": self.fix,
            "qnx_doc": self.qnx_doc,
        }


@dataclass
class RuleMeta:
    rule_id: str
    title: str
    severity: Severity
    pack: str
    summary: str
    qnx_doc: str
