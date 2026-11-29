"""Rule registry — every rule is a callable(SourceUnit, ProjectCtx) -> List[Finding]."""
from __future__ import annotations

from typing import Callable, List

from ..model import Finding, RuleMeta, Severity
from ..cparser import SourceUnit

# Rules import lazily to keep import cost trivial
_RULE_MODULES = [
    "priority",
    "nondeterminism",
    "timing",
    "interrupts",
    "ipc",
    "timers",
    "buildfiles",
]

RULES: List[RuleMeta] = []
_CHECKERS: List[Callable] = []


def rule(meta: RuleMeta):
    def deco(fn: Callable):
        RULES.append(meta)
        _CHECKERS.append(fn)
        return fn
    return deco


def load_all():
    for mod in _RULE_MODULES:
        __import__(f"qnxrt.rules.{mod}")


def checkers() -> List[Callable]:
    return list(_CHECKERS)
