"""Project analyzer — walks a tree, dispatches rules, collects findings."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import List, Optional

from .cparser import C_EXTS, SourceUnit
from .model import Finding, Severity
from .rules import checkers, load_all
from .rules.buildfiles import scan_buildfile

SKIP_DIRS = {".git", "node_modules", "build", "out", "target", "__pycache__", ".svn", ".hg"}
IGNORE_RE_PREFIX = "qnxrt:ignore"


@dataclass
class ProjectCtx:
    root: str
    files: List[str] = field(default_factory=list)


def _ignored(unit: SourceUnit, line: int, rule_id: str) -> bool:
    lines = unit.raw.splitlines()
    idx = line - 1
    for j in (idx, idx - 1):
        if 0 <= j < len(lines) and IGNORE_RE_PREFIX in lines[j] and rule_id in lines[j]:
            return True
    return False


def analyze_path(root: str) -> List[Finding]:
    load_all()
    findings: List[Finding] = []
    ctx = ProjectCtx(root)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in sorted(filenames):
            path = os.path.join(dirpath, fn)
            rel = os.path.relpath(path, root)
            ext = os.path.splitext(fn)[1].lower()
            if ext in C_EXTS:
                try:
                    unit = SourceUnit.load(path)
                except OSError:
                    continue
                for checker in checkers():
                    try:
                        for f in checker(unit, ctx) or []:
                            if not _ignored(unit, f.line, f.rule_id):
                                f.path = rel
                                findings.append(f)
                    except Exception:
                        # a broken rule must never break the analysis
                        continue
            elif (fn.endswith(".build") and fn != "meson.build") or fn in ("buildfile", "qnx.build"):
                for f in scan_buildfile(path, ctx):
                    f.path = rel
                    findings.append(f)
    findings.sort(key=lambda f: (-int(f.severity), f.path, f.line))
    return findings
