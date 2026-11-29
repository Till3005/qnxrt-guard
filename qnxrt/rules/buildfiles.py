"""QNX target buildfile (.build) and system-configuration analysis.

QNX buildfiles define the boot image: startup ordering, environment,
process priorities via [priority=], and critically whether the adaptive
partitioning scheduler (APS) is configured. These are host-side text files —
parsing them needs no QNX installation, which is what makes this analyzable
as a host tool.
"""
from __future__ import annotations

import os
import re
from typing import List

from ..model import Finding, RuleMeta, Severity
from . import rule

DOC_BUILD = "https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.building/topic/buildfiles.html"
DOC_APS = "https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.sys_arch/topic/kernel_aps.html"


@rule(RuleMeta(
    rule_id="QNX-BF-001",
    title="No adaptive partitioning in boot image",
    severity=Severity.WARNING,
    pack="buildfiles",
    summary="Without APS, any misbehaving process can starve the RT workload — no CPU isolation guarantee.",
    qnx_doc=DOC_APS,
))
def no_aps(path: str, text: str, ctx) -> List[Finding]:
    out: List[Finding] = []
    if "sched_aps" not in text and "aps " not in text.lower() and "[+partition" not in text:
        out.append(Finding(
            rule_id="QNX-BF-001",
            severity=Severity.WARNING,
            path=path, line=1, col=1,
            message="buildfile configures no adaptive partitioning scheduler (APS)",
            rationale=(
                "QNX's adaptive partitioning scheduler is the mechanism that guarantees CPU shares per "
                "partition even under attack or overload — the reason a infotainment crash can't freeze "
                "the powertrain in a QNX car. Without APS partitions configured in the image, a single "
                "runaway best-effort process can starve realtime threads of sustained throughput "
                "(priorities protect latency, not bandwidth)."
            ),
            fix="configure sched_aps partitions in the startup and assign processes with [partition=]",
            qnx_doc=DOC_APS,
            snippet="",
        ))
    return out


@rule(RuleMeta(
    rule_id="QNX-BF-002",
    title="Processes boot without explicit priority",
    severity=Severity.INFO,
    pack="buildfiles",
    summary="Image-launched processes inherit shell priority — explicit [priority=] makes the system analyzable.",
    qnx_doc=DOC_BUILD,
))
def no_priority(path: str, text: str, ctx) -> List[Finding]:
    out: List[Finding] = []
    lines = text.splitlines()
    for i, ln in enumerate(lines, 1):
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        # process launch lines in buildfiles often end with the binary path or use procmgr symlinks;
        # heuristic: line invokes a binary in /proc/boot and lacks priority=
        if "/proc/boot/" in s and "priority=" not in s and not s.startswith("["):
            out.append(Finding(
                rule_id="QNX-BF-002",
                severity=Severity.INFO,
                path=path, line=i, col=1,
                message=f"image process launched without explicit priority: {s[:60]}",
                rationale=(
                    "Processes in the boot image inherit the priority of their launcher unless [priority=] "
                    "is specified in the buildfile. A system whose priorities are implicit cannot be "
                    "analyzed for schedulability — make every priority a deliberate, visible choice."
                ),
                fix="add [priority=NN] to the launch line",
                qnx_doc=DOC_BUILD,
                snippet=s[:80],
            ))
    return out


def scan_buildfile(path: str, ctx) -> List[Finding]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            raw = f.read()
    except OSError:
        return []
    # strip comment lines so rule keywords in prose don't count as configuration
    text = "\n".join(ln for ln in raw.splitlines() if not ln.strip().startswith("#"))
    out: List[Finding] = []
    out.extend(no_aps(path, text, ctx))
    out.extend(no_priority(path, text, ctx))
    return out
