"""Timer subsystem correctness (QNX)."""
from __future__ import annotations

import re
from typing import List

from ..cparser import SourceUnit, line_col
from ..model import Finding, RuleMeta, Severity
from . import rule

DOC_TIMER = "https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/t/timer_create.html"


@rule(RuleMeta(
    rule_id="QNX-TT-001",
    title="timer_create signal delivery instead of pulse",
    severity=Severity.WARNING,
    pack="timers",
    summary="SIGEV_SIGNAL timers preempt threads unpredictably; SIGEV_PULSE is the RT-correct delivery.",
    qnx_doc=DOC_TIMER,
))
def timer_signal(unit: SourceUnit, ctx) -> List[Finding]:
    out: List[Finding] = []
    for m in unit.finditer(r"SIGEV_SIGNAL\b"):
        ln, col = line_col(unit.stripped, m.start())
        out.append(Finding(
            rule_id="QNX-TT-001",
            severity=Severity.WARNING,
            path=unit.path, line=ln, col=col,
            message="timer uses SIGEV_SIGNAL delivery — signals preempt unrelated work and complicate latency analysis",
            rationale=(
                "A signal-delivered timer interrupts whatever thread the kernel picks, injecting unplanned "
                "preemption into your latency budget. The QNX RT idiom is SIGEV_PULSE to a channel owned by "
                "a dedicated thread: the timer work then happens at a priority you control, measured and "
                "budgeted like everything else."
            ),
            fix="use SIGEV_PULSE with a channel + dedicated handler thread",
            qnx_doc=DOC_TIMER,
            snippet=unit.line_text(ln),
        ))
    return out


@rule(RuleMeta(
    rule_id="QNX-TT-002",
    title="timer_create return unchecked",
    severity=Severity.ERROR,
    pack="timers",
    summary="timer_create fails when the process exceeds timer limits — silently nothing ever fires.",
    qnx_doc=DOC_TIMER,
))
def timer_unchecked(unit: SourceUnit, ctx) -> List[Finding]:
    out: List[Finding] = []
    for m in unit.finditer(r"(?<![=!\w])(timer_create\s*\([^;]*\))\s*;"):
        ln, col = line_col(unit.stripped, m.start())
        out.append(Finding(
            rule_id="QNX-TT-002",
            severity=Severity.ERROR,
            path=unit.path, line=ln, col=col,
            message="timer_create return unchecked",
            rationale=(
                "A failed timer_create means no timer exists: every timer_settime on it fails equally "
                "silently and your periodic task simply never runs. This class of failure produces systems "
                "that boot clean and do nothing — check at startup, fail fast."
            ),
            fix="check return == 0 at startup; abort otherwise",
            qnx_doc=DOC_TIMER,
            snippet=unit.line_text(ln),
        ))
    return out
