"""Control-loop timing correctness on QNX.

QNX semantics encoded:

* clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, ...) is the ONLY correct
  periodic-activation primitive for control loops: absolute deadlines don't
  drift. Relative sleeps (usleep, nanosleep, delay) accumulate jitter every
  iteration — the loop period becomes period + scheduling latency + jitter.
* CLOCK_REALTIME follows NTP and operator time-of-day adjustments. A control
  system slaved to CLOCK_REALTIME can jump backwards or forwards seconds at
  a time when the network time sync fires. Monotonic is non-negotiable.
* QNX supports TIMER_TOLERANCE so the kernel may coalesce wakeups — a power
  vs precision trade that must be a conscious choice, not an accident.
"""
from __future__ import annotations

import re
from typing import List

from ..cparser import SourceUnit, line_col
from ..model import Finding, RuleMeta, Severity
from . import rule

DOC_CNS = "https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/c/clock_nanosleep.html"
DOC_CLOCKS = "https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.sys_arch/topic/kernel_clocks.html"


@rule(RuleMeta(
    rule_id="QNX-TM-001",
    title="Relative sleep in periodic control loop",
    severity=Severity.ERROR,
    pack="timing",
    summary="usleep/nanosleep/delay inside a loop body means the loop period drifts by scheduling latency every cycle.",
    qnx_doc=DOC_CNS,
))
def relative_sleep_loop(unit: SourceUnit, ctx) -> List[Finding]:
    out: List[Finding] = []
    for m in unit.finditer(r"\b(usleep|nanosleep|delay)\s*\("):
        fn = unit.function_at(m.start())
        if fn is None:
            continue
        # only realtime contexts: pacing sleeps in non-RT workers are legitimate
        if not re.search(r"(control|ctrl|rt_|_rt|servo|motor|fusion|estimator|regulation|control_thread)", fn.name, re.I):
            continue
        # precise-enough loop containment: scan the function body, tracking
        # brace spans that open right after a for/while header.
        body = unit.stripped[fn.body_start:fn.body_end]
        in_loop = False
        depth = 0
        loop_depths = []
        i = 0
        rel = m.start() - fn.body_start
        while i < len(body) and i <= rel:
            ch = body[i]
            if ch == "{":
                depth += 1
                hdr = body[max(0, i - 200):i]
                if re.search(r"\b(for|while)\s*\([^)]*\)\s*(?:/\*[^*]*\*/\s*)?$", hdr):
                    loop_depths.append(depth)
            elif ch == "}":
                if depth in loop_depths:
                    loop_depths.remove(depth)
                depth -= 1
            i += 1
        in_loop = bool(loop_depths)
        if not in_loop:
            continue
        ln, col = line_col(unit.stripped, m.start())
        out.append(Finding(
            rule_id="QNX-TM-001",
            severity=Severity.ERROR,
            path=unit.path, line=ln, col=col,
            message=f"'{m.group(1)}' relative sleep inside loop — period drifts by scheduling latency each cycle",
            rationale=(
                "A relative sleep starts counting when the thread deschedules — after whatever latency the "
                "system already imposed. Every iteration adds that latency to your nominal period, so a "
                "1 kHz loop quietly becomes 900 Hz under load, exactly when timing matters most. "
                "clock_nanosleep with TIMER_ABSTIME anchors each wakeup to an absolute time on CLOCK_MONOTONIC: "
                "the period stays exact and only jitter remains, which is measurable and bounded."
            ),
            fix="clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, NULL) with next advanced by the period",
            qnx_doc=DOC_CNS,
            snippet=unit.line_text(ln),
        ))
    return out


@rule(RuleMeta(
    rule_id="QNX-TM-002",
    title="CLOCK_REALTIME in timing-sensitive path",
    severity=Severity.ERROR,
    pack="timing",
    summary="CLOCK_REALTIME jumps with NTP corrections — control and measurement must use CLOCK_MONOTONIC.",
    qnx_doc=DOC_CLOCKS,
))
def realtime_clock(unit: SourceUnit, ctx) -> List[Finding]:
    out: List[Finding] = []
    for m in unit.finditer(r"\b(timer_create|clock_gettime|clock_nanosleep|timer_settime)\s*\([^)]*CLOCK_REALTIME"):
        ln, col = line_col(unit.stripped, m.start())
        out.append(Finding(
            rule_id="QNX-TM-002",
            severity=Severity.ERROR,
            path=unit.path, line=ln, col=col,
            message=f"{m.group(1)} uses CLOCK_REALTIME — subject to NTP/operator time jumps",
            rationale=(
                "CLOCK_REALTIME is the wall clock: when ntpd or qnet adjusts time of day, it steps. A timeout "
                "computed against it can fire hours late or instantly; a velocity estimate divided by a "
                "negative dt is not a bug you find in testing — you find it in the field report. "
                "CLOCK_MONOTONIC on QNX never steps and is the only legal clock for control, measurement, "
                "and timeouts."
            ),
            fix="switch to CLOCK_MONOTONIC",
            qnx_doc=DOC_CLOCKS,
            snippet=unit.line_text(ln),
        ))
    return out


@rule(RuleMeta(
    rule_id="QNX-TM-003",
    title="Missing deadline miss detection in control loop",
    severity=Severity.WARNING,
    pack="timing",
    summary="Hard-RT loops should measure their own overruns — undetected deadline misses are silent failures.",
    qnx_doc=DOC_CNS,
))
def no_overrun_check(unit: SourceUnit, ctx) -> List[Finding]:
    out: List[Finding] = []
    # heuristic: file has clock_nanosleep TIMER_ABSTIME loops but never compares actual vs expected wakeup
    if "TIMER_ABSTIME" in unit.stripped and not re.search(r"(overrun|deadline|missed|late|jitter)", unit.stripped):
        m = re.search(r"TIMER_ABSTIME", unit.stripped)
        ln, col = line_col(unit.stripped, m.start())
        out.append(Finding(
            rule_id="QNX-TM-003",
            severity=Severity.WARNING,
            path=unit.path, line=ln, col=col,
            message="absolute-time loop never measures its own deadline overruns",
            rationale=(
                "A periodic loop that never compares scheduled vs actual wakeup time cannot detect its own "
                "failure. The first symptom of an overloaded system is deadline misses, and the loop itself "
                "is the only observer positioned to see them. RT systems that measure themselves degrade "
                "gracefully; ones that don't, fail silently."
            ),
            fix="clock_gettime(CLOCK_MONOTONIC) after wakeup, diff against deadline, count/log overruns",
            qnx_doc=DOC_CNS,
            snippet=unit.line_text(ln),
        ))
    return out
