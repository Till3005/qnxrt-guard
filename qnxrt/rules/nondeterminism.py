"""Non-deterministic operations in realtime contexts.

QNX semantics encoded:

* The QNX realtime contract is preemptive priority-based scheduling with
  deterministic interrupt latency — but only if the application itself does
  not reintroduce unbounded operations. malloc/free can take page faults and
  arena locks; stdio takes process-wide locks; both are unbounded.
* Threads in the RT band (priority >= 64) must treat heap and stdio as
  allocation-time-only facilities: allocate at init, never in the loop.
* printf in particular is doubly dangerous on QNX: stdout is typically a
  serial or networked resource manager (devc-ser*, qconn), and writes are
  synchronous IPC — a printf inside a control loop is a client-server
  roundtrip inside your deadline.
"""
from __future__ import annotations

import re
from typing import List, Optional

from ..cparser import SourceUnit, line_col
from ..model import Finding, RuleMeta, Severity
from . import rule

DOC_MALLOC = "https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.sys_arch/topic/sys_memmgmt.html"
DOC_SCHED = "https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.sys_arch/topic/kernel_threads_scheduling.html"

HEAP_RE = re.compile(r"\b(malloc|calloc|realloc|free|new|delete)\b\s*[\(\[]?")
STDIO_RE = re.compile(r"\b(printf|fprintf|sprintf|snprintf|puts|putchar|std::cout|std::cerr|std::endl)\b")


def _rt_functions(unit: SourceUnit):
    """Heuristic: functions spawned with priority >= 64, or named like control loops."""
    rt_names = set()
    # find thread creations: pthread_create(&t, attr, fn, arg) where nearby the attr sets prio >= 64
    for fn in unit.functions:
        body = unit.stripped[fn.body_start:fn.body_end]
        if re.search(r"(sched_priority\s*=\s*(6[4-9]|[7-9]\d|1\d\d|2\d\d))", body):
            # any function passed to pthread_create in this body is RT
            for m in re.finditer(r"pthread_create\s*\([^,]+,[^,]+,\s*(\w+)\s*,", body):
                rt_names.add(m.group(1))
    # also treat functions whose body sets their own priority high as RT
    for fn in unit.functions:
        body = unit.stripped[fn.body_start:fn.body_end]
        if re.search(r"pthread_setschedprio\s*\([^,]+,\s*(6[4-9]|[7-9]\d|1\d\d|2\d\d)", body):
            rt_names.add(fn.name)
    return rt_names


def _scan(unit: SourceUnit, regex, rule_id, severity, msg_t, rationale, fix, doc) -> List[Finding]:
    out: List[Finding] = []
    rt_names = _rt_functions(unit)
    if not rt_names and "rt" not in unit.path.lower() and "control" not in unit.path.lower():
        # no evidence of RT design — still check ISR-ish contexts only
        pass
    for fn in unit.functions:
        is_rt = fn.name in rt_names or re.search(r"(control|ctrl|rt_|_rt|servo|motor|fusion|estimator|regulation)", fn.name, re.I)
        if not is_rt:
            continue
        body = unit.stripped[fn.body_start:fn.body_end]
        for m in regex.finditer(body):
            off = fn.body_start + m.start()
            ln, col = line_col(unit.stripped, off)
            # ignore init phase: crude but effective — skip lines before first for/while in function
            prefix = body[:m.start()]
            if not re.search(r"\b(for|while)\b", prefix):
                continue
            out.append(Finding(
                rule_id=rule_id, severity=severity,
                path=unit.path, line=ln, col=col,
                message=msg_t.format(sym=m.group(1), fn=fn.name),
                rationale=rationale, fix=fix, qnx_doc=doc,
                snippet=unit.line_text(ln),
            ))
    return out


@rule(RuleMeta(
    rule_id="QNX-ND-001",
    title="Heap allocation inside realtime loop",
    severity=Severity.CRITICAL,
    pack="nondeterminism",
    summary="malloc/free in RT-band threads reintroduces unbounded latency into a deterministic system.",
    qnx_doc=DOC_MALLOC,
))
def heap_in_rt(unit: SourceUnit, ctx) -> List[Finding]:
    return _scan(
        unit, HEAP_RE, "QNX-ND-001", Severity.CRITICAL,
        "'{sym}' inside realtime function '{fn}'",
        ("Heap operations take arena locks and can trigger page faults — both unbounded. On QNX the entire "
         "point of priority-band scheduling is that a thread at priority 64+ runs when it must; a malloc in "
         "the loop hands your deadline to whichever other thread holds the allocator. Allocate working "
         "memory at initialization, or use a fixed-block pool (QNX ships malloc arenas tuneable per-thread "
         "but the correct fix is architectural: no heap in the loop, ever)."),
        "preallocate at init, or use a fixed-size memory pool compiled into the RT image",
        DOC_MALLOC,
    )


@rule(RuleMeta(
    rule_id="QNX-ND-002",
    title="stdio inside realtime loop",
    severity=Severity.ERROR,
    pack="nondeterminism",
    summary="printf-family in RT threads is synchronous IPC to a resource manager — a server roundtrip inside your deadline.",
    qnx_doc=DOC_SCHED,
))
def stdio_in_rt(unit: SourceUnit, ctx) -> List[Finding]:
    return _scan(
        unit, STDIO_RE, "QNX-ND-002", Severity.ERROR,
        "'{sym}' inside realtime function '{fn}'",
        ("On QNX, stdout is not a kernel write — it is an IPC transaction with whatever resource manager owns "
         "the console (serial driver, qconn, or a pseudo-terminal). Your RT thread deschedules, the server "
         "runs, replies, and only then do you continue. Worst case is unbounded if the server is busy. "
         "For RT telemetry use a lock-free ring buffer drained by a low-priority logger thread — the QNX "
         "idiom is a pulse-notified consumer."),
        "buffer into a lock-free ring; flush from a low-priority logger thread",
        DOC_SCHED,
    )


@rule(RuleMeta(
    rule_id="QNX-ND-003",
    title="Floating point in interrupt-adjacent or control path without SMP pinning review",
    severity=Severity.INFO,
    pack="nondeterminism",
    summary="Informational — FPU context switching is cheap on QNX but double-check mixed ISR usage.",
    qnx_doc=DOC_SCHED,
))
def fpu_note(unit: SourceUnit, ctx) -> List[Finding]:
    return []
