"""QNX-specific priority-correctness rules.

QNX semantics these rules encode (from the QNX SDP 8.0 system architecture
and pthreads documentation):

* QNX thread priorities range 0 (idle) to 255; the range above 64 is the
  preserve of critical realtime threads in most production systems, and
  procnto's kernel threads sit at 255.
* POSIX mutexes on QNX do NOT inherit priority by default: unless the mutex
  attributes include PTHREAD_PRIO_INHERIT (set via
  pthread_mutexattr_setprotocol), a high-priority thread blocked on a mutex
  held by a low-priority thread suffers unbounded priority inversion when a
  medium-priority thread preempts the holder. On QNX this is the single most
  common cause of "impossible" deadline misses in the field.
* pthread_barrier and pthread_cond have no priority-inheritance protocol at
  all — using them across priority bands is a design smell in RT paths.
* ThreadCtl(_NTO_TCTL_IO) is required before any hardware I/O privilege;
  forgetting it segfaults, but calling it in a library constructor leaks I/O
  privilege into threads that don't need it — privilege should be scoped.
"""
from __future__ import annotations

import re
from typing import List

from ..cparser import SourceUnit, line_col
from ..model import Finding, RuleMeta, Severity
from . import rule

DOC_MUTEX = "https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/p/pthread_mutexattr_setprotocol.html"
DOC_PRIO = "https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.sys_arch/topic/kernel_threads_priorities.html"
DOC_TCTL = "https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/t/threadctl.html"


@rule(RuleMeta(
    rule_id="QNX-PI-001",
    title="Shared mutex without PTHREAD_PRIO_INHERIT",
    severity=Severity.CRITICAL,
    pack="priority",
    summary="Mutexes shared across priority bands must opt into priority inheritance on QNX — it is off by default.",
    qnx_doc=DOC_MUTEX,
))
def mutex_no_inherit(unit: SourceUnit, ctx) -> List[Finding]:
    out: List[Finding] = []
    src = unit.stripped

    # collect attr-configured mutexes: pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT)
    inherited_attrs = set()
    for m in unit.finditer(r"pthread_mutexattr_setprotocol\s*\(\s*&?\s*(\w+)\s*,\s*PTHREAD_PRIO_INHERIT"):
        inherited_attrs.add(m.group(1))

    # static initializers are never inheriting: PTHREAD_MUTEX_INITIALIZER
    for m in unit.finditer(r"pthread_mutex_t\s+(\w+)\s*=\s*PTHREAD_MUTEX_INITIALIZER"):
        ln, col = line_col(src, m.start())
        out.append(Finding(
            rule_id="QNX-PI-001",
            severity=Severity.CRITICAL,
            path=unit.path, line=ln, col=col,
            message=f"mutex '{m.group(1)}' uses PTHREAD_MUTEX_INITIALIZER — priority inheritance is OFF",
            rationale=(
                "On QNX, mutexes do not inherit the owner's priority unless PTHREAD_PRIO_INHERIT is set. "
                "If this mutex is ever shared between threads of different priorities, a medium-priority "
                "thread can preempt the low-priority holder and leave the high-priority waiter blocked "
                "indefinitely — the classic unbounded priority inversion. Static initializers carry the "
                "default protocol, so this mutex cannot be made safe at runtime."
            ),
            fix="initialize with pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT) + pthread_mutex_init()",
            qnx_doc=DOC_MUTEX,
            snippet=unit.line_text(ln),
        ))

    # dynamic init: pthread_mutex_init(&m, &attr) where attr has no inherit; or NULL attr
    for m in unit.finditer(r"pthread_mutex_init\s*\(\s*&\s*(\w+)\s*,\s*(NULL|0|&\s*(\w+))\s*\)"):
        mutex, attr = m.group(1), m.group(3)
        if attr is None or attr not in inherited_attrs:
            # skip if mutex is function-local and never leaves the thread (cheap heuristic)
            ln, col = line_col(src, m.start())
            why = "with NULL attributes" if attr is None else f"with attribute block '{attr}' that never receives PTHREAD_PRIO_INHERIT"
            out.append(Finding(
                rule_id="QNX-PI-001",
                severity=Severity.CRITICAL,
                path=unit.path, line=ln, col=col,
                message=f"mutex '{mutex}' initialized {why}",
                rationale=(
                    "QNX mutexes default to PTHREAD_PRIO_INHERIT off. Any cross-priority sharing then exposes "
                    "the system to unbounded priority inversion — the failure mode that took down the Mars "
                    "Pathfinder. If this mutex is provably single-threaded, suppress this rule with a "
                    "// qnxrt:ignore QNX-PI-001 comment; otherwise fix the protocol."
                ),
                fix="pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT) before pthread_mutex_init()",
                qnx_doc=DOC_MUTEX,
                snippet=unit.line_text(ln),
            ))
    return out


@rule(RuleMeta(
    rule_id="QNX-PI-002",
    title="Priority inversion trio: pthread_cond / barrier across RT boundaries",
    severity=Severity.ERROR,
    pack="priority",
    summary="QNX condvars and barriers have no inheritance protocol — bounding them across priority bands needs redesign.",
    qnx_doc=DOC_PRIO,
))
def condvar_in_rt(unit: SourceUnit, ctx) -> List[Finding]:
    out: List[Finding] = []
    # flag cond waits inside threads we can prove are realtime (priority constant >= 64 set nearby)
    rt_priorities = bool(re.search(r"pthread_setschedprio|schedparam[^;]*\b(6[4-9]|[7-9]\d|1\d\d|2[0-5]\d)\b", unit.stripped))
    if not rt_priorities:
        return out
    for m in unit.finditer(r"pthread_cond_(?:timed)?wait\s*\("):
        ln, col = line_col(unit.stripped, m.start())
        out.append(Finding(
            rule_id="QNX-PI-002",
            severity=Severity.WARNING,
            path=unit.path, line=ln, col=col,
            message="pthread_cond_wait in a file that creates priority ≥64 threads",
            rationale=(
                "Condvars have no priority inheritance on any POSIX system, QNX included: the waking "
                "thread's priority does not propagate. In a design with realtime threads (≥64), the "
                "QNX-idiomatic primitive is a pulse across a channel (MsgDeliverEvent) — pulses carry the "
                "sender's priority to the receiver, which is exactly the semantic a realtime waiter needs."
            ),
            fix="replace condvar signalling with a QNX pulse (sigevent + MsgDeliverEvent) for RT participants",
            qnx_doc=DOC_PRIO,
            snippet=unit.line_text(ln),
        ))
    return out


@rule(RuleMeta(
    rule_id="QNX-PI-003",
    title="Fixed priority too close to kernel band",
    severity=Severity.WARNING,
    pack="priority",
    summary="Application threads above priority 250 compete with procnto kernel threads — almost never correct.",
    qnx_doc=DOC_PRIO,
))
def extreme_priority(unit: SourceUnit, ctx) -> List[Finding]:
    out: List[Finding] = []
    for m in unit.finditer(r"(?:sched_param\s+\w+\s*=\s*\{|\.sched_priority\s*=|sched_priority\s*=\s*)(\d{3})"):
        val = int(m.group(1))
        if val >= 250:
            ln, col = line_col(unit.stripped, m.start())
            out.append(Finding(
                rule_id="QNX-PI-003",
                severity=Severity.WARNING,
                path=unit.path, line=ln, col=col,
                message=f"thread priority {val} is inside the kernel band (procnto runs at 255)",
                rationale=(
                    "On QNX Neutrino the microkernel's own threads and interrupt processing compete at "
                    "priority 255. Application threads at 250+ can starve kernel bookkeeping and produce "
                    "system-wide latency spikes that no amount of application tuning will fix — the "
                    "scheduler simply cannot preempt what it cannot reach."
                ),
                fix="cap application realtime threads in the 64–200 band; leave 250+ to procnto",
                qnx_doc=DOC_PRIO,
                snippet=unit.line_text(ln),
            ))
    return out
