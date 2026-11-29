"""Interrupt discipline on QNX.

QNX semantics encoded:

* On QNX Neutrino the ISR is not a thread: InterruptAttach() handlers run in
  a tightly constrained context — no blocking calls, no IPC waits, minimal
  work. The supported pattern is InterruptAttachEvent(): the kernel queues
  a sigevent and a real thread does the work at thread priority.
* Doing real work in an ISR steals time from EVERY priority level below —
  including your highest-priority application threads. This is the
  deterministic-latency killer that never shows up in load testing.
* Every InterruptAttach* return must be checked: attaching twice to the same
  vector or detaching wrong is a silent cascade failure.
"""
from __future__ import annotations

import re
from typing import List

from ..cparser import SourceUnit, line_col
from ..model import Finding, RuleMeta, Severity
from . import rule

DOC_ISR = "https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.sys_arch/topic/kernel_interrupts.html"
DOC_IAE = "https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/i/interruptattachevent.html"
DOC_TCTL = "https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/t/threadctl.html"

ISR_FORBIDDEN = re.compile(r"\b(printf|fprintf|malloc|free|new|delete|usleep|nanosleep|delay|pthread_mutex_lock|MsgSend|open|read|write|fopen)\b")


@rule(RuleMeta(
    rule_id="QNX-IS-001",
    title="Blocking/forbidden call inside ISR",
    severity=Severity.CRITICAL,
    pack="interrupts",
    summary="ISRs on QNX may not block, allocate, or do IPC — every forbidden call steals latency from the whole system.",
    qnx_doc=DOC_ISR,
))
def isr_forbidden(unit: SourceUnit, ctx) -> List[Finding]:
    out: List[Finding] = []
    # find functions passed to InterruptAttach (not AttachEvent)
    isr_names = set()
    for m in unit.finditer(r"InterruptAttach\s*\([^,]+,\s*(\w+)\s*,"):
        isr_names.add(m.group(1))
    for fn in unit.functions:
        if fn.name not in isr_names:
            continue
        body = unit.stripped[fn.body_start:fn.body_end]
        for m in ISR_FORBIDDEN.finditer(body):
            off = fn.body_start + m.start()
            ln, col = line_col(unit.stripped, off)
            out.append(Finding(
                rule_id="QNX-IS-001",
                severity=Severity.CRITICAL,
                path=unit.path, line=ln, col=col,
                message=f"'{m.group(1)}' called inside ISR '{fn.name}' — illegal in interrupt context",
                rationale=(
                    "A QNX ISR is not a thread: it cannot deschedule, so any blocking call either corrupts "
                    "state or — worse — succeeds and stalls every thread in the system below interrupt "
                    "priority while it waits. The supported pattern: keep the ISR to three lines "
                    "(read status, mask, return sigevent) and let a dedicated thread at proper priority "
                    "do the actual work via InterruptAttachEvent."
                ),
                fix="move work to a thread; ISR returns a sigevent only (InterruptAttachEvent pattern)",
                qnx_doc=DOC_ISR,
                snippet=unit.line_text(ln),
            ))
    return out


@rule(RuleMeta(
    rule_id="QNX-IS-002",
    title="InterruptAttach where AttachEvent is the correct primitive",
    severity=Severity.WARNING,
    pack="interrupts",
    summary="Handlers doing non-trivial work belong in threads — InterruptAttachEvent defers properly.",
    qnx_doc=DOC_IAE,
))
def attach_vs_event(unit: SourceUnit, ctx) -> List[Finding]:
    out: List[Finding] = []
    for m in unit.finditer(r"InterruptAttach\s*\("):
        ln, col = line_col(unit.stripped, m.start())
        # only warn if the handler body is > ~10 lines — find handler fn
        out.append(Finding(
            rule_id="QNX-IS-002",
            severity=Severity.WARNING,
            path=unit.path, line=ln, col=col,
            message="InterruptAttach registers a true ISR — verify handler is <10 lines and non-blocking",
            rationale=(
                "QNX offers InterruptAttachEvent for a reason: almost every real driver wants the kernel to "
                "deliver a pulse and a normal thread to do the work at a sane priority. A true ISR should "
                "be a handful of instructions. If this handler does more than unmask and return an event, "
                "it is consuming interrupt latency the rest of the system pays for."
            ),
            fix="prefer InterruptAttachEvent + worker thread unless microsecond response is proven necessary",
            qnx_doc=DOC_IAE,
            snippet=unit.line_text(ln),
        ))
    return out


@rule(RuleMeta(
    rule_id="QNX-IS-003",
    title="ThreadCtl I/O privilege requested in shared/global scope",
    severity=Severity.WARNING,
    pack="interrupts",
    summary="_NTO_TCTL_IO grants hardware privilege — scope it to the thread/function that needs it, not constructors.",
    qnx_doc=DOC_ISR,
))
def tctl_scope(unit: SourceUnit, ctx) -> List[Finding]:
    out: List[Finding] = []
    for m in unit.finditer(r"ThreadCtl\s*\(\s*_NTO_TCTL_IO"):
        fn = unit.function_at(m.start())
        if fn is None or re.match(r"(main|init|_init|setup)", fn.name or ""):
            ln, col = line_col(unit.stripped, m.start())
            out.append(Finding(
                rule_id="QNX-IS-003",
                severity=Severity.WARNING,
                path=unit.path, line=ln, col=col,
                message=f"_NTO_TCTL_IO called in '{fn.name if fn else 'file scope'}' — I/O privilege leaks to the whole process scope",
                rationale=(
                    "ThreadCtl(_NTO_TCTL_IO) elevates the calling thread to I/O privilege — the full "
                    "instruction-set/hardware access QNX gates behind this call. Granting it once at "
                    "process init means every thread that ever runs in this process inherits a privilege "
                    "it does not need; scope it inside the driver worker only."
                ),
                fix="call ThreadCtl(_NTO_TCTL_IO) at the top of the worker that touches hardware only",
                qnx_doc=DOC_TCTL,
                snippet=unit.line_text(ln),
            ))
    return out
