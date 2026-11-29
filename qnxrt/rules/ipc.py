"""QNX IPC (microkernel message passing) patterns.

QNX semantics encoded:

* QNX IPC is synchronous by design: MsgSend blocks the sender until the
  server replies. When an RT thread MsgSends to a server, QNX DOES boost the
  server's effective priority to the client's — but only if the server is
  blocked in MsgReceive. A server doing other work when the send arrives is
  not boosted. RT threads should never depend on server progress.
* Messages bigger than the server's receive buffer are copied in parts and
  reassembled — use MsgSendv with proper IOVs; underestimating server buffer
  sizes is a classic silent-truncation bug.
* Pulses are the only async primitive, and they don't queue countably —
  pulses of the same code to the same channel can coalesce. Never use pulse
  counting for flow control.
"""
from __future__ import annotations

import re
from typing import List

from ..cparser import SourceUnit, line_col
from ..model import Finding, RuleMeta, Severity
from . import rule

DOC_IPC = "https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.sys_arch/topic/kernel_ipc.html"
DOC_PULSE = "https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.sys_arch/topic/kernel_pulses.html"


@rule(RuleMeta(
    rule_id="QNX-IP-001",
    title="Blocking MsgSend in realtime thread",
    severity=Severity.ERROR,
    pack="ipc",
    summary="RT threads that MsgSend inherit the server's schedule — synchronous IPC is a deadline dependency.",
    qnx_doc=DOC_IPC,
))
def msgsend_in_rt(unit: SourceUnit, ctx) -> List[Finding]:
    out: List[Finding] = []
    rt_names = set()
    for fn in unit.functions:
        body = unit.stripped[fn.body_start:fn.body_end]
        if re.search(r"(sched_priority\s*=\s*(6[4-9]|[7-9]\d|1\d\d|2\d\d))", body):
            for m in re.finditer(r"pthread_create\s*\([^,]+,[^,]+,\s*(\w+)\s*,", body):
                rt_names.add(m.group(1))
    for fn in unit.functions:
        is_rt = fn.name in rt_names or re.search(r"(control|ctrl|rt_|_rt|servo|motor|fusion|estimator)", fn.name, re.I)
        if not is_rt:
            continue
        body = unit.stripped[fn.body_start:fn.body_end]
        for m in re.finditer(r"\b(MsgSend|MsgSendv|MsgSendnc)\s*\(", body):
            off = fn.body_start + m.start()
            ln, col = line_col(unit.stripped, off)
            out.append(Finding(
                rule_id="QNX-IP-001",
                severity=Severity.ERROR,
                path=unit.path, line=ln, col=col,
                message=f"'{m.group(1)}' in realtime thread '{fn.name}' — synchronous IPC inside deadline",
                rationale=(
                    "QNX priority inheritance across MsgSend only protects you while the server sits in "
                    "MsgReceive. If the server is computing, handling another client, or preempted, your RT "
                    "thread waits on a low-priority schedule. The RT-safe architecture: RT thread never "
                    "sends synchronously — it drops work into a lock-free queue and a non-RT proxy performs "
                    "the IPC."
                ),
                fix="decouple via lock-free ring + non-RT proxy thread doing MsgSend",
                qnx_doc=DOC_IPC,
                snippet=unit.line_text(ln),
            ))
    return out


@rule(RuleMeta(
    rule_id="QNX-IP-002",
    title="Pulse counting used for flow control",
    severity=Severity.ERROR,
    pack="ipc",
    summary="Pulses coalesce — counting them loses events under burst load.",
    qnx_doc=DOC_PULSE,
))
def pulse_counting(unit: SourceUnit, ctx) -> List[Finding]:
    out: List[Finding] = []
    if not re.search(r"MsgSendPulse|_PULSE_CODE", unit.stripped):
        return out
    # heuristic: counter incremented on pulse receive
    for m in unit.finditer(r"(?:_PULSE_CODE_MINAVAIL|pulse\.code|msg\.pulse)[^;]{0,120}(\+\+|count\s*=\s*\w+\s*\+\s*1)"):
        ln, col = line_col(unit.stripped, m.start())
        out.append(Finding(
            rule_id="QNX-IP-002",
            severity=Severity.ERROR,
            path=unit.path, line=ln, col=col,
            message="pulse receive appears to increment a counter — pulses coalesce, count is wrong under burst",
            rationale=(
                "QNX pulses are edge-triggered, not queued: if two pulses of the same code arrive before "
                "the receiver runs, they merge into one. Counting pulses as a proxy for events silently "
                "loses data exactly when the system is busiest. Carry sequence numbers in the pulse value "
                "or use a proper queue."
            ),
            fix="put a sequence counter in pulse value.sival_int, or switch to a lock-free ring buffer",
            qnx_doc=DOC_PULSE,
            snippet=unit.line_text(ln),
        ))
    return out


@rule(RuleMeta(
    rule_id="QNX-IP-003",
    title="ChannelCreate/ConnectAttach return unchecked",
    severity=Severity.WARNING,
    pack="ipc",
    summary="Channel setup failures cascade silently — check every return.",
    qnx_doc=DOC_IPC,
))
def ipc_unchecked(unit: SourceUnit, ctx) -> List[Finding]:
    out: List[Finding] = []
    for m in unit.finditer(r"(?<![=!\w])((?:ChannelCreate|ConnectAttach|name_attach)\s*\([^;]*\))\s*;"):
        # if the result is assigned, assume the caller checks it (assignment visible on same line)
        ls = unit.stripped.rfind("\n", 0, m.start()) + 1
        if re.search(r"\w+\s*=\s*$", unit.stripped[ls:m.start()]):
            continue
        ln, col = line_col(unit.stripped, m.start())
        out.append(Finding(
            rule_id="QNX-IP-003",
            severity=Severity.WARNING,
            path=unit.path, line=ln, col=col,
            message=f"{m.group(1).split('(')[0]} return value unchecked",
            rationale=(
                "A failed channel or connection on QNX returns -1 and every subsequent IPC operation on it "
                "fails equally quietly. In a microkernel system, half the system design IS the IPC topology — "
                "its construction errors deserve immediate, loud failure."
            ),
            fix="check return, log + abort on failure at startup",
            qnx_doc=DOC_IPC,
            snippet=unit.line_text(ln),
        ))
    return out
