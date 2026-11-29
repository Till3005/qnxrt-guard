# Real-world validation — qnx-ports.org repositories

qnxrt-guard was run against real QNX ecosystem ports (github.com/qnx-ports, the
official upstream port collection for QNX 8.0):

| Repository | Findings | Rules fired |
|---|---|---|
| cpuinfo | 20 | QNX-ND-001, QNX-ND-002 |
| lighttpd1.4 | 6 | QNX-BF-001, QNX-ND-001, QNX-TM-002 |
| tinyxml2 | 1 | (warning) |

Raw reports: `cpuinfo-report.json`, `lighttpd-report.json`.

Triage notes (honest methodology): findings in code that never runs realtime
are informational by design — the analyzer cannot prove cross-file realtime
intent, so it reports with severity calibrated for review, not blind CI-gating.
Notable true positive: `CLOCK_REALTIME` usage in lighttpd timing paths
(QNX-TM-002) — correct on a generic server, wrong on a realtime target, exactly
the class of port-time defect QNX reviewers hunt for.
