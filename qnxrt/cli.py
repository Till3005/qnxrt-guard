"""qnxrt — command-line interface."""
from __future__ import annotations

import argparse
import json
import sys
from typing import List

from .analyzer import analyze_path
from .model import Finding, Severity
from .sarif import to_sarif

RESET = "\033[0m"
COLORS = {
    Severity.INFO: "\033[36m",
    Severity.WARNING: "\033[33m",
    Severity.ERROR: "\033[31m",
    Severity.CRITICAL: "\033[1;31m",
}

ICON = {
    Severity.INFO: "ℹ",
    Severity.WARNING: "▲",
    Severity.ERROR: "✖",
    Severity.CRITICAL: "☠",
}


def _print_fancy(findings: List[Finding], use_color: bool) -> None:
    by_sev = {}
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
    for f in findings:
        c = COLORS[f.severity] if use_color else ""
        r = RESET if use_color else ""
        print(f"{c}{ICON[f.severity]} {Severity.label(f.severity).upper():8} {f.rule_id}{r}")
        print(f"   {f.path}:{f.line}:{f.col}")
        print(f"   {f.message}")
        if f.snippet:
            print(f"   {c}│{r} {f.snippet}")
        print(f"   → {f.rationale[:160]}{'…' if len(f.rationale) > 160 else ''}")
        if f.fix:
            print(f"   fix: {f.fix}")
        if f.qnx_doc:
            print(f"   doc: {f.qnx_doc}")
        print()
    if findings:
        summary = ", ".join(f"{n} {Severity.label(s)}" for s, n in sorted(by_sev.items(), reverse=True))
        print(f"qnxrt-guard: {len(findings)} findings ({summary})")
    else:
        print("qnxrt-guard: clean — no realtime correctness issues found")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="qnxrt",
        description="Real-time correctness analyzer for QNX 8.0 — find determinism bugs before hardware does.",
    )
    ap.add_argument("path", nargs="?", default=".", help="project root to analyze (default: .)")
    ap.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    ap.add_argument("--out", "-o", help="output file (default: stdout)")
    ap.add_argument("--severity", choices=["info", "warning", "error", "critical"], default="info",
                    help="minimum severity to report")
    ap.add_argument("--fail-on", choices=["none", "warning", "error", "critical"], default="error",
                    help="exit non-zero if findings at this severity or above (default: error)")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--rules", action="store_true", help="list rule catalog and exit")
    args = ap.parse_args(argv)

    if args.rules:
        from .rules import RULES, load_all
        load_all()
        for m in RULES:
            print(f"{m.rule_id}  [{m.pack}]  {Severity.label(m.severity):8}  {m.title}")
            print(f"          {m.summary}")
        return 0

    findings = analyze_path(args.path)
    minsev = {"info": Severity.INFO, "warning": Severity.WARNING, "error": Severity.ERROR, "critical": Severity.CRITICAL}[args.severity]
    findings = [f for f in findings if f.severity >= minsev]

    if args.format == "sarif":
        payload = to_sarif(findings)
    elif args.format == "json":
        payload = json.dumps({"tool": "qnxrt-guard", "count": len(findings),
                              "findings": [f.as_dict() for f in findings]}, indent=2)
    else:
        payload = None

    if payload is not None:
        if args.out:
            with open(args.out, "w") as fo:
                fo.write(payload)
            print(f"wrote {args.format} → {args.out}")
        else:
            print(payload)
    else:
        _print_fancy(findings, use_color=(not args.no_color and sys.stdout.isatty()))

    threshold = {"none": Severity.CRITICAL + 1, "warning": Severity.WARNING,
                 "error": Severity.ERROR, "critical": Severity.CRITICAL}[args.fail_on]
    worst = max((f.severity for f in findings), default=Severity.INFO)
    return 1 if worst >= threshold else 0


if __name__ == "__main__":
    sys.exit(main())
