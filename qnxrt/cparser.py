"""Lightweight C/C++ source scanner.

Not a full parser — a context-aware lexical scanner that understands enough
C to be precise where it matters: comments and strings are stripped without
losing line positions, function boundaries are tracked, brace depth is
tracked, and simple intra-file dataflow facts (which mutexes are configured
with which attrs, which threads are created with which priorities) are
extracted with typed records.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional, Tuple


def strip_comments_strings(text: str) -> str:
    """Remove comments and string/char literals, preserving line/column layout."""
    out = list(text)
    i, n = 0, len(text)
    state = "code"  # code | line_comment | block_comment | dquote | squote
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if state == "code":
            if c == "/" and nxt == "/":
                state = "line_comment"
                out[i] = " "
            elif c == "/" and nxt == "*":
                state = "block_comment"
                out[i] = " "
            elif c == '"':
                state = "dquote"
            elif c == "'":
                state = "squote"
        elif state == "line_comment":
            if c == "\n":
                state = "code"
            else:
                out[i] = " "
        elif state == "block_comment":
            if c == "*" and nxt == "/":
                out[i] = " "
                i += 1
                out[i] = " "
                state = "code"
            elif c != "\n":
                out[i] = " "
        elif state == "dquote":
            if c == "\\":
                out[i] = " "
                if i + 1 < n and text[i + 1] != "\n":
                    out[i + 1] = " "
                    i += 1
            elif c == '"':
                state = "code"
            elif c != "\n":
                out[i] = " "
        elif state == "squote":
            if c == "\\":
                out[i] = " "
                if i + 1 < n and text[i + 1] != "\n":
                    out[i + 1] = " "
                    i += 1
            elif c == "'":
                state = "code"
            elif c != "\n":
                out[i] = " "
        i += 1
    return "".join(out)


@dataclass
class FunctionSpan:
    name: str
    start_line: int
    end_line: int
    body_start: int  # offset of '{' in stripped text
    body_end: int


# Matches the line introducing a function definition (heuristic but solid for
# typical embedded style: return type + name + args + opening brace).
FUNC_RE = re.compile(
    r"^\s*(?:static\s+|inline\s+|extern\s+|const\s+)*"
    r"(?:void|int|long|short|char|float|double|unsigned|signed|bool|size_t|ssize_t|uint\d+_t|int\d+_t|pid_t|pthread_t|struct\s+\w+|\w+_t|\w+)"
    r"\s*(?:\*\s*)*"
    r"(\w+)\s*\(([^;{}]*)\)\s*(?:__attribute__\s*\(\(.+\)\)\s*)?\{",
    re.MULTILINE,
)


def find_functions(stripped: str) -> List[FunctionSpan]:
    spans: List[FunctionSpan] = []
    for m in FUNC_RE.finditer(stripped):
        name = m.group(1)
        if name in ("if", "while", "for", "switch"):
            continue
        body_start = m.end() - 1  # at '{'
        depth = 0
        i = body_start
        while i < len(stripped):
            if stripped[i] == "{":
                depth += 1
            elif stripped[i] == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        start_line = stripped.count("\n", 0, m.start()) + 1
        end_line = stripped.count("\n", 0, i) + 1
        spans.append(FunctionSpan(name, start_line, end_line, body_start, i))
    return spans


def line_col(text: str, offset: int) -> Tuple[int, int]:
    line = text.count("\n", 0, offset) + 1
    last_nl = text.rfind("\n", 0, offset)
    col = offset - last_nl
    return line, col


@dataclass
class SourceUnit:
    path: str
    raw: str
    stripped: str
    functions: List[FunctionSpan] = field(default_factory=list)

    @classmethod
    def load(cls, path: str) -> "SourceUnit":
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            raw = f.read()
        stripped = strip_comments_strings(raw)
        return cls(path, raw, stripped, find_functions(stripped))

    def line_text(self, line: int) -> str:
        lines = self.raw.splitlines()
        if 1 <= line <= len(lines):
            return lines[line - 1].strip()
        return ""

    def function_at(self, offset: int) -> Optional[FunctionSpan]:
        best = None
        for fn in self.functions:
            if fn.body_start <= offset <= fn.body_end:
                if best is None or fn.body_start > best.body_start:
                    best = fn
        return best

    def finditer(self, pattern: str, flags: int = 0):
        return re.finditer(pattern, self.stripped, flags)


C_EXTS = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"}
