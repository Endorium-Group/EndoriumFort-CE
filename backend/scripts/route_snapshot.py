#!/usr/bin/env python3
"""Refactor safety net: snapshot every Crow route in backend/src.

Output (stdout), one line per route, sorted and independent of the file a
route lives in, so a pure code move leaves it byte-identical:

    <macro> <path> <methods> <sha256-of-handler-and-callback-chain-without-whitespace>

A route whose handler text changes, disappears, appears, or changes method
shows up in `diff`. Comments are kept in the hash on purpose: a pure move must
carry them along unchanged.

Usage:  python3 -I backend/scripts/route_snapshot.py [src_dir] > snapshot.txt
"""
import hashlib
import re
import sys
from pathlib import Path

MACROS = ("CROW_WEBSOCKET_ROUTE", "CROW_ROUTE", "CROW_CATCHALL_ROUTE")
MACRO_RE = re.compile(r"\b(CROW_WEBSOCKET_ROUTE|CROW_ROUTE|CROW_CATCHALL_ROUTE)\s*\(")


def skip_literal(s, i):
    """i at an opening quote; return index just past the literal."""
    q = s[i]
    i += 1
    while i < len(s):
        if s[i] == "\\":
            i += 2
            continue
        if s[i] == q:
            return i + 1
        i += 1
    return i


def match_paren(s, i):
    """s[i] == '('; return index of the matching ')'. Skips strings, chars,
    comments and raw strings."""
    depth = 0
    n = len(s)
    while i < n:
        c = s[i]
        if c == "/" and s.startswith("//", i):
            i = s.find("\n", i)
            if i < 0:
                return n
            continue
        if c == "/" and s.startswith("/*", i):
            i = s.find("*/", i) + 2
            continue
        if c == "R" and s.startswith('R"', i):
            m = re.compile(r'R"([^(\s]*)\(').match(s, i)
            if m:
                end = s.find(")" + m.group(1) + '"', m.end())
                i = end + len(m.group(1)) + 2
                continue
        if c in "\"'":
            i = skip_literal(s, i)
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise ValueError("unbalanced parens")


def parse(path, text):
    out = []
    for m in MACRO_RE.finditer(text):
        # Ignore mentions in comments/strings: macro must start a statement.
        line_start = text.rfind("\n", 0, m.start()) + 1
        if text[line_start:m.start()].strip():
            continue
        open_i = m.end() - 1
        close_i = match_paren(text, open_i)
        args = text[open_i + 1:close_i]
        path_lit = " ".join(args.split(",", 1)[1].split()) if "," in args else ""
        methods = ""
        j = close_i + 1
        handler = ""
        chain = []
        while True:
            while j < len(text) and text[j].isspace():
                j += 1
            if j >= len(text):
                break
            if text[j] == ".":
                k = j + 1
                while k < len(text) and (text[k].isalnum() or text[k] == "_"):
                    k += 1
                name = text[j + 1:k]
                while k < len(text) and text[k].isspace():
                    k += 1
                if k < len(text) and text[k] == "(":
                    e = match_paren(text, k)
                    if name == "methods":
                        methods = "".join(text[k + 1:e].split())
                    else:
                        chain.append(name + text[k:e + 1])
                    j = e + 1
                    continue
                break
            if text[j] == "(":
                e = match_paren(text, j)
                handler = text[j:e + 1]
                break
            if text[j] in ".":
                break
            break
        body = "".join(chain) + handler
        h = hashlib.sha256("".join(body.split()).encode()).hexdigest()[:16]
        out.append((m.group(1), path_lit, methods, h, bool(body)))
    return out


def main():
    root = Path(sys.argv[1] if len(sys.argv) > 1 else "backend/src")
    rows = []
    for p in sorted(root.rglob("*")):
        if p.suffix not in (".cc", ".h"):
            continue
        for macro, path_lit, methods, h, has_handler in parse(p, p.read_text()):
            if not has_handler:
                continue  # macro mention in a comment/#define, not a route
            rows.append(f"{macro} {path_lit} [{methods}] {h}")
    rows.sort()
    sys.stdout.write("\n".join(rows) + "\n")
    sys.stderr.write(f"{len(rows)} routes\n")


if __name__ == "__main__":
    main()
