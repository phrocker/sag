#!/usr/bin/env python3
"""Regenerate corpus case directories from cases.py using the reference
implementation (python-sag). Run from the repository root:

    python-sag/.venv/bin/python corpus/tools/build_corpus.py [--report]

Expected files for normative and bug-compatible cases are derived from the
reference and must be reviewed before they are committed. Undefined cases
only record what the reference did.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT.parent / "python-sag" / "src"))

import cases
from sag_canon import canon_message, canon_value

from sag.context import MapContext
from sag.exceptions import SAGParseException
from sag.expression import ExpressionEvaluator
from sag.guardrail import GuardrailValidator
from sag.minifier import MessageMinifier
from sag.parser import SAGMessageParser

BASELINE = "1.2.3"


def make_context(rows):
    ctx = MapContext()
    for path, typ, value in rows:
        ctx.set(path, convert(typ, value))
    return ctx


def convert(typ, value):
    if typ == "int":
        return int(value)
    if typ == "float":
        return float(value)
    if typ == "bool":
        return value == "true"
    if typ == "string":
        return value
    if typ == "null":
        return None
    raise ValueError(typ)


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))


def meta(tag, expect, note, extra=()):
    lines = [f"tag: {tag}", f"expect: {expect}", f"baseline: {BASELINE}", f"note: {note}"]
    lines.extend(extra)
    return "\n".join(lines) + "\n"


def context_tsv(rows):
    return "".join(f"{p}\t{t}\t{v}\n" for p, t, v in rows)


def describe_error(e: SAGParseException) -> str:
    """Error text for an observed file. Recursion failures are reduced to a
    fixed phrase because the interpreter's wording varies between versions."""
    if isinstance(e.__cause__, RecursionError) or "recursion" in str(e):
        return "recursion limit exceeded"
    return str(e)


def require_bmp(cid: str, text: str) -> None:
    """Canonical object keys are sorted by code point in Python and by UTF-16
    unit in Java. The two orders agree only inside the Basic Multilingual
    Plane, so the corpus stays inside it."""
    if any(ord(ch) > 0xFFFF for ch in text):
        raise SystemExit(f"{cid}: corpus inputs must stay within the Basic Multilingual Plane")


def run_parse(text):
    try:
        msg = SAGMessageParser.parse(text)
    except SAGParseException as e:
        return None, None, None, describe_error(e)
    ast = canon_message(msg)
    minified = MessageMinifier.to_minified_string(msg)
    try:
        again = canon_message(SAGMessageParser.parse(minified))
        roundtrip = "stable" if again == ast else "changed"
    except SAGParseException:
        roundtrip = "unparseable"
    return ast, minified, roundtrip, None


def run_expr(expr, rows):
    try:
        return canon_value(ExpressionEvaluator.evaluate(expr, make_context(rows)))
    except SAGParseException:
        return "error"


def run_guardrail(text, rows):
    msg = SAGMessageParser.parse(text)
    result = GuardrailValidator.validate(msg.statements[0], make_context(rows))
    return "valid" if result.is_valid else f"invalid {result.error_code}"


def main() -> int:
    report = "--report" in sys.argv
    for sub in ("parse", "expr", "guardrail"):
        shutil.rmtree(ROOT / sub, ignore_errors=True)

    for cid, tag, text, note in cases.PARSE:
        d = ROOT / "parse" / cid
        require_bmp(cid, text)
        ast, minified, roundtrip, err = run_parse(text)
        write(d / "input.sag", text)
        expect = "error" if err else "ok"
        if tag == cases.U:
            write(d / "meta.txt", meta(tag, "unspecified", note))
            if err:
                write(d / "observed.python.error.txt", err + "\n")
            else:
                write(d / "observed.python.ast.json", ast + "\n")
                write(d / "observed.python.min.sag", minified)
        else:
            extra = [f"roundtrip: {roundtrip}"] if not err else []
            write(d / "meta.txt", meta(tag, expect, note, extra))
            if not err:
                write(d / "expected.ast.json", ast + "\n")
                write(d / "expected.min.sag", minified)
        if report:
            shown = minified if minified else (err or "")
            print(f"{cid:34} {tag:15} {expect:6} {roundtrip or '':12} {shown[:90]!r}")

    for cid, tag, expr, rows, note in cases.EXPR:
        d = ROOT / "expr" / cid
        require_bmp(cid, expr)
        out = run_expr(expr, rows)
        write(d / "expr.txt", expr)
        write(d / "context.tsv", context_tsv(rows))
        if tag == cases.U:
            write(d / "meta.txt", meta(tag, "unspecified", note))
            write(d / "observed.python.txt", out + "\n")
        else:
            write(d / "meta.txt", meta(tag, "error" if out == "error" else "ok", note))
            write(d / "expected.txt", out + "\n")
        if report:
            print(f"{cid:34} {tag:15} {expr[:30]!r:34} -> {out}")

    for cid, tag, text, rows, note in cases.GUARDRAIL:
        d = ROOT / "guardrail" / cid
        require_bmp(cid, text)
        out = run_guardrail(text, rows)
        write(d / "input.sag", text)
        write(d / "context.tsv", context_tsv(rows))
        write(d / "meta.txt", meta(tag, "ok", note))
        write(d / "expected.txt", out + "\n")
        if report:
            print(f"{cid:34} {tag:15} -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
