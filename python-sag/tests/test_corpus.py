"""Runs the language-neutral compatibility corpus in ../corpus.

The corpus format is specified in corpus/README.md. Normative and
bug-compatible cases are asserted. Undefined cases are executed only to show
they do not crash the runner; their outcome is not asserted.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

CORPUS = Path(__file__).resolve().parents[2] / "corpus"
sys.path.insert(0, str(CORPUS / "tools"))

from sag_canon import canon_message, canon_value

from sag.context import MapContext
from sag.exceptions import SAGParseException
from sag.expression import ExpressionEvaluator
from sag.guardrail import GuardrailValidator
from sag.minifier import MessageMinifier
from sag.parser import SAGMessageParser


def _read(path: Path) -> str:
    return path.read_bytes().decode("utf-8")


def _meta(case: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in _read(case / "meta.txt").splitlines():
        key, _, value = line.partition(": ")
        out[key] = value
    return out


def _context(case: Path) -> MapContext:
    ctx = MapContext()
    for line in _read(case / "context.tsv").splitlines():
        path, typ, value = line.split("\t")
        if typ == "int":
            ctx.set(path, int(value))
        elif typ == "float":
            ctx.set(path, float(value))
        elif typ == "bool":
            ctx.set(path, value == "true")
        elif typ == "string":
            ctx.set(path, value)
        elif typ == "null":
            ctx.set(path, None)
        else:
            raise ValueError(f"unknown context type {typ}")
    return ctx


def _cases(kind: str) -> list[Path]:
    return sorted(p for p in (CORPUS / kind).iterdir() if p.is_dir())


def _ids(kind: str) -> list[str]:
    return [p.name for p in _cases(kind)]


def test_corpus_is_present():
    assert len(_cases("parse")) > 0
    assert len(_cases("expr")) > 0
    assert len(_cases("guardrail")) > 0


@pytest.mark.parametrize("case", _cases("parse"), ids=_ids("parse"))
def test_parse_case(case: Path):
    meta = _meta(case)
    text = _read(case / "input.sag")

    if meta["tag"] == "undefined":
        try:
            SAGMessageParser.parse(text)
        except SAGParseException:
            pass
        return

    if meta["expect"] == "error":
        with pytest.raises(SAGParseException):
            SAGMessageParser.parse(text)
        return

    message = SAGMessageParser.parse(text)
    ast = canon_message(message)
    assert ast + "\n" == _read(case / "expected.ast.json")

    minified = MessageMinifier.to_minified_string(message)
    assert minified == _read(case / "expected.min.sag")

    try:
        again = canon_message(SAGMessageParser.parse(minified))
        roundtrip = "stable" if again == ast else "changed"
    except SAGParseException:
        roundtrip = "unparseable"
    assert roundtrip == meta["roundtrip"]


@pytest.mark.parametrize("case", _cases("expr"), ids=_ids("expr"))
def test_expr_case(case: Path):
    meta = _meta(case)
    expr = _read(case / "expr.txt")
    ctx = _context(case)

    try:
        result = canon_value(ExpressionEvaluator.evaluate(expr, ctx))
    except SAGParseException:
        result = "error"

    if meta["tag"] == "undefined":
        return
    assert result + "\n" == _read(case / "expected.txt")


@pytest.mark.parametrize("case", _cases("guardrail"), ids=_ids("guardrail"))
def test_guardrail_case(case: Path):
    meta = _meta(case)
    message = SAGMessageParser.parse(_read(case / "input.sag"))
    outcome = GuardrailValidator.validate(message.statements[0], _context(case))
    result = "valid" if outcome.is_valid else f"invalid {outcome.error_code}"

    if meta["tag"] == "undefined":
        return
    assert result + "\n" == _read(case / "expected.txt")
