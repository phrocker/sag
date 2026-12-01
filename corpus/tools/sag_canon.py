"""Canonical, language-neutral text forms used by the SAG compatibility corpus.

The format is specified in corpus/README.md. Every implementation (Python,
Java, Rust) must produce byte-identical output for the same AST or value.
"""

from __future__ import annotations

import struct
from typing import Any


def canon_string(s: str) -> str:
    out = ['"']
    for ch in s:
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ord(ch) < 0x20:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def canon_value(v: Any) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        return '{"$f64":"' + struct.pack(">d", v).hex() + '"}'
    if isinstance(v, str):
        return canon_string(v)
    if isinstance(v, list):
        return "[" + ",".join(canon_value(x) for x in v) + "]"
    if isinstance(v, dict):
        keys = sorted(v.keys())
        return "{" + ",".join(canon_string(k) + ":" + canon_value(v[k]) for k in keys) + "}"
    raise TypeError(f"no canonical form for {type(v).__name__}")


def _obj(pairs: list[tuple[str, str]]) -> str:
    return "{" + ",".join(canon_string(k) + ":" + v for k, v in pairs) + "}"


def canon_statement(stmt: Any) -> str:
    name = type(stmt).__name__
    if name == "ActionStatement":
        return _obj([
            ("type", canon_string("action")),
            ("verb", canon_string(stmt.verb)),
            ("args", canon_value(list(stmt.args))),
            ("named_args", canon_value(dict(stmt.named_args))),
            ("policy", canon_value(stmt.policy)),
            ("policy_expr", canon_value(stmt.policy_expr)),
            ("priority", canon_value(stmt.priority)),
            ("reason", canon_value(stmt.reason)),
        ])
    if name == "QueryStatement":
        return _obj([
            ("type", canon_string("query")),
            ("expression", canon_value(stmt.expression)),
            ("constraint", canon_value(stmt.constraint)),
        ])
    if name == "AssertStatement":
        return _obj([
            ("type", canon_string("assert")),
            ("path", canon_string(stmt.path)),
            ("value", canon_value(stmt.value)),
        ])
    if name == "ControlStatement":
        return _obj([
            ("type", canon_string("control")),
            ("condition", canon_value(stmt.condition)),
            ("then", canon_statement(stmt.then_statement) if stmt.then_statement is not None else "null"),
            ("else", canon_statement(stmt.else_statement) if stmt.else_statement is not None else "null"),
        ])
    if name == "EventStatement":
        return _obj([
            ("type", canon_string("event")),
            ("name", canon_string(stmt.event_name)),
            ("args", canon_value(list(stmt.args))),
            ("named_args", canon_value(dict(stmt.named_args))),
        ])
    if name == "ErrorStatement":
        return _obj([
            ("type", canon_string("error")),
            ("code", canon_string(stmt.error_code)),
            ("message", canon_value(stmt.message)),
        ])
    if name == "FoldStatement":
        return _obj([
            ("type", canon_string("fold")),
            ("fold_id", canon_string(stmt.fold_id)),
            ("summary", canon_string(stmt.summary)),
            ("state", canon_value(stmt.state)),
        ])
    if name == "RecallStatement":
        return _obj([("type", canon_string("recall")), ("fold_id", canon_string(stmt.fold_id))])
    if name == "SubscribeStatement":
        return _obj([
            ("type", canon_string("subscribe")),
            ("topic", canon_string(stmt.topic)),
            ("filter", canon_value(stmt.filter_expr)),
        ])
    if name == "UnsubscribeStatement":
        return _obj([("type", canon_string("unsubscribe")), ("topic", canon_string(stmt.topic))])
    if name == "KnowledgeStatement":
        return _obj([
            ("type", canon_string("knowledge")),
            ("topic", canon_string(stmt.topic)),
            ("value", canon_value(stmt.value)),
            ("version", str(stmt.version)),
        ])
    raise TypeError(f"unknown statement {name}")


def canon_message(msg: Any) -> str:
    h = msg.header
    header = _obj([
        ("version", str(h.version)),
        ("id", canon_string(h.message_id)),
        ("src", canon_string(h.source)),
        ("dst", canon_string(h.destination)),
        ("ts", str(h.timestamp)),
        ("corr", canon_value(h.correlation)),
        ("ttl", canon_value(h.ttl)),
    ])
    stmts = "[" + ",".join(canon_statement(s) for s in msg.statements) + "]"
    return _obj([("header", header), ("statements", stmts)])
