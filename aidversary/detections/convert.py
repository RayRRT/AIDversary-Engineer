"""Sigma -> SPL converter, aware of the field profile.

Honest by design: it supports a subset of Sigma's ``condition`` grammar and of
the field modifiers. Faced with anything outside the subset it raises
``SigmaConversionError`` instead of producing SPL that would match too little or
too much. This way an imported rule either converts correctly or it is known
that it could not be converted.

Supported condition grammar
----------------------------
    expr   := term (OR term)*
    term   := factor (AND factor)*
    factor := NOT factor | '(' expr ')' | quant | NAME
    quant  := ('1' | 'all') 'of' (NAME['*'] | 'them')

Supported field modifiers: ``contains``, ``startswith``, ``endswith``,
``all`` and simple equality. In ``rawtext`` mode they all degrade to the value
as a full-text term (wildcards are trimmed). ``EventID`` is translated to
``EventCode=N`` (which does exist in the lab, even though the other fields do
not).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .fieldmap import FieldProfile
from .sigma import SigmaRule


class SigmaConversionError(Exception):
    """The rule could not be converted to the supported subset."""


# --------------------------------------------------------------------------
# condition AST
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class _Ref:
    name: str


@dataclass(frozen=True)
class _Quant:
    mode: str          # "1" or "all"
    pattern: str       # name, "name*" or "them"


@dataclass(frozen=True)
class _Not:
    child: Any


@dataclass(frozen=True)
class _And:
    children: tuple


@dataclass(frozen=True)
class _Or:
    children: tuple


def _tokenize(condition: str) -> list[str]:
    # Split parentheses out as their own tokens.
    spaced = condition.replace("(", " ( ").replace(")", " ) ")
    return spaced.split()


class _Parser:
    def __init__(self, tokens: list[str]) -> None:
        self.toks = tokens
        self.i = 0

    def peek(self) -> str | None:
        return self.toks[self.i] if self.i < len(self.toks) else None

    def next(self) -> str:
        tok = self.toks[self.i]
        self.i += 1
        return tok

    def parse(self):
        node = self.parse_expr()
        if self.peek() is not None:
            raise SigmaConversionError(
                f"unsupported condition: leftover '{self.peek()}'"
            )
        return node

    def parse_expr(self):
        children = [self.parse_term()]
        while (self.peek() or "").lower() == "or":
            self.next()
            children.append(self.parse_term())
        return children[0] if len(children) == 1 else _Or(tuple(children))

    def parse_term(self):
        children = [self.parse_factor()]
        while (self.peek() or "").lower() == "and":
            self.next()
            children.append(self.parse_factor())
        return children[0] if len(children) == 1 else _And(tuple(children))

    def parse_factor(self):
        tok = self.peek()
        if tok is None:
            raise SigmaConversionError("incomplete condition")
        low = tok.lower()
        if low == "not":
            self.next()
            return _Not(self.parse_factor())
        if tok == "(":
            self.next()
            node = self.parse_expr()
            if self.peek() != ")":
                raise SigmaConversionError("missing ')' in the condition")
            self.next()
            return node
        if low in ("1", "all"):
            return self.parse_quant()
        # block name
        self.next()
        return _Ref(tok)

    def parse_quant(self):
        mode = self.next().lower()           # "1" or "all"
        of = self.peek()
        if (of or "").lower() != "of":
            raise SigmaConversionError(f"expected 'of' after '{mode}'")
        self.next()
        pat = self.peek()
        if pat is None:
            raise SigmaConversionError("quantifier without pattern")
        self.next()
        return _Quant(mode="1" if mode == "1" else "all", pattern=pat)


def _parse_condition(condition: str):
    if not condition.strip():
        raise SigmaConversionError("empty condition")
    return _Parser(_tokenize(condition)).parse()


# --------------------------------------------------------------------------
# Selection block -> SPL fragment
# --------------------------------------------------------------------------

_MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "cased"}


def _split_field(key: str) -> tuple[str, list[str]]:
    parts = key.split("|")
    return parts[0], [p.lower() for p in parts[1:]]


def _term(value: Any) -> str:
    """A value -> quoted full-text term.

    Trims the ``*`` wildcards and the leading path backslash (e.g. ``endswith:
    \\tasklist.exe`` -> ``tasklist.exe``), but PRESERVES the inner spaces: in
    ``contains: ' user '`` the spaces are significant.
    """
    s = str(value).strip("*").lstrip("\\")
    s = s.replace('"', '\\"')
    return f'"{s}"'


def _cim_value(value: Any, mods: list[str]) -> str:
    s = str(value).replace('"', '\\"')
    if "contains" in mods:
        return f'"*{s}*"'
    if "startswith" in mods:
        return f'"{s}*"'
    if "endswith" in mods:
        return f'"*{s}"'
    return f'"{s}"'


def _field_fragment(key: str, value: Any, profile: FieldProfile) -> str | None:
    field_name, mods = _split_field(key)
    unknown = [m for m in mods if m not in _MODIFIERS]
    if unknown:
        raise SigmaConversionError(
            f"unsupported field modifier: {unknown} in '{key}'"
        )
    # EventID matches in the lab as EventCode even without field extraction.
    if field_name.lower() in ("eventid", "eventcode"):
        vals = value if isinstance(value, list) else [value]
        frags = [f"EventCode={int(v)}" for v in vals]
        return frags[0] if len(frags) == 1 else "(" + " OR ".join(frags) + ")"

    values = value if isinstance(value, list) else [value]
    if value is None:
        # Sigma uses null for "field absent"; we do not support it in rawtext.
        raise SigmaConversionError(f"null value not supported in '{key}'")

    if profile.field_extraction:
        spl_field = profile.map_field(field_name)
        frags = [f"{spl_field}={_cim_value(v, mods)}" for v in values]
    else:
        # rawtext: each value is a full-text term.
        frags = [_term(v) for v in values]
    if len(frags) == 1:
        return frags[0]
    return "(" + " OR ".join(frags) + ")"


def _block_fragment(block: Any, profile: FieldProfile) -> str:
    """A selection block -> SPL fragment (already parenthesized if composite)."""
    if isinstance(block, dict):
        # Inside a map: keys in AND.
        frags = []
        for key, value in block.items():
            frag = _field_fragment(key, value, profile)
            if frag:
                frags.append(frag)
        if not frags:
            raise SigmaConversionError("empty selection block")
        return frags[0] if len(frags) == 1 else "(" + " ".join(frags) + ")"
    if isinstance(block, list):
        # List: items in OR. Simple items = term; map items = internal AND.
        frags = []
        for item in block:
            if isinstance(item, dict):
                frags.append(_block_fragment(item, profile))
            else:
                frags.append(_term(item))
        return frags[0] if len(frags) == 1 else "(" + " OR ".join(frags) + ")"
    # Bare scalar (keyword): term.
    return _term(block)


def _resolve_pattern(pattern: str, blocks: dict[str, Any]) -> list[str]:
    if pattern == "them":
        names = list(blocks)
    elif pattern.endswith("*"):
        prefix = pattern[:-1]
        names = [n for n in blocks if n.startswith(prefix)]
    else:
        names = [pattern] if pattern in blocks else []
    if not names:
        raise SigmaConversionError(f"pattern '{pattern}' matches no block")
    return names


def _render(node: Any, blocks: dict[str, Any], profile: FieldProfile) -> str:
    if isinstance(node, _Ref):
        if node.name not in blocks:
            raise SigmaConversionError(f"unknown block: '{node.name}'")
        return _block_fragment(blocks[node.name], profile)
    if isinstance(node, _Quant):
        names = _resolve_pattern(node.pattern, blocks)
        frags = [_block_fragment(blocks[n], profile) for n in names]
        if len(frags) == 1:
            return frags[0]
        join = " OR " if node.mode == "1" else " "
        return "(" + join.join(frags) + ")"
    if isinstance(node, _Not):
        return "NOT " + _render(node.child, blocks, profile)
    if isinstance(node, _And):
        return "(" + " ".join(_render(c, blocks, profile) for c in node.children) + ")"
    if isinstance(node, _Or):
        return "(" + " OR ".join(_render(c, blocks, profile) for c in node.children) + ")"
    raise SigmaConversionError(f"unsupported condition node: {node!r}")


def _strip_outer_parens(spl: str) -> str:
    # Cosmetic: removes a redundant outer pair of parentheses.
    if spl.startswith("(") and spl.endswith(")"):
        depth = 0
        for i, ch in enumerate(spl):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i != len(spl) - 1:
                    return spl
        return spl[1:-1]
    return spl


def to_splunk(rule: SigmaRule, profile: FieldProfile) -> str:
    """Converts a ``SigmaRule`` to search SPL according to the field profile.

    Returns the MATCH SPL (without aggregation or marker): it is a behavioral
    rule, not the query of a specific run. The deployment adds the time window
    and, if desired, ``| stats`` by host/user.
    """
    blocks = rule.selection_blocks
    if not blocks:
        raise SigmaConversionError("the rule has no selection blocks")
    ast = _parse_condition(rule.condition)
    body = _strip_outer_parens(_render(ast, blocks, profile))
    index = profile.index_for(rule.logsource)
    spl = f"search index={index} {body}"
    return re.sub(r"\s{2,}", " ", spl).strip()
