"""Conversor Sigma -> SPL, consciente del perfil de campos.

Honestidad por diseno: soporta un subconjunto de la gramatica de ``condition``
de Sigma y de los modificadores de campo. Ante algo fuera del subconjunto lanza
``SigmaConversionError`` en lugar de producir una SPL que casaria de menos o de
mas. Asi una regla importada o convierte bien o se sabe que no se pudo.

Gramatica de condition soportada
--------------------------------
    expr   := term (OR term)*
    term   := factor (AND factor)*
    factor := NOT factor | '(' expr ')' | quant | NAME
    quant  := ('1' | 'all') 'of' (NAME['*'] | 'them')

Modificadores de campo soportados: ``contains``, ``startswith``, ``endswith``,
``all`` y la igualdad simple. En modo ``rawtext`` todos degradan al valor como
termino de texto pleno (los comodines se recortan). ``EventID`` se traduce a
``EventCode=N`` (si existe en el lab, aunque el resto de campos no).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .fieldmap import FieldProfile
from .sigma import SigmaRule


class SigmaConversionError(Exception):
    """No se pudo convertir la regla al subconjunto soportado."""


# --------------------------------------------------------------------------
# AST de la condition
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class _Ref:
    name: str


@dataclass(frozen=True)
class _Quant:
    mode: str          # "1" o "all"
    pattern: str       # nombre, "nombre*" o "them"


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
    # Separa parentesis como tokens propios.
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
                f"condition no soportada: sobra '{self.peek()}'"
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
            raise SigmaConversionError("condition incompleta")
        low = tok.lower()
        if low == "not":
            self.next()
            return _Not(self.parse_factor())
        if tok == "(":
            self.next()
            node = self.parse_expr()
            if self.peek() != ")":
                raise SigmaConversionError("falta ')' en la condition")
            self.next()
            return node
        if low in ("1", "all"):
            return self.parse_quant()
        # nombre de bloque
        self.next()
        return _Ref(tok)

    def parse_quant(self):
        mode = self.next().lower()           # "1" o "all"
        of = self.peek()
        if (of or "").lower() != "of":
            raise SigmaConversionError(f"se esperaba 'of' tras '{mode}'")
        self.next()
        pat = self.peek()
        if pat is None:
            raise SigmaConversionError("cuantificador sin patron")
        self.next()
        return _Quant(mode="1" if mode == "1" else "all", pattern=pat)


def _parse_condition(condition: str):
    if not condition.strip():
        raise SigmaConversionError("condition vacia")
    return _Parser(_tokenize(condition)).parse()


# --------------------------------------------------------------------------
# Bloque de seleccion -> fragmento SPL
# --------------------------------------------------------------------------

_MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "cased"}


def _split_field(key: str) -> tuple[str, list[str]]:
    parts = key.split("|")
    return parts[0], [p.lower() for p in parts[1:]]


def _term(value: Any) -> str:
    """Un valor -> termino de texto pleno citado.

    Recorta los comodines ``*`` y la barra inicial de ruta (p. ej. ``endswith:
    \\tasklist.exe`` -> ``tasklist.exe``), pero PRESERVA los espacios internos:
    en ``contains: ' user '`` los espacios son significativos.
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
            f"modificador de campo no soportado: {unknown} en '{key}'"
        )
    # EventID casa en el lab como EventCode aunque no haya extraccion de campos.
    if field_name.lower() in ("eventid", "eventcode"):
        vals = value if isinstance(value, list) else [value]
        frags = [f"EventCode={int(v)}" for v in vals]
        return frags[0] if len(frags) == 1 else "(" + " OR ".join(frags) + ")"

    values = value if isinstance(value, list) else [value]
    if value is None:
        # Sigma usa null para "campo ausente"; no lo soportamos en rawtext.
        raise SigmaConversionError(f"valor null no soportado en '{key}'")

    if profile.field_extraction:
        spl_field = profile.map_field(field_name)
        frags = [f"{spl_field}={_cim_value(v, mods)}" for v in values]
    else:
        # rawtext: cada valor es un termino de texto pleno.
        frags = [_term(v) for v in values]
    if len(frags) == 1:
        return frags[0]
    return "(" + " OR ".join(frags) + ")"


def _block_fragment(block: Any, profile: FieldProfile) -> str:
    """Un bloque de seleccion -> fragmento SPL (ya parentizado si compone)."""
    if isinstance(block, dict):
        # Dentro de un mapa: claves en AND.
        frags = []
        for key, value in block.items():
            frag = _field_fragment(key, value, profile)
            if frag:
                frags.append(frag)
        if not frags:
            raise SigmaConversionError("bloque de seleccion vacio")
        return frags[0] if len(frags) == 1 else "(" + " ".join(frags) + ")"
    if isinstance(block, list):
        # Lista: items en OR. Items simples = termino; items mapa = AND interno.
        frags = []
        for item in block:
            if isinstance(item, dict):
                frags.append(_block_fragment(item, profile))
            else:
                frags.append(_term(item))
        return frags[0] if len(frags) == 1 else "(" + " OR ".join(frags) + ")"
    # Escalar suelto (keyword): termino.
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
        raise SigmaConversionError(f"el patron '{pattern}' no casa ningun bloque")
    return names


def _render(node: Any, blocks: dict[str, Any], profile: FieldProfile) -> str:
    if isinstance(node, _Ref):
        if node.name not in blocks:
            raise SigmaConversionError(f"bloque desconocido: '{node.name}'")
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
    raise SigmaConversionError(f"nodo de condition no soportado: {node!r}")


def _strip_outer_parens(spl: str) -> str:
    # Cosmetico: quita un par de parentesis externos redundantes.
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
    """Convierte una ``SigmaRule`` a SPL de busqueda segun el perfil de campos.

    Devuelve la SPL de COINCIDENCIA (sin agregacion ni marcador): es una regla de
    comportamiento, no la consulta de un run concreto. El despliegue le anade la
    ventana y, si se quiere, ``| stats`` por host/usuario.
    """
    blocks = rule.selection_blocks
    if not blocks:
        raise SigmaConversionError("la regla no tiene bloques de seleccion")
    ast = _parse_condition(rule.condition)
    body = _strip_outer_parens(_render(ast, blocks, profile))
    index = profile.index_for(rule.logsource)
    spl = f"search index={index} {body}"
    return re.sub(r"\s{2,}", " ", spl).strip()
