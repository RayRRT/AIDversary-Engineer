"""Grafo de diseno del ejercicio (fase 2).

El encadenado del planificador se apoya en un modelo de estados: cada
procedimiento *requiere* unos hechos y *produce* otros. Eso es un grafo
bipartito hecho -> procedimiento -> hecho. Este modulo lo construye a partir del
catalogo y responde preguntas deterministas:

  - ¿que procedimientos son alcanzables desde unos hechos sembrados?
  - ¿cual es una ruta (cadena de ataque) hasta un hecho objetivo?
  - exportar a Graphviz DOT y a Mermaid para inspeccion visual.

Sin IA: es analisis estatico del catalogo. Reproducible: mismas entradas, misma
salida (orden estable por id).
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Iterable

from .models import Fact, Procedure


@dataclass
class DesignGraph:
    procedures: tuple[Procedure, ...]

    def __post_init__(self) -> None:
        # Indices deterministas (ordenados por id).
        self._procs = tuple(sorted(self.procedures, key=lambda p: p.id))
        self._by_provided: dict[Fact, list[Procedure]] = {}
        for p in self._procs:
            for f in p.provides:
                self._by_provided.setdefault(f, []).append(p)

    # -- alcanzabilidad ----------------------------------------------------

    def reachable(self, seeded: Iterable[Fact]) -> tuple[list[Procedure], set[Fact]]:
        """Cierre hacia delante: procedimientos ejecutables y hechos logrables
        partiendo de ``seeded``, encadenando efectos. Determinista.

        Devuelve los procedimientos como lista ordenada por id (``Procedure`` no
        es hasheable: tiene campos dict), y el conjunto de hechos alcanzados.
        """
        facts: set[Fact] = set(seeded)
        reached: dict[str, Procedure] = {}
        # Punto fijo: repetir pasadas hasta que una no admita ningun proc nuevo.
        while True:
            progressed = False
            for p in self._procs:
                if p.ref in reached:
                    continue
                if all(r in facts for r in p.requires):
                    reached[p.ref] = p
                    facts.update(p.provides)
                    progressed = True
            if not progressed:
                break
        return sorted(reached.values(), key=lambda p: p.id), facts

    def unreachable(self, seeded: Iterable[Fact]) -> list[Procedure]:
        """Procedimientos que nunca se podrian ejecutar desde los hechos dados
        (les falta una precondicion que nadie produce). Util para detectar
        huecos de catalogo o hechos que hay que sembrar."""
        reached, _ = self.reachable(seeded)
        reached_refs = {p.ref for p in reached}
        return sorted((p for p in self._procs if p.ref not in reached_refs),
                      key=lambda p: p.id)

    def path_to_fact(self, seeded: Iterable[Fact], goal: Fact) -> list[Procedure] | None:
        """Una ruta (lista ordenada de procedimientos) que, ejecutada en orden
        desde ``seeded``, produce ``goal``. BFS por el espacio de hechos; None si
        es inalcanzable. La ruta es minima en numero de pasos."""
        start = frozenset(seeded)
        if goal in start:
            return []
        # BFS sobre estados de hechos; cada arista aplica un procedimiento.
        queue: deque[tuple[frozenset[Fact], list[Procedure]]] = deque([(start, [])])
        seen: set[frozenset[Fact]] = {start}
        while queue:
            facts, path = queue.popleft()
            for p in self._procs:
                if p.ref in {x.ref for x in path}:
                    continue
                if not all(r in facts for r in p.requires):
                    continue
                new_facts = frozenset(facts | set(p.provides))
                new_path = path + [p]
                if goal in new_facts:
                    return new_path
                if new_facts not in seen:
                    seen.add(new_facts)
                    queue.append((new_facts, new_path))
        return None

    # -- exportacion -------------------------------------------------------

    def to_dot(self, seeded: Iterable[Fact] | None = None) -> str:
        """Graphviz DOT. Si se dan hechos sembrados, colorea lo alcanzable."""
        reached_refs: set[str] = set()
        if seeded is not None:
            reached, _ = self.reachable(seeded)
            reached_refs = {p.ref for p in reached}
        seeded_set = set(seeded or ())

        lines = ["digraph aidversary {", "  rankdir=LR;",
                 '  node [fontname="Helvetica"];']
        facts: set[Fact] = set(seeded_set)
        for p in self._procs:
            facts.update(p.requires)
            facts.update(p.provides)
        for f in sorted(facts, key=str):
            seeded_mark = ', style=filled, fillcolor="#d4f7d4"' if f in seeded_set else ""
            lines.append(f'  "{f}" [shape=ellipse{seeded_mark}];')
        for p in self._procs:
            color = "#cfe8ff" if (not reached_refs or p.ref in reached_refs) else "#f2f2f2"
            label = f"{p.technique_id}\\n{p.id}\\nR{int(p.risk)}"
            lines.append(f'  "{p.ref}" [shape=box, style=filled, '
                         f'fillcolor="{color}", label="{label}"];')
            for r in p.requires:
                lines.append(f'  "{r}" -> "{p.ref}";')
            for pr in p.provides:
                lines.append(f'  "{p.ref}" -> "{pr}";')
        lines.append("}")
        return "\n".join(lines)

    def to_mermaid(self, seeded: Iterable[Fact] | None = None) -> str:
        """Diagrama Mermaid (flowchart LR) del mismo grafo."""
        seeded_set = set(seeded or ())
        ids: dict[str, str] = {}

        def nid(key: str) -> str:
            if key not in ids:
                ids[key] = f"n{len(ids)}"
            return ids[key]

        lines = ["flowchart LR"]
        facts: set[Fact] = set(seeded_set)
        for p in self._procs:
            facts.update(p.requires)
            facts.update(p.provides)
        for f in sorted(facts, key=str):
            node = nid(str(f))
            lines.append(f'  {node}(["{f}"])')
        for p in self._procs:
            node = nid(p.ref)
            lines.append(f'  {node}["{p.technique_id} {p.id} R{int(p.risk)}"]')
            for r in p.requires:
                lines.append(f"  {nid(str(r))} --> {node}")
            for pr in p.provides:
                lines.append(f"  {node} --> {nid(str(pr))}")
        return "\n".join(lines)
