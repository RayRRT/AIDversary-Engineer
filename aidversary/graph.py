"""Exercise design graph (phase 2).

The planner's chaining relies on a state model: each procedure *requires* some
facts and *produces* others. That is a bipartite graph fact -> procedure ->
fact. This module builds it from the catalog and answers deterministic
questions:

  - which procedures are reachable from some seeded facts?
  - what is a path (attack chain) to a target fact?
  - export to Graphviz DOT and Mermaid for visual inspection.

No AI: it is static analysis of the catalog. Reproducible: same inputs, same
output (stable order by id).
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
        # Deterministic indices (ordered by id).
        self._procs = tuple(sorted(self.procedures, key=lambda p: p.id))
        self._by_provided: dict[Fact, list[Procedure]] = {}
        for p in self._procs:
            for f in p.provides:
                self._by_provided.setdefault(f, []).append(p)

    # -- reachability ------------------------------------------------------

    def reachable(self, seeded: Iterable[Fact]) -> tuple[list[Procedure], set[Fact]]:
        """Forward closure: runnable procedures and achievable facts starting
        from ``seeded``, chaining effects. Deterministic.

        Returns the procedures as a list ordered by id (``Procedure`` is not
        hashable: it has dict fields), and the set of reached facts.
        """
        facts: set[Fact] = set(seeded)
        reached: dict[str, Procedure] = {}
        # Fixed point: repeat passes until one admits no new proc.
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
        """Procedures that could never run from the given facts (they are
        missing a precondition that nobody produces). Useful for spotting
        catalog gaps or facts that need to be seeded."""
        reached, _ = self.reachable(seeded)
        reached_refs = {p.ref for p in reached}
        return sorted((p for p in self._procs if p.ref not in reached_refs),
                      key=lambda p: p.id)

    def path_to_fact(self, seeded: Iterable[Fact], goal: Fact) -> list[Procedure] | None:
        """A path (ordered list of procedures) that, run in order from
        ``seeded``, produces ``goal``. BFS over the fact space; None if
        unreachable. The path is minimal in number of steps."""
        start = frozenset(seeded)
        if goal in start:
            return []
        # BFS over fact states; each edge applies a procedure.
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

    # -- export ------------------------------------------------------------

    def to_dot(self, seeded: Iterable[Fact] | None = None) -> str:
        """Graphviz DOT. If seeded facts are given, color what is reachable."""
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
        """Mermaid diagram (flowchart LR) of the same graph."""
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
