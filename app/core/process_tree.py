"""Build a parent/child process tree from ``RAM_Processes`` rows.

**Pure display-layer aggregation** -- no new analysis. Every value here already
exists in the table Stage 3 populates from ``windows.pslist`` / ``windows.psscan``;
this only links each row to its ``ppid`` and reports what it had to do to make a
tree out of a memory snapshot. Kept out of ``app/ui`` so the awkward parts
(orphans, duplicates, cycles) are testable without Qt.

Three real-world properties of a process list carved from RAM drive the design:

**Orphans are normal.** A ``ppid`` frequently names a process that already
exited and is no longer in the snapshot. Those rows are shown as top-level
roots -- never dropped, never attached to a guess.

**pslist and psscan both appear, deliberately.** Stage 3 keeps both (a
psscan-only process is forensically significant: it was found by pool scanning
but is absent from the kernel's active list). Rows that describe the *same*
process -- same pid, name and creation time -- are merged into one node whose
``sources`` names every plugin that saw it, so "psscan only" stays visible
instead of being silently deduplicated away. Rows sharing a pid but differing
in name or creation time are *not* merged: that is pid reuse or a carved
remnant, and collapsing them would hide a real distinction.

**The graph is not guaranteed acyclic.** Carved ppid values can form a cycle.
Any node not reachable from a root has its parent link broken and becomes a
root, so rendering always terminates.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

__all__ = [
    "ProcessNode",
    "ProcessTree",
    "build_process_tree",
    "flatten",
    "SOURCE_LABELS",
]

SOURCE_LABELS = {
    frozenset({"pslist", "psscan"}): "pslist + psscan",
    frozenset({"pslist"}): "pslist only",
    frozenset({"psscan"}): "psscan only",
}

_NO_NAME = "(no name)"


def _short(plugin: Optional[str]) -> str:
    """``"windows.psscan"`` -> ``"psscan"``."""
    return (plugin or "").rsplit(".", 1)[-1] or "unknown"


@dataclass
class ProcessNode:
    pid: Optional[int]
    ppid: Optional[int]
    process_name: Optional[str]
    create_time: Optional[str] = None
    exit_time: Optional[str] = None
    threads: Optional[int] = None
    session_id: Optional[int] = None
    sources: List[str] = field(default_factory=list)
    children: List["ProcessNode"] = field(default_factory=list)
    is_orphan: bool = False
    cycle_broken: bool = False
    row_count: int = 1

    @property
    def source_label(self) -> str:
        key = frozenset(self.sources)
        return SOURCE_LABELS.get(key, " + ".join(self.sources) or "unknown")

    @property
    def psscan_only(self) -> bool:
        """Seen by pool scanning but absent from the active process list."""
        return self.sources == ["psscan"]

    @property
    def label(self) -> str:
        pid = self.pid if self.pid is not None else "?"
        return f"{self.process_name or _NO_NAME} ({pid})"


@dataclass
class ProcessTree:
    roots: List[ProcessNode] = field(default_factory=list)
    row_count: int = 0
    node_count: int = 0
    orphan_count: int = 0
    psscan_only_count: int = 0
    cycles_broken: int = 0

    @property
    def max_depth(self) -> int:
        def depth(node: ProcessNode) -> int:
            return 1 + max((depth(c) for c in node.children), default=0)

        return max((depth(r) for r in self.roots), default=0)


def _identity(row) -> Tuple:
    """What makes two rows the *same* process rather than two processes."""
    return (
        getattr(row, "pid", None),
        (getattr(row, "process_name", None) or "").casefold(),
        getattr(row, "create_time", None),
    )


def build_process_tree(rows: Iterable) -> ProcessTree:
    """Link ``RAM_Processes`` rows into a tree. Order is deterministic."""
    rows = list(rows)

    # 1. merge rows describing the same process, collecting their sources
    merged: Dict[Tuple, ProcessNode] = {}
    for row in rows:
        key = _identity(row)
        node = merged.get(key)
        source = _short(getattr(row, "source_plugin", None))
        if node is None:
            merged[key] = ProcessNode(
                pid=getattr(row, "pid", None),
                ppid=getattr(row, "ppid", None),
                process_name=getattr(row, "process_name", None),
                create_time=getattr(row, "create_time", None),
                exit_time=getattr(row, "exit_time", None),
                threads=getattr(row, "threads", None),
                session_id=getattr(row, "session_id", None),
                sources=[source],
            )
        else:
            node.row_count += 1
            if source not in node.sources:
                node.sources.append(source)
            # keep the richest view: pslist carries values psscan often lacks
            if node.threads is None:
                node.threads = getattr(row, "threads", None)
            if node.exit_time is None:
                node.exit_time = getattr(row, "exit_time", None)
            if node.ppid is None:
                node.ppid = getattr(row, "ppid", None)
    for node in merged.values():
        node.sources.sort()

    nodes = sorted(
        merged.values(),
        key=lambda n: (n.pid is None, n.pid or 0,
                       (n.process_name or "").casefold(), n.create_time or ""),
    )

    # 2. index candidate parents by pid (pid reuse -> several candidates)
    by_pid: Dict[int, List[ProcessNode]] = {}
    for node in nodes:
        if node.pid is not None:
            by_pid.setdefault(node.pid, []).append(node)

    # 3. link; a missing / self / absent parent makes the node a root
    parent_of: Dict[int, Optional[ProcessNode]] = {}
    for node in nodes:
        parent = None
        if node.ppid is not None and node.ppid != node.pid:
            candidates = [p for p in by_pid.get(node.ppid, []) if p is not node]
            if candidates:
                # prefer a parent the active list also saw, else first in order
                parent = next((c for c in candidates if "pslist" in c.sources),
                              candidates[0])
        parent_of[id(node)] = parent
        node.is_orphan = parent is None

    roots = [n for n in nodes if parent_of[id(n)] is None]
    for node in nodes:
        parent = parent_of[id(node)]
        if parent is not None:
            parent.children.append(node)

    # 4. break cycles: anything unreachable from a root becomes a root itself
    reachable: set = set()
    stack = list(roots)
    while stack:
        current = stack.pop()
        if id(current) in reachable:
            continue
        reachable.add(id(current))
        stack.extend(current.children)

    cycles = 0
    for node in nodes:
        if id(node) in reachable:
            continue
        parent = parent_of[id(node)]
        if parent is not None and node in parent.children:
            parent.children.remove(node)
        parent_of[id(node)] = None
        node.is_orphan = True
        node.cycle_broken = True
        cycles += 1
        roots.append(node)
        stack = [node]
        while stack:
            current = stack.pop()
            if id(current) in reachable:
                continue
            reachable.add(id(current))
            stack.extend(current.children)

    roots.sort(key=lambda n: (n.pid is None, n.pid or 0,
                              (n.process_name or "").casefold()))
    return ProcessTree(
        roots=roots,
        row_count=len(rows),
        node_count=len(nodes),
        orphan_count=sum(1 for n in nodes if n.is_orphan),
        psscan_only_count=sum(1 for n in nodes if n.psscan_only),
        cycles_broken=cycles,
    )


def flatten(tree: ProcessTree) -> List[Tuple[int, ProcessNode]]:
    """``[(depth, node), ...]`` in render order -- handy for tests."""
    out: List[Tuple[int, ProcessNode]] = []

    def walk(node: ProcessNode, depth: int) -> None:
        out.append((depth, node))
        for child in node.children:
            walk(child, depth + 1)

    for root in tree.roots:
        walk(root, 0)
    return out
