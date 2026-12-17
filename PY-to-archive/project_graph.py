"""Local dependency graph and change-impact analysis for indexed source trees."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Iterable


GRAPH_SCHEMA = "utilityhub.dependency-graph.v1"
DEFAULT_GRAPH_LIMIT = 100_000


@dataclasses.dataclass(frozen=True)
class GraphNode:
    path: str
    language: str
    lines: int
    symbols: int
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class GraphEdge:
    source: str
    target: str
    reference: str
    line: int

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class DependencyGraph:
    root: str
    created_at: str
    nodes: dict[str, GraphNode]
    edges: list[GraphEdge]
    unresolved_count: int = 0
    warnings: list[str] = dataclasses.field(default_factory=list)

    def adjacency(self) -> dict[str, set[str]]:
        result = {path: set() for path in self.nodes}
        for edge in self.edges:
            result.setdefault(edge.source, set()).add(edge.target)
        return result

    def reverse_adjacency(self) -> dict[str, set[str]]:
        result = {path: set() for path in self.nodes}
        for edge in self.edges:
            result.setdefault(edge.target, set()).add(edge.source)
        return result

    def summary(self) -> dict[str, Any]:
        outgoing = defaultdict(int)
        incoming = defaultdict(int)
        for edge in self.edges:
            outgoing[edge.source] += 1
            incoming[edge.target] += 1
        components = self.strongly_connected_components()
        cycles = [items for items in components if len(items) > 1]
        self_loops = sum(1 for edge in self.edges if edge.source == edge.target)
        return {
            "node_count": len(self.nodes), "edge_count": len(self.edges),
            "unresolved_reference_count": self.unresolved_count,
            "source_only_count": sum(not incoming[path] for path in self.nodes),
            "leaf_count": sum(not outgoing[path] for path in self.nodes),
            "maximum_fan_in": max(incoming.values(), default=0),
            "maximum_fan_out": max(outgoing.values(), default=0),
            "cycle_group_count": len(cycles), "self_loop_count": self_loops,
            "largest_cycle_size": max((len(items) for items in cycles), default=0),
        }

    def impact(self, path: str, *, direction: str = "dependents", max_depth: int = 0) -> list[dict[str, Any]]:
        normalized = path.replace("\\", "/")
        if normalized not in self.nodes:
            raise KeyError(f"Arquivo ausente no grafo: {normalized}")
        if direction not in {"dependencies", "dependents"}:
            raise ValueError("direction deve ser 'dependencies' ou 'dependents'.")
        adjacency = self.adjacency() if direction == "dependencies" else self.reverse_adjacency()
        queue = deque([(normalized, 0)])
        visited = {normalized}
        records = []
        while queue:
            current, depth = queue.popleft()
            if current != normalized:
                node = self.nodes[current]
                records.append({**node.to_dict(), "depth": depth, "relation": direction})
            if max_depth and depth >= max_depth:
                continue
            for candidate in sorted(adjacency.get(current, ())):
                if candidate not in visited:
                    visited.add(candidate)
                    queue.append((candidate, depth + 1))
        return records

    def shortest_path(self, start: str, end: str) -> list[str]:
        start = start.replace("\\", "/")
        end = end.replace("\\", "/")
        if start not in self.nodes or end not in self.nodes:
            return []
        queue = deque([start])
        parent: dict[str, str | None] = {start: None}
        adjacency = self.adjacency()
        while queue:
            current = queue.popleft()
            if current == end:
                path = []
                while current is not None:
                    path.append(current)
                    current = parent[current]
                return list(reversed(path))
            for candidate in sorted(adjacency.get(current, ())):
                if candidate not in parent:
                    parent[candidate] = current
                    queue.append(candidate)
        return []

    def strongly_connected_components(self) -> list[list[str]]:
        adjacency = self.adjacency()
        reverse = self.reverse_adjacency()
        visited: set[str] = set()
        order: list[str] = []
        for root in sorted(self.nodes):
            if root in visited:
                continue
            visited.add(root)
            stack = [(root, iter(sorted(adjacency.get(root, ()))))]
            while stack:
                node, children = stack[-1]
                try:
                    child = next(children)
                except StopIteration:
                    order.append(node)
                    stack.pop()
                    continue
                if child not in visited:
                    visited.add(child)
                    stack.append((child, iter(sorted(adjacency.get(child, ())))))
        visited.clear()
        components = []
        for root in reversed(order):
            if root in visited:
                continue
            component = []
            stack = [root]
            visited.add(root)
            while stack:
                node = stack.pop()
                component.append(node)
                for child in sorted(reverse.get(node, ()), reverse=True):
                    if child not in visited:
                        visited.add(child)
                        stack.append(child)
            components.append(sorted(component))
        return components

    def to_dict(self, *, max_nodes: int = DEFAULT_GRAPH_LIMIT) -> dict[str, Any]:
        ordered_nodes = sorted(self.nodes.values(), key=lambda item: item.path.casefold())
        truncated = len(ordered_nodes) > max_nodes
        included = {item.path for item in ordered_nodes[:max_nodes]}
        edges = [edge.to_dict() for edge in self.edges if edge.source in included and edge.target in included]
        return {
            "schema": GRAPH_SCHEMA, "root": self.root, "created_at": self.created_at,
            "summary": self.summary(),
            "nodes": [item.to_dict() for item in ordered_nodes[:max_nodes]],
            "edges": edges, "warnings": list(self.warnings), "truncated": truncated,
        }

    def to_mermaid(self, *, max_nodes: int = 500) -> str:
        nodes = sorted(self.nodes.values(), key=lambda item: item.path.casefold())
        included = {item.path for item in nodes[:max_nodes]}
        ids = {path: "n_" + hashlib.sha1(path.encode("utf-8", errors="replace")).hexdigest()[:12]
               for path in included}
        lines = ["flowchart LR"]
        for path in sorted(included, key=str.casefold):
            label = path.replace("\"", "'").replace("<", "&lt;").replace(">", "&gt;")
            lines.append(f'  {ids[path]}["{label}"]')
        for edge in self.edges:
            if edge.source in included and edge.target in included:
                lines.append(f"  {ids[edge.source]} --> {ids[edge.target]}")
        if len(nodes) > max_nodes:
            lines.append(f"  %% Exibição limitada a {max_nodes} de {len(nodes)} arquivos")
        return "\n".join(lines) + "\n"

    def to_dot(self, *, max_nodes: int = 5000) -> str:
        nodes = sorted(self.nodes.values(), key=lambda item: item.path.casefold())
        included = {item.path for item in nodes[:max_nodes]}
        ids = {path: "n_" + hashlib.sha1(path.encode("utf-8", errors="replace")).hexdigest()[:16]
               for path in included}
        lines = ["digraph UtilityHubProject {", "  rankdir=LR;", "  node [shape=box, style=rounded];"]
        for path in sorted(included, key=str.casefold):
            label = path.replace("\\", "/").replace('"', '\\"')
            language = self.nodes[path].language.replace('"', '\\"')
            lines.append(f'  {ids[path]} [label="{label}\\n{language}"];')
        lines.extend(f"  {ids[edge.source]} -> {ids[edge.target]};"
                     for edge in self.edges if edge.source in included and edge.target in included)
        if len(nodes) > max_nodes:
            lines.append(f"  // output limit: first {max_nodes} of {len(nodes)} nodes")
        lines.append("}")
        return "\n".join(lines) + "\n"

    def to_markdown(self) -> str:
        summary = self.summary()
        lines = ["# Mapa de dependências", "", f"- Pasta: `{self.root}`",
                 f"- Arquivos: {summary['node_count']:,}", f"- Relações locais: {summary['edge_count']:,}",
                 f"- Referências não resolvidas: {summary['unresolved_reference_count']:,}",
                 f"- Grupos com dependência circular: {summary['cycle_group_count']:,}", "", "## Arquivos", "",
                 "| Arquivo | Linguagem | Linhas | Símbolos | Usa | Usado por |",
                 "|---|---|---:|---:|---:|---:|"]
        adjacency = self.adjacency()
        reverse = self.reverse_adjacency()
        for path in sorted(self.nodes, key=str.casefold):
            node = self.nodes[path]
            lines.append(f"| `{path}` | {node.language} | {node.lines:,} | {node.symbols:,} | "
                         f"{len(adjacency.get(path, ())):,} | {len(reverse.get(path, ())):,} |")
        lines.extend(["", "## Ciclos", ""])
        cycles = [item for item in self.strongly_connected_components() if len(item) > 1]
        if cycles:
            for component in cycles:
                lines.append("- " + " → ".join(f"`{path}`" for path in component))
        else:
            lines.append("Nenhum ciclo com mais de um arquivo foi encontrado.")
        return "\n".join(lines) + "\n"


def build_dependency_graph(index, *, max_edges: int = DEFAULT_GRAPH_LIMIT) -> DependencyGraph:
    nodes = {
        item.path: GraphNode(item.path, item.language, item.lines, len(item.symbols), item.sha256)
        for item in index.files
    }
    edges = []
    seen = set()
    unresolved = 0
    warnings = []
    for file_record in index.files:
        for reference in file_record.references:
            if reference.resolved_path in nodes:
                edge = (file_record.path, reference.resolved_path, reference.name, reference.line)
                identity = edge[:3]
                if identity not in seen:
                    seen.add(identity)
                    edges.append(GraphEdge(*edge))
                    if len(edges) >= max_edges:
                        warnings.append(f"Limite de {max_edges:,} relações locais atingido.")
                        break
            elif reference.name:
                unresolved += 1
        if len(edges) >= max_edges:
            break
    return DependencyGraph(
        root=index.root, created_at=getattr(index, "created_at", ""),
        nodes=nodes, edges=edges, unresolved_count=unresolved, warnings=warnings,
    )


def export_dependency_graph(graph: DependencyGraph, destination: str | os.PathLike[str],
                            formats: Iterable[str] = ("json", "md", "dot", "mmd")) -> list[Path]:
    output = Path(destination).expanduser().resolve()
    output.mkdir(parents=True, exist_ok=True)
    written = []
    renderers = {
        "json": ("dependency-graph.json", lambda: json.dumps(graph.to_dict(), ensure_ascii=False, indent=2)),
        "md": ("dependency-graph.md", graph.to_markdown),
        "markdown": ("dependency-graph.md", graph.to_markdown),
        "dot": ("dependency-graph.dot", graph.to_dot),
        "mmd": ("dependency-graph.mmd", graph.to_mermaid),
        "mermaid": ("dependency-graph.mmd", graph.to_mermaid),
    }
    seen = set()
    for value in formats:
        suffix = str(value).lower().lstrip(".")
        if suffix not in renderers:
            raise ValueError(f"Formato de grafo não suportado: {value}")
        name, render = renderers[suffix]
        path = output / name
        if path in seen:
            continue
        seen.add(path)
        temporary = path.with_name(path.name + ".tmp")
        temporary.write_text(render(), encoding="utf-8", newline="")
        temporary.replace(path)
        written.append(path)
    return written

