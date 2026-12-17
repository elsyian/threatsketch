"""Render a model as a Mermaid data-flow diagram.

GitHub renders ```mermaid fenced blocks natively, so the output can be pasted
straight into a README, pull request or issue.
"""

from __future__ import annotations

from .engine import Analysis
from .model import Component, SystemModel

# Mermaid node shapes per component type: (open, close).
SHAPES = {
    "user": ('(["', '"])'),
    "web_app": ('["', '"]'),
    "api": ('{{"', '"}}'),
    "service": ('["', '"]'),
    "database": ('[("', '")]'),
    "storage": ('[("', '")]'),
    "queue": ('[["', '"]]'),
    "external_service": ('>"', '"]'),
    "device": ('(("', '"))'),
}

RISKY = ("high", "critical")


DIRECTIONS = ("LR", "TB", "RL", "BT")

# Mermaid entity codes. '#' is escaped first (in the same pass) so user text such as
# "#quot;" cannot smuggle in an entity; '<'/'>' and '&' stop labels being read as HTML;
# backticks would otherwise switch Mermaid into Markdown-string mode or close a code fence.
_MERMAID_ESCAPES = str.maketrans(
    {
        "#": "#35;",
        '"': "#quot;",
        "<": "#lt;",
        ">": "#gt;",
        "&": "#amp;",
        "`": "#96;",
    }
)


def _label(text: str) -> str:
    """Escape text for use inside a quoted Mermaid label.

    Newlines are collapsed too: a raw newline would end the statement and let the
    rest of the label be parsed as new Mermaid syntax.
    """
    return " ".join(text.split()).translate(_MERMAID_ESCAPES)


def node_id(component_id: str) -> str:
    # Prefixing avoids clashes with Mermaid keywords such as "end" or "graph".
    return f"c_{component_id}"


def _node(component: Component) -> str:
    open_, close = SHAPES[component.type]
    return f"{node_id(component.id)}{open_}{_label(component.name)}{close}"


def to_mermaid(model: SystemModel, analysis: Analysis | None = None, direction: str = "LR") -> str:
    """Return Mermaid ``flowchart`` source for the model.

    When an ``analysis`` is supplied, components and flows with open high or
    critical threats are highlighted in red.
    """
    if direction not in DIRECTIONS:
        raise ValueError(f"direction must be one of {', '.join(DIRECTIONS)}, got {direction!r}")
    lines: list[str] = [f"flowchart {direction}"]

    placed: set[str] = set()
    for boundary in model.boundaries.values():
        lines.append(f'    subgraph b_{boundary.id}["{_label(boundary.name)}"]')
        for cid in boundary.components:
            lines.append(f"        {_node(model.components[cid])}")
            placed.add(cid)
        lines.append("    end")
    for component in model.components.values():
        if component.id not in placed:
            lines.append(f"    {_node(component)}")

    for flow in model.flows:
        parts = [flow.protocol, flow.data]
        if not flow.authenticated:
            parts.append("unauthenticated")
        arrow = "-->" if flow.encrypted else "-.->"
        label = _label(", ".join(parts))
        lines.append(f'    {node_id(flow.source)} {arrow}|"{label}"| {node_id(flow.target)}')

    if analysis is not None:
        risky = {t.target for t in analysis.open_threats if t.severity in RISKY}
        risky_nodes = [node_id(c) for c in model.components if c in risky]
        risky_links = [str(i) for i, flow in enumerate(model.flows) if flow.id in risky]
        if risky_nodes:
            lines.append("    classDef risk stroke:#d73a49,stroke-width:3px")
            lines.append(f"    class {','.join(risky_nodes)} risk")
        if risky_links:
            lines.append(f"    linkStyle {','.join(risky_links)} stroke:#d73a49,stroke-width:2px")

    return "\n".join(lines) + "\n"


def fenced(mermaid: str) -> str:
    """Wrap Mermaid source in a Markdown code fence."""
    return f"```mermaid\n{mermaid}```\n"
