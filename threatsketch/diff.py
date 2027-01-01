"""Compare two versions of a model and report which threats changed."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from . import __version__
from .engine import Analysis, Threat
from .report import md_escape, target_label
from .rules import SEVERITIES


@dataclass
class ModelDiff:
    """Threat changes between two analyses.

    Threats are matched by rule and target id, not by their T-numbers: those depend on
    sort order, so one new critical threat would otherwise renumber everything after it.
    """

    old: Analysis
    new: Analysis
    added: list[Threat] = field(default_factory=list)
    resolved: list[Threat] = field(default_factory=list)
    accepted: list[Threat] = field(default_factory=list)
    changed: list[tuple[Threat, Threat]] = field(default_factory=list)  # (before, after)
    unchanged: int = 0

    @property
    def has_changes(self) -> bool:
        return bool(self.added or self.resolved or self.accepted or self.changed)

    def regressions(self, severity: str) -> list[Threat]:
        """Threats at or above ``severity`` that are new, or whose severity went up."""
        floor = SEVERITIES.index(severity)
        raised = [
            after
            for before, after in self.changed
            if SEVERITIES.index(after.severity) > SEVERITIES.index(before.severity)
        ]
        return [t for t in self.added + raised if SEVERITIES.index(t.severity) >= floor]


def compare(old: Analysis, new: Analysis) -> ModelDiff:
    """Work out what changed between ``old`` and ``new``.

    A threat whose acceptance was removed counts as added, because it is open again.
    Newly accepted threats get their own list rather than counting as resolved: the
    weakness is still there, and a reviewer should see that it was waved through.
    """
    before = {(t.rule.id, t.target): t for t in old.threats}
    after = {(t.rule.id, t.target): t for t in new.threats}
    diff = ModelDiff(old=old, new=new)
    for key, threat in after.items():
        previous = before.get(key)
        if threat.accepted:
            if previous is None or not previous.accepted:
                diff.accepted.append(threat)
        elif previous is None or previous.accepted:
            diff.added.append(threat)
        elif previous.severity != threat.severity:
            diff.changed.append((previous, threat))
        else:
            diff.unchanged += 1
    diff.resolved = [t for key, t in before.items() if not t.accepted and key not in after]
    return diff


def _row(analysis: Analysis, threat: Threat, severity: str, *extra: str) -> str:
    cells = [severity, f"`{threat.rule.id}`", threat.title, target_label(analysis, threat, md_escape), *extra]
    return "| " + " | ".join(" ".join(cell.split()) for cell in cells) + " |"


def _section(title: str, rows: list[str], *extra_columns: str) -> list[str]:
    if not rows:
        return []
    columns = ["Severity", "Rule", "Threat", "Target", *extra_columns]
    return [f"### {title}", "", "| " + " | ".join(columns) + " |", "|---" * len(columns) + "|", *rows, ""]


def render_diff_markdown(diff: ModelDiff) -> str:
    """Short Markdown summary, sized for a pull request comment."""
    out = [f"## Threat model changes: {md_escape(diff.new.model.name)}", ""]
    if not diff.has_changes:
        out.append(f"No change in threats. {diff.unchanged} open threat(s) remain.")
        return "\n".join(out) + "\n"
    out += [
        f"{len(diff.added)} new, {len(diff.resolved)} resolved, {len(diff.changed)} changed severity, "
        f"{len(diff.accepted)} newly accepted, {diff.unchanged} unchanged.",
        "",
    ]
    out += _section("New threats", [_row(diff.new, t, t.severity) for t in diff.added])
    out += _section(
        "Changed severity",
        [_row(diff.new, after, f"{before.severity} -> {after.severity}") for before, after in diff.changed],
    )
    out += _section(
        "Newly accepted",
        [_row(diff.new, t, t.severity, md_escape(t.accepted_reason or "")) for t in diff.accepted],
        "Reason",
    )
    out += _section("Resolved", [_row(diff.old, t, t.severity) for t in diff.resolved])
    return "\n".join(out).rstrip() + "\n"


def render_diff_json(diff: ModelDiff) -> str:
    """The same information for scripts."""

    def threat(analysis: Analysis, t: Threat) -> dict[str, Any]:
        return {
            "rule": t.rule.id,
            "title": t.title,
            "category": t.category,
            "severity": t.severity,
            "target": t.target,
            "target_label": target_label(analysis, t),
        }

    data = {
        "tool": "threatsketch",
        "version": __version__,
        "added": [threat(diff.new, t) for t in diff.added],
        "changed": [
            {**threat(diff.new, after), "previous_severity": before.severity}
            for before, after in diff.changed
        ],
        "accepted": [{**threat(diff.new, t), "reason": t.accepted_reason} for t in diff.accepted],
        "resolved": [threat(diff.old, t) for t in diff.resolved],
        "unchanged": diff.unchanged,
    }
    return json.dumps(data, indent=2) + "\n"
