"""Apply the rule set to a model and produce a list of threats."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from .model import CLASSIFICATIONS, AcceptedRisk, Component, Flow, SystemModel
from .rules import RULES, SEVERITIES, STRIDE, Rule, escalate


@dataclass(frozen=True)
class Threat:
    id: str
    rule: Rule
    target: str  # component id or flow id
    target_kind: str  # "component" or "flow"
    severity: str
    description: str
    accepted_reason: str | None = None

    @property
    def title(self) -> str:
        return self.rule.title

    @property
    def category(self) -> str:
        return self.rule.category

    @property
    def accepted(self) -> bool:
        return self.accepted_reason is not None


@dataclass
class Analysis:
    model: SystemModel
    threats: list[Threat]

    @property
    def open_threats(self) -> list[Threat]:
        return [t for t in self.threats if not t.accepted]

    @property
    def accepted_threats(self) -> list[Threat]:
        return [t for t in self.threats if t.accepted]

    @property
    def stale_accepted_risks(self) -> list[AcceptedRisk]:
        """Accepted risks that no longer match any threat (e.g. the control was added).

        Leaving them in the model is harmless today but would silently hide the threat
        if the design regressed later, so the CLI warns about them.
        """
        found = {(t.rule.id, t.target) for t in self.threats}
        return [a for a in self.model.accepted_risks if (a.rule, a.target) not in found]

    def counts(self) -> dict[str, dict[str, int]]:
        """Open threat counts as ``{category: {severity: n}}``."""
        table = {category: {severity: 0 for severity in SEVERITIES} for category in STRIDE}
        for threat in self.open_threats:
            table[threat.category][threat.severity] += 1
        return table

    def at_or_above(self, severity: str) -> list[Threat]:
        floor = SEVERITIES.index(severity)
        return [t for t in self.open_threats if SEVERITIES.index(t.severity) >= floor]


# --- condition evaluation -----------------------------------------------------
# Each condition receives (model, subject, expected) and returns True if it holds.

Condition = Callable[[SystemModel, Any, Any], bool]


def _protocol_tokens(protocol: str) -> set[str]:
    """Split a protocol label into lower-case words: "SSH/22" -> {"ssh", "22"}."""
    return set(re.split(r"[^a-z0-9]+", protocol.lower())) - {""}


def _component_type(model: SystemModel, component_id: str) -> str:
    return model.components[component_id].type


COMPONENT_CONDITIONS: dict[str, Condition] = {
    "type": lambda m, c, v: c.type in v,
    "public": lambda m, c, v: c.public is v,
    "missing_control": lambda m, c, v: not c.has_control(v),
    "receives_from": lambda m, c, v: any(_component_type(m, f.source) in v for f in m.inbound(c.id)),
}

FLOW_CONDITIONS: dict[str, Condition] = {
    "source_type": lambda m, f, v: _component_type(m, f.source) in v,
    "target_type": lambda m, f, v: _component_type(m, f.target) in v,
    "authenticated": lambda m, f, v: f.authenticated is v,
    "encrypted": lambda m, f, v: f.encrypted is v,
    "crosses_boundary": lambda m, f, v: m.crosses_boundary(f) is v,
    "min_data": lambda m, f, v: CLASSIFICATIONS.index(f.data) >= CLASSIFICATIONS.index(v),
    "protocol": lambda m, f, v: bool(_protocol_tokens(f.protocol) & {p.lower() for p in v}),
}


def conditions_for(rule: Rule) -> dict[str, Condition]:
    return COMPONENT_CONDITIONS if rule.applies_to == "component" else FLOW_CONDITIONS


def check_rule(rule: Rule) -> list[str]:
    """Return problems with a rule definition (used by tests and at import time)."""
    problems = []
    if rule.applies_to not in ("component", "flow"):
        problems.append(f"{rule.id}: applies_to must be 'component' or 'flow'")
        return problems
    if rule.category not in STRIDE:
        problems.append(f"{rule.id}: unknown STRIDE category {rule.category!r}")
    if rule.severity not in SEVERITIES:
        problems.append(f"{rule.id}: unknown severity {rule.severity!r}")
    for key in rule.when:
        if key not in conditions_for(rule):
            problems.append(f"{rule.id}: unknown {rule.applies_to} condition {key!r}")
    return problems


def matches(rule: Rule, model: SystemModel, subject: Any) -> bool:
    """True if every condition of ``rule`` holds for ``subject``."""
    table = conditions_for(rule)
    return all(table[key](model, subject, expected) for key, expected in rule.when.items())


# --- analysis -------------------------------------------------------------------


def _identity(text: str) -> str:
    return text


def _describe(rule: Rule, model: SystemModel, subject: Any, escape: Callable[[str], str] = _identity) -> str:
    """Fill in a rule's description template.

    ``escape`` is applied to every model-supplied value (never to the template itself),
    so renderers can make user text safe for their output format.
    """
    if isinstance(subject, Component):
        return rule.description.format(name=escape(subject.name), type=escape(subject.type))
    flow: Flow = subject
    return rule.description.format(
        source=escape(model.components[flow.source].name),
        target=escape(model.components[flow.target].name),
        protocol=escape(flow.protocol),
        data=flow.data,
        Data=flow.data.capitalize(),
    )


def describe(threat: Threat, model: SystemModel, escape: Callable[[str], str] = _identity) -> str:
    """Re-render a threat's description, escaping model-supplied values with ``escape``."""
    subject: Component | Flow
    if threat.target_kind == "component":
        subject = model.components[threat.target]
    else:
        subject = model.flow(threat.target)
    return _describe(threat.rule, model, subject, escape)


def _severity(rule: Rule, subject: Any) -> str:
    if rule.escalate_on_restricted and isinstance(subject, Flow) and subject.data == "restricted":
        return escalate(rule.severity)
    return rule.severity


def analyse(model: SystemModel, rules: Iterable[Rule] = RULES) -> Analysis:
    """Run every rule against the model and return the threats found.

    Open threats come first, ordered by severity (worst first) then STRIDE
    category; accepted risks come last. Threats are numbered T-001, T-002...
    in that order so reports are stable between runs.
    """
    accepted = {(a.rule, a.target): a.reason for a in model.accepted_risks}

    def sort_key(item: tuple[Rule, str, str, str, str]) -> tuple[bool, int, int, str, str]:
        rule, target, _kind, severity, _desc = item
        is_accepted = (rule.id, target) in accepted
        return (is_accepted, -SEVERITIES.index(severity), STRIDE.index(rule.category), rule.id, target)

    found = []
    for rule in rules:
        subjects: Iterable[Any] = model.components.values() if rule.applies_to == "component" else model.flows
        for subject in subjects:
            if matches(rule, model, subject):
                found.append(
                    (
                        rule,
                        subject.id,
                        rule.applies_to,
                        _severity(rule, subject),
                        _describe(rule, model, subject),
                    )
                )

    threats = [
        Threat(
            id=f"T-{index:03d}",
            rule=rule,
            target=target,
            target_kind=kind,
            severity=severity,
            description=description,
            accepted_reason=accepted.get((rule.id, target)),
        )
        for index, (rule, target, kind, severity, description) in enumerate(sorted(found, key=sort_key), 1)
    ]
    return Analysis(model=model, threats=threats)


_problems = [p for rule in RULES for p in check_rule(rule)]
if _problems:  # pragma: no cover - guards against a broken rule set
    raise RuntimeError("Invalid built-in rules:\n" + "\n".join(_problems))
