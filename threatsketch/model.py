"""Load and validate system models described in YAML.

A model has four sections:

* ``components`` - the things in the system (users, apps, data stores...)
* ``boundaries`` - named trust zones that group components
* ``flows``      - data moving from one component to another
* ``accepted_risks`` (optional) - threats the owner has consciously accepted

Validation collects *every* problem it finds rather than stopping at the
first, so a broken model can be fixed in one pass.
"""

from __future__ import annotations

import difflib
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

COMPONENT_TYPES: tuple[str, ...] = (
    "user",
    "web_app",
    "api",
    "service",
    "database",
    "storage",
    "queue",
    "external_service",
    "device",
)

# Ordered from least to most sensitive.
CLASSIFICATIONS: tuple[str, ...] = ("public", "internal", "confidential", "restricted")

CONTROLS: dict[str, str] = {
    "audit_logging": "Security-relevant events are logged centrally and protected from tampering.",
    "backups": "Regular, tested backups held somewhere an attacker cannot easily reach.",
    "dead_letter_queue": "Poison or failed messages are parked rather than retried forever.",
    "device_identity": "Each device has its own unique credential (no shared secrets).",
    "encryption_at_rest": "Stored data is encrypted with managed keys.",
    "input_validation": "Untrusted input is validated and encoded before use.",
    "least_privilege": "The component's identity only has the permissions it needs.",
    "mfa": "Interactive users must use multi-factor authentication.",
    "rate_limiting": "Requests are throttled per client to absorb abuse.",
    "secret_management": "Secrets come from a vault or secret manager, not code or config.",
    "signed_updates": "Firmware/software updates are signed and verified before install.",
    "waf": "A web application firewall filters common attack traffic.",
}

# Ids end up in Mermaid node names, Markdown and HTML, so they are deliberately restrictive.
ID_PATTERN = re.compile(r"[A-Za-z][A-Za-z0-9_]*")
ID_RULE = "must start with a letter and use only letters, digits and _"
FLOW_ID_PATTERN = re.compile(r"[A-Za-z][A-Za-z0-9_.-]*")
FLOW_ID_RULE = "must start with a letter and use only letters, digits, '_', '.' and '-'"
TOP_LEVEL_KEYS = {"name", "description", "components", "boundaries", "flows", "accepted_risks"}


class ModelError(Exception):
    """Raised when a model fails validation. ``errors`` lists every problem."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = errors
        super().__init__("\n".join(errors))


@dataclass(frozen=True)
class Component:
    id: str
    name: str
    type: str
    public: bool = False
    controls: frozenset[str] = frozenset()
    description: str = ""

    def has_control(self, control: str) -> bool:
        return control in self.controls


@dataclass(frozen=True)
class Boundary:
    id: str
    name: str
    components: tuple[str, ...]


@dataclass(frozen=True)
class Flow:
    id: str
    source: str
    target: str
    protocol: str
    data: str
    authenticated: bool
    encrypted: bool
    description: str = ""


@dataclass(frozen=True)
class AcceptedRisk:
    rule: str
    target: str
    reason: str


@dataclass
class SystemModel:
    name: str
    description: str
    components: dict[str, Component]
    boundaries: dict[str, Boundary]
    flows: list[Flow]
    accepted_risks: list[AcceptedRisk] = field(default_factory=list)

    def boundary_of(self, component_id: str) -> str | None:
        """Return the id of the boundary containing a component, if any."""
        for boundary in self.boundaries.values():
            if component_id in boundary.components:
                return boundary.id
        return None

    def crosses_boundary(self, flow: Flow) -> bool:
        """A flow crosses a boundary when its two ends live in different zones."""
        return self.boundary_of(flow.source) != self.boundary_of(flow.target)

    def flow(self, flow_id: str) -> Flow:
        """Return the flow with this id (``KeyError`` if there is none)."""
        for flow in self.flows:
            if flow.id == flow_id:
                return flow
        raise KeyError(flow_id)

    def inbound(self, component_id: str) -> list[Flow]:
        return [f for f in self.flows if f.target == component_id]


def _suggest(value: object, options: Iterable[str]) -> str:
    if not isinstance(value, str):
        return ""
    match = difflib.get_close_matches(value, list(options), n=1)
    return f" (did you mean '{match[0]}'?)" if match else ""


def _one_line(text: str) -> str:
    """Collapse runs of whitespace (including newlines) into single spaces."""
    return " ".join(text.split())


class _Parser:
    """Turns a raw mapping into a :class:`SystemModel`, collecting errors."""

    def __init__(self, raw: Any) -> None:
        self.raw = raw
        self.errors: list[str] = []
        # Every syntactically valid component id, even if the rest of the component is broken,
        # so one typo does not cascade into 'unknown component' errors elsewhere.
        self.declared: dict[str, None] = {}

    def error(self, where: str, message: str) -> None:
        self.errors.append(f"{where}: {message}")

    def parse(self) -> SystemModel:
        if not isinstance(self.raw, Mapping):
            raise ModelError(["model: top level must be a mapping (key: value pairs)"])

        for key in self.raw:
            if key not in TOP_LEVEL_KEYS:
                self.error("model", f"unknown key {key!r}{_suggest(key, TOP_LEVEL_KEYS)}")

        name = self._text(self.raw, "name", "model", default="", single_line=True)
        if not name:
            self.error("name", "a non-empty model name is required")
            name = "Unnamed model"
        description = self._text(self.raw, "description", "model", default="").strip()

        components = self._components(self.raw.get("components"))
        boundaries = self._boundaries(self.raw.get("boundaries", []))
        flows = self._flows(self.raw.get("flows"))
        accepted = self._accepted(self.raw.get("accepted_risks", []), components, flows)

        if self.errors:
            raise ModelError(self.errors)
        return SystemModel(
            name=name,
            description=description,
            components=components,
            boundaries=boundaries,
            flows=flows,
            accepted_risks=accepted,
        )

    # -- helpers -----------------------------------------------------------

    def _list(self, value: Any, where: str, required: bool) -> list[Any]:
        if value is None:
            if required:
                self.error(where, "section is required and must be a list")
            return []
        if not isinstance(value, list):
            self.error(where, "must be a list")
            return []
        return value

    def _bool(self, item: Mapping[str, Any], key: str, where: str, default: bool) -> bool:
        value = item.get(key, default)
        if not isinstance(value, bool):
            self.error(f"{where}.{key}", f"must be true or false, got {value!r}")
            return default
        return value

    def _text(
        self, item: Mapping[str, Any], key: str, where: str, default: str, single_line: bool = False
    ) -> str:
        """Read an optional free-text field. Numbers are accepted and converted; other types are errors."""
        value = item.get(key)
        if value is None:
            return default
        if isinstance(value, bool) or not isinstance(value, (str, int, float)):
            location = key if where == "model" else f"{where}.{key}"
            self.error(location, f"must be text, got {type(value).__name__}")
            return default
        text = str(value)
        return _one_line(text) or default if single_line else text

    def _check_ref(self, ref: Any, where: str) -> bool:
        if not isinstance(ref, str) or ref not in self.declared:
            self.error(where, f"unknown component {ref!r}{_suggest(ref, self.declared)}")
            return False
        return True

    def _id(self, item: Mapping[str, Any], where: str, pattern: re.Pattern[str], rule: str) -> str | None:
        value = item.get("id")
        if not isinstance(value, str) or not pattern.fullmatch(value):
            self.error(f"{where}.id", rule)
            return None
        return value

    # -- sections ----------------------------------------------------------

    def _components(self, raw: Any) -> dict[str, Component]:
        components: dict[str, Component] = {}
        for i, item in enumerate(self._list(raw, "components", required=True)):
            where = f"components[{i}]"
            if not isinstance(item, Mapping):
                self.error(where, "each component must be a mapping")
                continue
            cid = self._id(item, where, ID_PATTERN, ID_RULE)
            if cid is None:
                continue
            where = f"components[{cid}]"
            if cid in self.declared:
                self.error(where, "duplicate component id")
                continue
            self.declared[cid] = None
            ctype = item.get("type")
            if not isinstance(ctype, str) or ctype not in COMPONENT_TYPES:
                self.error(
                    f"{where}.type",
                    f"unknown type {ctype!r}{_suggest(ctype, COMPONENT_TYPES)}; "
                    f"expected one of: {', '.join(COMPONENT_TYPES)}",
                )
                continue
            controls = set()
            for control in self._list(item.get("controls", []), f"{where}.controls", required=False):
                if not isinstance(control, str) or control not in CONTROLS:
                    self.error(
                        f"{where}.controls", f"unknown control {control!r}{_suggest(control, CONTROLS)}"
                    )
                else:
                    controls.add(control)
            components[cid] = Component(
                id=cid,
                name=self._text(item, "name", where, default=cid, single_line=True),
                type=ctype,
                public=self._bool(item, "public", where, False),
                controls=frozenset(controls),
                description=self._text(item, "description", where, default=""),
            )
        return components

    def _boundaries(self, raw: Any) -> dict[str, Boundary]:
        boundaries: dict[str, Boundary] = {}
        owner: dict[str, str] = {}
        for i, item in enumerate(self._list(raw, "boundaries", required=False)):
            where = f"boundaries[{i}]"
            if not isinstance(item, Mapping):
                self.error(where, "each boundary must be a mapping")
                continue
            bid = self._id(item, where, ID_PATTERN, ID_RULE)
            if bid is None:
                continue
            where = f"boundaries[{bid}]"
            if bid in boundaries:
                self.error(where, "duplicate boundary id")
                continue
            members = []
            for ref in self._list(item.get("components"), f"{where}.components", required=True):
                if not self._check_ref(ref, f"{where}.components"):
                    continue
                if ref in owner:
                    self.error(f"{where}.components", f"'{ref}' is already in boundary '{owner[ref]}'")
                    continue
                owner[ref] = bid
                members.append(ref)
            boundaries[bid] = Boundary(
                id=bid,
                name=self._text(item, "name", where, default=bid, single_line=True),
                components=tuple(members),
            )
        return boundaries

    def _flows(self, raw: Any) -> list[Flow]:
        flows: list[Flow] = []
        explicit: set[str] = set()
        seen: dict[str, int] = {}
        for i, item in enumerate(self._list(raw, "flows", required=True)):
            where = f"flows[{i}]"
            if not isinstance(item, Mapping):
                self.error(where, "each flow must be a mapping")
                continue
            source, target = item.get("from"), item.get("to")
            ok = self._check_ref(source, f"{where}.from")
            ok = self._check_ref(target, f"{where}.to") and ok
            if ok and source == target:
                self.error(where, "a flow cannot start and end at the same component")
                ok = False
            data = item.get("data", "internal")
            if not isinstance(data, str) or data not in CLASSIFICATIONS:
                self.error(
                    f"{where}.data",
                    f"unknown classification {data!r}{_suggest(data, CLASSIFICATIONS)}; "
                    f"expected one of: {', '.join(CLASSIFICATIONS)}",
                )
                ok = False
            # Assume the worst: a flow is unauthenticated and unencrypted unless stated.
            authenticated = self._bool(item, "authenticated", where, False)
            encrypted = self._bool(item, "encrypted", where, False)
            protocol = self._text(item, "protocol", where, default="unspecified", single_line=True)
            description = self._text(item, "description", where, default="")

            fid: str
            if "id" in item:
                given = self._id(item, where, FLOW_ID_PATTERN, FLOW_ID_RULE)
                if given is None:
                    continue
                if given in explicit:
                    self.error(f"{where}.id", f"duplicate flow id '{given}'")
                    continue
                explicit.add(given)
                fid = given
            else:
                # Generated ids contain '->', which explicit ids cannot, so the two never clash.
                fid = f"{source}->{target}"
                seen[fid] = seen.get(fid, 0) + 1
                if seen[fid] > 1:
                    fid = f"{fid}#{seen[fid]}"
            if not ok:
                continue
            flows.append(
                Flow(
                    id=fid,
                    source=str(source),
                    target=str(target),
                    protocol=protocol,
                    data=data,
                    authenticated=authenticated,
                    encrypted=encrypted,
                    description=description,
                )
            )
        return flows

    def _accepted(
        self, raw: Any, components: Mapping[str, Component], flows: list[Flow]
    ) -> list[AcceptedRisk]:
        # Imported here to avoid a circular import (rules -> model).
        from .rules import RULES_BY_ID

        kinds = {cid: "component" for cid in components} | {f.id: "flow" for f in flows}
        accepted: list[AcceptedRisk] = []
        seen: set[tuple[str, str]] = set()
        for i, item in enumerate(self._list(raw, "accepted_risks", required=False)):
            where = f"accepted_risks[{i}]"
            if not isinstance(item, Mapping):
                self.error(where, "each accepted risk must be a mapping")
                continue
            rule, target, reason = item.get("rule"), item.get("target"), item.get("reason")
            if not isinstance(rule, str) or rule not in RULES_BY_ID:
                self.error(f"{where}.rule", f"unknown rule {rule!r}{_suggest(rule, RULES_BY_ID)}")
                continue
            if not isinstance(target, str) or target not in kinds:
                self.error(
                    f"{where}.target", f"unknown component or flow {target!r}{_suggest(target, kinds)}"
                )
                continue
            applies_to = RULES_BY_ID[rule].applies_to
            if kinds[target] != applies_to:
                # Otherwise the acceptance could never match a threat and would silently do nothing.
                self.error(
                    f"{where}.target",
                    f"rule {rule} applies to a {applies_to}, but '{target}' is a {kinds[target]}",
                )
                continue
            if (rule, target) in seen:
                self.error(where, f"{rule} on '{target}' is already accepted")
                continue
            if not isinstance(reason, str) or not reason.strip():
                self.error(f"{where}.reason", "say why the risk is accepted - future you will thank you")
                continue
            seen.add((rule, target))
            accepted.append(AcceptedRisk(rule=rule, target=target, reason=_one_line(reason)))
        return accepted


class _StrictLoader(yaml.SafeLoader):
    """``yaml.SafeLoader`` that rejects duplicate mapping keys.

    PyYAML silently keeps the *last* value for a repeated key, so a model containing
    ``encrypted: true`` and later ``encrypted: false`` would be analysed with whichever
    came last and nobody would notice. In a security model that is worth an error.
    """


def _construct_mapping(loader: yaml.SafeLoader, node: yaml.MappingNode) -> dict[Any, Any]:
    keys: set[Any] = set()
    for key_node, _value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        try:
            duplicate = key in keys
        except TypeError:  # unhashable key; let the base constructor report it
            continue
        if duplicate:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"found duplicate key {key!r}",
                key_node.start_mark,
            )
        keys.add(key)
    return loader.construct_mapping(node, deep=True)


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)


def model_from_dict(raw: Any) -> SystemModel:
    """Build a validated model from already-parsed data."""
    return _Parser(raw).parse()


def parse_yaml(text: str) -> Any:
    """Parse YAML safely (no arbitrary object construction) and reject duplicate keys."""
    return yaml.load(text, Loader=_StrictLoader)  # noqa: S506 - _StrictLoader is a SafeLoader subclass


def load_model(path: str | Path) -> SystemModel:
    """Read and validate a YAML model file."""
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ModelError([f"{path}: cannot read file ({exc.strerror or exc})"]) from exc
    except UnicodeDecodeError as exc:
        raise ModelError([f"{path}: file is not valid UTF-8 ({exc.reason})"]) from exc
    try:
        raw = parse_yaml(text)
    except yaml.YAMLError as exc:
        raise ModelError([f"{path}: invalid YAML - {exc}"]) from exc
    return model_from_dict(raw)
