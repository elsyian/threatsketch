"""Command-line interface.

Exit codes: 0 success, 1 threats at or above ``--fail-on``, 2 invalid model or usage.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import TextIO

from . import __version__
from .diagram import fenced, to_mermaid
from .engine import analyse
from .model import ModelError, SystemModel, load_model
from .report import render_json, render_markdown
from .rules import RULES, SEVERITIES, STRIDE

EXIT_OK, EXIT_THREATS, EXIT_INVALID = 0, 1, 2


def _load(path: str, err: TextIO) -> SystemModel | None:
    try:
        return load_model(path)
    except ModelError as exc:
        err.write(f"{path}: {len(exc.errors)} problem(s) found\n")
        for line in exc.errors:
            err.write(f"  - {line}\n")
        return None


def _write(text: str, output: str | None, out: TextIO) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
    else:
        out.write(text)


def cmd_validate(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    model = _load(args.model, err)
    if model is None:
        return EXIT_INVALID
    out.write(
        f"OK: '{model.name}' - {len(model.components)} components, {len(model.flows)} flows, "
        f"{len(model.boundaries)} trust boundaries, {len(model.accepted_risks)} accepted risks\n"
    )
    return EXIT_OK


def cmd_diagram(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    model = _load(args.model, err)
    if model is None:
        return EXIT_INVALID
    analysis = None if args.plain else analyse(model)
    source = to_mermaid(model, analysis, direction=args.direction)
    _write(fenced(source) if args.fenced else source, args.output, out)
    return EXIT_OK


def cmd_report(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    model = _load(args.model, err)
    if model is None:
        return EXIT_INVALID
    analysis = analyse(model)
    text = render_json(analysis) if args.format == "json" else render_markdown(analysis)
    _write(text, args.output, out)

    counts = {s: 0 for s in SEVERITIES}
    for threat in analysis.open_threats:
        counts[threat.severity] += 1
    summary = ", ".join(f"{counts[s]} {s}" for s in reversed(SEVERITIES))
    if args.output:
        out.write(f"Wrote {args.output}: {len(analysis.open_threats)} open threats ({summary})\n")

    if args.fail_on and analysis.at_or_above(args.fail_on):
        failing = len(analysis.at_or_above(args.fail_on))
        err.write(f"Failing: {failing} open threat(s) at or above '{args.fail_on}'\n")
        return EXIT_THREATS
    return EXIT_OK


def cmd_rules(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    rules = [r for r in RULES if not args.category or r.category.lower().startswith(args.category.lower())]
    if not rules:
        err.write(f"No rules in category {args.category!r}. Categories: {', '.join(STRIDE)}\n")
        return EXIT_INVALID
    width = max(len(r.title) for r in rules)
    out.write(f"{'ID':<9} {'SEVERITY':<9} {'APPLIES TO':<10} {'TITLE':<{width}}  ATT&CK\n")
    for r in rules:
        out.write(
            f"{r.id:<9} {r.severity:<9} {r.applies_to:<10} {r.title:<{width}}  {', '.join(r.attack) or '-'}\n"
        )
    out.write(f"\n{len(rules)} rule(s)\n")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="threatsketch",
        description="Threat models written as code: STRIDE threats, Mermaid diagrams and reports from YAML.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    sub.required = True

    p = sub.add_parser("report", help="analyse a model and write a threat report")
    p.add_argument("model", help="path to the YAML model")
    p.add_argument("-o", "--output", help="write to this file instead of stdout")
    p.add_argument("-f", "--format", choices=["md", "json"], default="md", help="report format (default: md)")
    p.add_argument(
        "--fail-on", choices=SEVERITIES, help="exit 1 if any open threat is at or above this severity"
    )
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("diagram", help="print a Mermaid data-flow diagram")
    p.add_argument("model", help="path to the YAML model")
    p.add_argument("-o", "--output", help="write to this file instead of stdout")
    p.add_argument("--fenced", action="store_true", help="wrap in a ```mermaid code fence")
    p.add_argument("--plain", action="store_true", help="do not highlight high/critical threats")
    p.add_argument("--direction", choices=["LR", "TB", "RL", "BT"], default="LR", help="layout direction")
    p.set_defaults(func=cmd_diagram)

    p = sub.add_parser("validate", help="check a model for mistakes")
    p.add_argument("model", help="path to the YAML model")
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("rules", help="list the built-in STRIDE rules")
    p.add_argument("--category", help="only show one STRIDE category (prefix match, e.g. 'spoof')")
    p.set_defaults(func=cmd_rules)
    return parser


def main(argv: list[str] | None = None, out: TextIO = sys.stdout, err: TextIO = sys.stderr) -> int:
    args = build_parser().parse_args(argv)
    code: int = args.func(args, out, err)
    return code


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
