"""Command-line interface.

Exit codes: 0 success, 1 threats at or above ``--fail-on`` (for ``diff``, only new or worsened
ones), 2 invalid model or usage.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from . import __version__
from .diagram import DIRECTIONS, fenced, to_mermaid
from .diff import compare, render_diff_json, render_diff_markdown
from .engine import Analysis, analyse
from .html_report import render_html
from .model import ModelError, SystemModel, load_model
from .report import render_json, render_markdown
from .rules import RULES, SEVERITIES, STRIDE

EXIT_OK, EXIT_THREATS, EXIT_INVALID = 0, 1, 2

_SEVERITY_COLOURS = {"critical": "1;31", "high": "31", "medium": "33", "low": "36"}


def _use_colour(stream: TextIO) -> bool:
    """Colour only status output, never report content; honour NO_COLOR and FORCE_COLOR."""
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return hasattr(stream, "isatty") and stream.isatty()


def _paint(text: str, code: str, stream: TextIO) -> str:
    return f"\x1b[{code}m{text}\x1b[0m" if _use_colour(stream) else text


def _load(path: str, err: TextIO) -> SystemModel | None:
    try:
        return load_model(path)
    except ModelError as exc:
        err.write(_paint(f"{path}: {len(exc.errors)} problem(s) found", "31", err) + "\n")
        for line in exc.errors:
            err.write(f"  - {line}\n")
        return None


def _write(text: str, output: str | None, model_paths: Sequence[str], out: TextIO, err: TextIO) -> bool:
    """Write to ``output`` (or ``out``). Returns False, with a message, if that is not possible."""
    if not output:
        out.write(text)
        return True
    target = Path(output)
    try:
        for model_path in model_paths:
            if target.exists() and target.resolve() == Path(model_path).resolve():
                err.write(f"Refusing to overwrite the input model {model_path} with the report\n")
                return False
        target.write_text(text, encoding="utf-8")
    except OSError as exc:
        err.write(f"Cannot write {output}: {exc.strerror or exc}\n")
        return False
    return True


def _warn_stale(analysis: Analysis, err: TextIO) -> None:
    for risk in analysis.stale_accepted_risks:
        err.write(
            _paint("warning:", "33", err) + f" accepted risk {risk.rule} on '{risk.target}' no longer "
            "matches a threat; remove it so it cannot hide a future regression\n"
        )


def _severity_summary(analysis: Analysis, stream: TextIO) -> str:
    counts = {s: 0 for s in SEVERITIES}
    for threat in analysis.open_threats:
        counts[threat.severity] += 1
    return ", ".join(_paint(f"{counts[s]} {s}", _SEVERITY_COLOURS[s], stream) for s in reversed(SEVERITIES))


def cmd_validate(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    model = _load(args.model, err)
    if model is None:
        return EXIT_INVALID
    out.write(
        _paint("OK:", "32", out) + f" '{model.name}' - {len(model.components)} components, "
        f"{len(model.flows)} flows, {len(model.boundaries)} trust boundaries, "
        f"{len(model.accepted_risks)} accepted risks\n"
    )
    _warn_stale(analyse(model), err)
    return EXIT_OK


def cmd_diagram(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    model = _load(args.model, err)
    if model is None:
        return EXIT_INVALID
    analysis = None if args.plain else analyse(model)
    source = to_mermaid(model, analysis, direction=args.direction)
    if not _write(fenced(source) if args.fenced else source, args.output, [args.model], out, err):
        return EXIT_INVALID
    return EXIT_OK


RENDERERS = {"md": render_markdown, "json": render_json, "html": render_html}


def cmd_report(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    model = _load(args.model, err)
    if model is None:
        return EXIT_INVALID
    analysis = analyse(model)
    if not _write(RENDERERS[args.format](analysis), args.output, [args.model], out, err):
        return EXIT_INVALID
    _warn_stale(analysis, err)
    if args.output:
        out.write(
            f"Wrote {args.output}: {len(analysis.open_threats)} open threats "
            f"({_severity_summary(analysis, out)})\n"
        )

    failing = analysis.at_or_above(args.fail_on) if args.fail_on else []
    if failing:
        err.write(
            _paint(f"Failing: {len(failing)} open threat(s) at or above '{args.fail_on}'", "31", err) + "\n"
        )
        return EXIT_THREATS
    return EXIT_OK


DIFF_RENDERERS = {"md": render_diff_markdown, "json": render_diff_json}


def cmd_diff(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    old, new = _load(args.old, err), _load(args.new, err)
    if old is None or new is None:
        return EXIT_INVALID
    diff = compare(analyse(old), analyse(new))
    if not _write(DIFF_RENDERERS[args.format](diff), args.output, [args.old, args.new], out, err):
        return EXIT_INVALID
    failing = diff.regressions(args.fail_on) if args.fail_on else []
    if failing:
        message = f"Failing: {len(failing)} new or worsened threat(s) at or above '{args.fail_on}'"
        err.write(_paint(message, "31", err) + "\n")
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
        severity = _paint(f"{r.severity:<9}", _SEVERITY_COLOURS[r.severity], out)
        out.write(
            f"{r.id:<9} {severity} {r.applies_to:<10} {r.title:<{width}}  {', '.join(r.attack) or '-'}\n"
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
    p.add_argument(
        "-f", "--format", choices=sorted(RENDERERS), default="md", help="report format (default: md)"
    )
    p.add_argument(
        "--fail-on", choices=SEVERITIES, help="exit 1 if any open threat is at or above this severity"
    )
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("diff", help="compare two versions of a model and report changed threats")
    p.add_argument("old", help="path to the earlier YAML model")
    p.add_argument("new", help="path to the later YAML model")
    p.add_argument("-o", "--output", help="write to this file instead of stdout")
    p.add_argument("-f", "--format", choices=sorted(DIFF_RENDERERS), default="md", help="default: md")
    p.add_argument(
        "--fail-on",
        choices=SEVERITIES,
        help="exit 1 if a new or worsened threat is at or above this severity",
    )
    p.set_defaults(func=cmd_diff)

    p = sub.add_parser("diagram", help="print a Mermaid data-flow diagram")
    p.add_argument("model", help="path to the YAML model")
    p.add_argument("-o", "--output", help="write to this file instead of stdout")
    p.add_argument("--fenced", action="store_true", help="wrap in a ```mermaid code fence")
    p.add_argument("--plain", action="store_true", help="do not highlight high/critical threats")
    p.add_argument("--direction", choices=DIRECTIONS, default="LR", help="layout direction")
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
