import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from helpers import EXAMPLES

from threatsketch import __version__
from threatsketch.cli import main

SHOP = str(EXAMPLES / "ecommerce-aws.yaml")


def run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = main(list(argv), out=out, err=err)
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_validate_ok(self) -> None:
        code, out, _ = run("validate", SHOP)
        self.assertEqual(code, 0)
        self.assertIn("OK: 'Small e-commerce shop on AWS' - 11 components", out)

    def test_validate_reports_problems(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.yaml"
            bad.write_text(
                "name: Broken\ncomponents:\n  - {id: api, type: api}\nflows:\n  - {from: ap, to: api}\n",
                encoding="utf-8",
            )
            code, out, err = run("validate", str(bad))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("1 problem(s) found", err)
        self.assertIn("did you mean 'api'", err)

    def test_report_to_stdout_and_file(self) -> None:
        code, out, _ = run("report", SHOP)
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("# Threat model:"))
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "report.md"
            code, out, _ = run("report", SHOP, "-o", str(target))
            self.assertEqual(code, 0)
            self.assertIn("open threats", out)
            self.assertIn("## Summary", target.read_text(encoding="utf-8"))

    def test_report_json(self) -> None:
        code, out, _ = run("report", SHOP, "--format", "json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["model"]["flows"], 10)

    def test_fail_on_threshold(self) -> None:
        code, _, err = run("report", SHOP, "--fail-on", "critical")
        self.assertEqual(code, 1)
        self.assertIn("at or above 'critical'", err)

    def test_diagram(self) -> None:
        code, out, _ = run("diagram", SHOP, "--fenced")
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("```mermaid\nflowchart LR"))
        self.assertIn("linkStyle", out)
        code, out, _ = run("diagram", SHOP, "--plain")
        self.assertNotIn("linkStyle", out)

    def test_rules_listing_and_filter(self) -> None:
        code, out, _ = run("rules")
        self.assertEqual(code, 0)
        self.assertIn("TS-E-002", out)
        code, out, _ = run("rules", "--category", "spoof")
        self.assertIn("TS-S-001", out)
        self.assertNotIn("TS-T-001", out)
        code, _, err = run("rules", "--category", "nope")
        self.assertEqual(code, 2)

    def test_report_html(self) -> None:
        code, out, _ = run("report", SHOP, "--format", "html")
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("<!DOCTYPE html>"))

    def test_refuses_to_overwrite_model(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            model = Path(tmp) / "model.yaml"
            original = (EXAMPLES / "ecommerce-aws.yaml").read_text(encoding="utf-8")
            model.write_text(original, encoding="utf-8")
            code, _, err = run("report", str(model), "-o", str(model))
            self.assertEqual(code, 2)
            self.assertIn("Refusing to overwrite", err)
            self.assertEqual(model.read_text(encoding="utf-8"), original)

    def test_unwritable_output_is_a_clean_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "missing-dir" / "report.md"
            code, _, err = run("report", SHOP, "-o", str(target))
            self.assertEqual(code, 2)
            self.assertIn("Cannot write", err)
            code, _, err = run("diagram", SHOP, "-o", str(target))
            self.assertEqual(code, 2)

    def test_diagram_to_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "dfd.mmd"
            code, out, _ = run("diagram", SHOP, "-o", str(target))
            self.assertEqual(code, 0)
            self.assertEqual(out, "")
            self.assertTrue(target.read_text(encoding="utf-8").startswith("flowchart LR"))

    def test_stale_accepted_risk_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            model = Path(tmp) / "m.yaml"
            model.write_text(
                "name: M\ncomponents:\n  - {id: u, type: user}\n"
                "  - {id: s, type: service, controls: [audit_logging, secret_management, least_privilege]}\n"
                "flows:\n  - {from: u, to: s, protocol: HTTPS, authenticated: true, encrypted: true}\n"
                "accepted_risks:\n  - {rule: TS-R-002, target: s, reason: Platform logging}\n",
                encoding="utf-8",
            )
            for command in ("validate", "report"):
                code, _, err = run(command, str(model))
                self.assertEqual(code, 0)
                self.assertIn("accepted risk TS-R-002 on 's' no longer matches a threat", err)

    def test_colour_only_when_forced_and_never_in_reports(self) -> None:
        with mock.patch.dict(os.environ, {"FORCE_COLOR": "1", "NO_COLOR": ""}):
            _, out, _ = run("rules")
            self.assertIn("\x1b[", out)
            _, out, _ = run("report", SHOP)
            self.assertNotIn("\x1b[", out)
        with mock.patch.dict(os.environ, {"FORCE_COLOR": "1", "NO_COLOR": "1"}):
            _, out, _ = run("rules")
            self.assertNotIn("\x1b[", out)

    def test_version(self) -> None:
        stream = io.StringIO()
        with self.assertRaises(SystemExit), redirect_stdout(stream), redirect_stderr(stream):
            main(["--version"])
        self.assertIn(__version__, stream.getvalue())


if __name__ == "__main__":
    unittest.main()
