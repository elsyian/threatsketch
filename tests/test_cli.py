import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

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

    def test_version(self) -> None:
        stream = io.StringIO()
        with self.assertRaises(SystemExit), redirect_stdout(stream), redirect_stderr(stream):
            main(["--version"])
        self.assertIn(__version__, stream.getvalue())


if __name__ == "__main__":
    unittest.main()
