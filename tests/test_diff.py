import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

import yaml
from helpers import base_model

from threatsketch.cli import main
from threatsketch.diff import ModelDiff, compare, render_diff_json, render_diff_markdown
from threatsketch.engine import analyse
from threatsketch.model import model_from_dict


def diff_of(old: dict[str, Any], new: dict[str, Any]) -> ModelDiff:
    return compare(analyse(model_from_dict(old)), analyse(model_from_dict(new)))


def without_audit_log(reason: str | None = None) -> dict[str, Any]:
    """The base model with one weakness: the database has no audit log."""
    raw = base_model()
    raw["components"][2]["controls"].remove("audit_logging")
    if reason is not None:
        rule = analyse(model_from_dict(raw)).threats[0].rule.id
        raw["accepted_risks"] = [{"rule": rule, "target": "db", "reason": reason}]
    return raw


def plaintext_flow(data: str) -> dict[str, Any]:
    raw = base_model()
    raw["flows"][0].update(encrypted=False, data=data)
    return raw


class CompareTests(unittest.TestCase):
    def test_identical_models(self) -> None:
        diff = diff_of(without_audit_log(), without_audit_log())
        self.assertFalse(diff.has_changes)
        self.assertEqual(diff.unchanged, 1)
        self.assertIn("No change in threats", render_diff_markdown(diff))

    def test_removed_control_is_added_and_restored_control_is_resolved(self) -> None:
        worse = diff_of(base_model(), without_audit_log())
        self.assertEqual([t.target for t in worse.added], ["db"])
        self.assertEqual(worse.resolved, [])
        better = diff_of(without_audit_log(), base_model())
        self.assertEqual([t.target for t in better.resolved], ["db"])
        self.assertEqual(better.added, [])

    def test_acceptance_is_not_reported_as_resolved(self) -> None:
        diff = diff_of(without_audit_log(), without_audit_log("replaced in Q3"))
        self.assertEqual(diff.resolved, [])
        self.assertEqual(len(diff.accepted), 1)
        self.assertIn("replaced in Q3", render_diff_markdown(diff))

    def test_threat_introduced_already_accepted_is_shown(self) -> None:
        diff = diff_of(base_model(), without_audit_log("known"))
        self.assertEqual((len(diff.added), len(diff.accepted)), (0, 1))

    def test_removing_an_acceptance_reopens_the_threat(self) -> None:
        diff = diff_of(without_audit_log("known"), without_audit_log())
        self.assertEqual((len(diff.added), len(diff.accepted)), (1, 0))

    def test_renumbering_is_not_a_change(self) -> None:
        both = without_audit_log()
        both["flows"][0]["encrypted"] = False
        diff = diff_of(without_audit_log(), both)
        self.assertEqual(diff.unchanged, 1)
        self.assertNotIn("db", [t.target for t in diff.added])

    def test_raised_severity_is_a_regression_but_lowered_is_not(self) -> None:
        raised = diff_of(plaintext_flow("confidential"), plaintext_flow("restricted"))
        self.assertTrue(raised.changed)
        self.assertTrue(raised.regressions("low"))
        lowered = diff_of(plaintext_flow("restricted"), plaintext_flow("confidential"))
        self.assertTrue(lowered.changed)
        self.assertEqual(lowered.regressions("low"), [])
        self.assertIn(" -> ", render_diff_markdown(raised))

    def test_model_text_is_escaped(self) -> None:
        raw = without_audit_log()
        raw["components"][2]["name"] = "<img src=x>|[x](https://evil.example)"
        text = render_diff_markdown(diff_of(base_model(), raw))
        self.assertIn(r"\<img src=x\>\|\[x\]", text)

    def test_json(self) -> None:
        data = json.loads(render_diff_json(diff_of(base_model(), without_audit_log())))
        self.assertEqual(data["added"][0]["target"], "db")
        self.assertEqual(data["added"][0]["target_label"], "DB")
        self.assertEqual(data["resolved"], [])


class DiffCommandTests(unittest.TestCase):
    def run_diff(self, old: dict[str, Any], new: dict[str, Any], *extra: str) -> tuple[int, str, str]:
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for name, raw in (("old.yaml", old), ("new.yaml", new)):
                path = Path(tmp) / name
                path.write_text(yaml.safe_dump(raw), encoding="utf-8")
                paths.append(str(path))
            out, err = io.StringIO(), io.StringIO()
            code = main(["diff", *paths, *extra], out=out, err=err)
            return code, out.getvalue(), err.getvalue()

    def test_reports_without_failing_by_default(self) -> None:
        code, out, _ = self.run_diff(base_model(), without_audit_log())
        self.assertEqual(code, 0)
        self.assertIn("### New threats", out)

    def test_fail_on_ignores_threats_that_were_already_there(self) -> None:
        code, _, _ = self.run_diff(without_audit_log(), without_audit_log(), "--fail-on", "low")
        self.assertEqual(code, 0)
        code, _, err = self.run_diff(base_model(), without_audit_log(), "--fail-on", "low")
        self.assertEqual(code, 1)
        self.assertIn("1 new or worsened", err)

    def test_json_format(self) -> None:
        _, out, _ = self.run_diff(base_model(), without_audit_log(), "-f", "json")
        self.assertEqual(len(json.loads(out)["added"]), 1)

    def test_invalid_model(self) -> None:
        code, out, err = self.run_diff(base_model(), {"name": "Broken"})
        self.assertEqual((code, out), (2, ""))
        self.assertIn("new.yaml", err)

    def test_refuses_to_overwrite_either_model(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            old, new = Path(tmp) / "old.yaml", Path(tmp) / "new.yaml"
            for path in (old, new):
                path.write_text(yaml.safe_dump(base_model()), encoding="utf-8")
            for target in (old, new):
                out, err = io.StringIO(), io.StringIO()
                code = main(["diff", str(old), str(new), "-o", str(target)], out=out, err=err)
                self.assertEqual(code, 2)
                self.assertIn("Refusing to overwrite", err.getvalue())


if __name__ == "__main__":
    unittest.main()
