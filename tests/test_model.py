import tempfile
import unittest
from pathlib import Path
from typing import Any

import yaml
from helpers import EXAMPLES, base_model

from threatsketch.model import ModelError, load_model, model_from_dict, parse_yaml


class ModelLoadingTests(unittest.TestCase):
    def test_base_model_loads(self) -> None:
        model = model_from_dict(base_model())
        self.assertEqual(model.name, "Tiny app")
        self.assertEqual(set(model.components), {"user", "web", "db"})
        self.assertEqual(model.flows[0].id, "user->web")
        self.assertEqual(model.components["user"].name, "user")  # name defaults to id

    def test_examples_load(self) -> None:
        for path in sorted(EXAMPLES.glob("*.yaml")):
            with self.subTest(example=path.name):
                model = load_model(path)
                self.assertGreater(len(model.flows), 0)

    def test_flow_defaults_assume_the_worst(self) -> None:
        raw = base_model()
        raw["flows"].append({"from": "web", "to": "user"})
        flow = model_from_dict(raw).flows[-1]
        self.assertFalse(flow.authenticated)
        self.assertFalse(flow.encrypted)
        self.assertEqual(flow.data, "internal")

    def test_duplicate_flow_ids_are_made_unique(self) -> None:
        raw = base_model()
        raw["flows"].append(dict(raw["flows"][0]))
        ids = [f.id for f in model_from_dict(raw).flows]
        self.assertIn("user->web#2", ids)

    def test_boundary_crossing(self) -> None:
        model = model_from_dict(base_model())
        user_to_web, web_to_db = model.flows
        self.assertTrue(model.crosses_boundary(user_to_web))
        self.assertFalse(model.crosses_boundary(web_to_db))

    def test_components_outside_boundaries(self) -> None:
        raw = base_model()
        raw["boundaries"] = []
        model = model_from_dict(raw)
        self.assertIsNone(model.boundary_of("web"))
        self.assertFalse(model.crosses_boundary(model.flows[0]))


class ValidationTests(unittest.TestCase):
    def assertModelError(self, raw: Any, *fragments: str) -> ModelError:
        with self.assertRaises(ModelError) as ctx:
            model_from_dict(raw)
        text = "\n".join(ctx.exception.errors)
        for fragment in fragments:
            self.assertIn(fragment, text)
        return ctx.exception

    def test_unknown_component_reference_suggests_fix(self) -> None:
        raw = base_model()
        raw["flows"][0]["to"] = "wbe"
        self.assertModelError(raw, "flows[0].to", "unknown component 'wbe'", "did you mean 'web'")

    def test_unknown_type_and_control(self) -> None:
        raw = base_model()
        raw["components"][1]["type"] = "webapp"
        raw["components"][2]["controls"].append("encryption")
        self.assertModelError(raw, "did you mean 'web_app'", "unknown control 'encryption'")

    def test_broken_component_does_not_cascade(self) -> None:
        raw = base_model()
        raw["components"][1]["type"] = "webapp"
        error = self.assertModelError(raw, "unknown type")
        self.assertEqual(len(error.errors), 1)

    def test_all_errors_are_reported_together(self) -> None:
        raw = base_model()
        raw["flows"][0]["from"] = "nobody"
        raw["flows"][1]["data"] = "secret"
        raw["flows"][1]["encrypted"] = "yes please"
        error = self.assertModelError(raw, "nobody", "secret", "true or false")
        self.assertEqual(len(error.errors), 3)

    def test_component_in_two_boundaries(self) -> None:
        raw = base_model()
        raw["boundaries"][1]["components"].append("user")
        self.assertModelError(raw, "already in boundary 'internet'")

    def test_duplicate_component_and_bad_id(self) -> None:
        raw = base_model()
        raw["components"].append({"id": "web", "type": "api"})
        raw["components"].append({"id": "9lives", "type": "api"})
        self.assertModelError(raw, "duplicate component id", "must start with a letter")

    def test_self_flow_rejected(self) -> None:
        raw = base_model()
        raw["flows"].append({"from": "web", "to": "web"})
        self.assertModelError(raw, "same component")

    def test_missing_sections_and_unknown_keys(self) -> None:
        self.assertModelError(
            {"name": "x", "flowz": []},
            "components: section is required",
            "flows: section is required",
            "did you mean 'flows'",
        )

    def test_top_level_must_be_mapping(self) -> None:
        self.assertModelError(["not", "a", "mapping"], "top level must be a mapping")

    def test_accepted_risk_validation(self) -> None:
        raw = base_model()
        raw["accepted_risks"] = [
            {"rule": "TS-X-999", "target": "web", "reason": "x"},
            {"rule": "TS-D-001", "target": "ghost", "reason": "x"},
            {"rule": "TS-D-001", "target": "web", "reason": ""},
        ]
        self.assertModelError(raw, "unknown rule 'TS-X-999'", "unknown component or flow 'ghost'", "say why")

    def test_load_model_reports_bad_yaml_and_missing_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.yaml"
            bad.write_text("components: [unclosed\n", encoding="utf-8")
            with self.assertRaises(ModelError) as ctx:
                load_model(bad)
            self.assertIn("invalid YAML", ctx.exception.errors[0])
            with self.assertRaises(ModelError) as ctx:
                load_model(Path(tmp) / "missing.yaml")
            self.assertIn("cannot read file", ctx.exception.errors[0])


class HardeningTests(unittest.TestCase):
    """Regression tests for malformed or hostile input found in review."""

    def errors_for(self, raw: Any) -> list[str]:
        with self.assertRaises(ModelError) as ctx:
            model_from_dict(raw)
        return ctx.exception.errors

    def test_id_with_trailing_newline_is_rejected(self) -> None:
        # re.match with '$' accepts "web\n"; ids must match exactly.
        raw = base_model()
        raw["components"][1]["id"] = "web\n"
        self.assertTrue(any("components[1].id" in e for e in self.errors_for(raw)))

    def test_unhashable_values_are_errors_not_crashes(self) -> None:
        raw = base_model()
        raw["flows"][0]["to"] = ["web", "db"]
        raw["components"][1]["controls"] = [["waf"]]
        raw["accepted_risks"] = [{"rule": ["TS-D-001"], "target": "web", "reason": "x"}]
        errors = "\n".join(self.errors_for(raw))
        self.assertIn("flows[0].to: unknown component ['web', 'db']", errors)
        self.assertIn("unknown control ['waf']", errors)
        self.assertIn("unknown rule ['TS-D-001']", errors)

    def test_duplicate_component_detected_even_if_first_is_invalid(self) -> None:
        raw = base_model()
        raw["components"].append({"id": "x", "type": "webapp"})
        raw["components"].append({"id": "x", "type": "api"})
        self.assertIn("components[x]: duplicate component id", self.errors_for(raw))

    def test_text_fields_must_be_text(self) -> None:
        raw = base_model()
        raw["components"][1]["name"] = {"oops": 1}
        raw["flows"][0]["protocol"] = ["HTTPS"]
        errors = self.errors_for(raw)
        self.assertIn("components[web].name: must be text, got dict", errors)
        self.assertIn("flows[0].protocol: must be text, got list", errors)

    def test_null_name_falls_back_and_newlines_are_collapsed(self) -> None:
        raw = base_model()
        raw["components"][1]["name"] = None
        raw["components"][2]["name"] = "Orders\n  DB"
        raw["flows"][1]["protocol"] = 5432
        model = model_from_dict(raw)
        self.assertEqual(model.components["web"].name, "web")
        self.assertEqual(model.components["db"].name, "Orders DB")
        self.assertEqual(model.flows[1].protocol, "5432")

    def test_explicit_flow_ids_validated_and_unique(self) -> None:
        raw = base_model()
        raw["flows"][0]["id"] = "login"
        raw["flows"][1]["id"] = "login"
        raw["flows"].append({"from": "web", "to": "user", "id": "bad id"})
        errors = "\n".join(self.errors_for(raw))
        self.assertIn("flows[1].id: duplicate flow id 'login'", errors)
        self.assertIn("flows[2].id: must start with a letter", errors)

    def test_explicit_flow_id_is_used(self) -> None:
        raw = base_model()
        raw["flows"][0]["id"] = "user-login"
        self.assertEqual(model_from_dict(raw).flows[0].id, "user-login")

    def test_accepted_risk_must_match_rule_kind_and_be_unique(self) -> None:
        raw = base_model()
        raw["accepted_risks"] = [
            {"rule": "TS-I-001", "target": "web", "reason": "x"},  # flow rule on a component
            {"rule": "TS-D-001", "target": "web", "reason": "x"},
            {"rule": "TS-D-001", "target": "web", "reason": "again"},
        ]
        errors = "\n".join(self.errors_for(raw))
        self.assertIn("rule TS-I-001 applies to a flow, but 'web' is a component", errors)
        self.assertIn("TS-D-001 on 'web' is already accepted", errors)

    def test_duplicate_yaml_keys_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "dup.yaml"
            path.write_text(
                "name: Dup\ncomponents:\n  - {id: a, type: api}\n  - {id: b, type: service}\n"
                "flows:\n  - from: b\n    to: a\n    encrypted: true\n    encrypted: false\n",
                encoding="utf-8",
            )
            with self.assertRaises(ModelError) as ctx:
                load_model(path)
        self.assertIn("found duplicate key 'encrypted'", ctx.exception.errors[0])

    def test_yaml_python_tags_are_not_executed(self) -> None:
        self.assertRaises(yaml.YAMLError, parse_yaml, "!!python/object/apply:os.system ['echo hi']")

    def test_non_utf8_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "latin1.yaml"
            path.write_bytes("name: caf\xe9\n".encode("latin-1"))
            with self.assertRaises(ModelError) as ctx:
                load_model(path)
        self.assertIn("not valid UTF-8", ctx.exception.errors[0])


if __name__ == "__main__":
    unittest.main()
