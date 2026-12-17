import tempfile
import unittest
from pathlib import Path
from typing import Any

from helpers import EXAMPLES, base_model

from threatsketch.model import ModelError, load_model, model_from_dict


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


if __name__ == "__main__":
    unittest.main()
