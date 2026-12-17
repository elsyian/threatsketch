"""Tests for the Mermaid diagram and the Markdown/JSON reports."""

import json
import unittest

from helpers import EXAMPLES, base_model

from threatsketch.diagram import fenced, to_mermaid
from threatsketch.engine import analyse
from threatsketch.model import load_model, model_from_dict
from threatsketch.report import md_escape, render_json, render_markdown, to_dict


class DiagramTests(unittest.TestCase):
    def test_boundaries_become_subgraphs(self) -> None:
        source = to_mermaid(model_from_dict(base_model()))
        self.assertTrue(source.startswith("flowchart LR\n"))
        self.assertIn('subgraph b_dc["Data centre"]', source)
        self.assertEqual(source.count("\n    end"), 2)

    def test_node_shapes_and_edges(self) -> None:
        raw = base_model()
        raw["flows"][0]["encrypted"] = False
        raw["flows"][0]["authenticated"] = False
        source = to_mermaid(model_from_dict(raw))
        self.assertIn('c_db[("DB")]', source)
        self.assertIn('c_user(["user"])', source)
        self.assertIn('c_user -.->|"HTTPS, internal, unauthenticated"| c_web', source)
        self.assertIn('c_web -->|"TLS, confidential"| c_db', source)

    def test_quotes_are_escaped_and_unbounded_components_drawn(self) -> None:
        raw = base_model()
        raw["components"].append({"id": "end", "name": 'The "end"', "type": "service"})
        source = to_mermaid(model_from_dict(raw))
        self.assertIn('c_end["The #quot;end#quot;"]', source)

    def test_labels_cannot_inject_mermaid_syntax(self) -> None:
        raw = base_model()
        raw["components"][1]["name"] = 'Web"]\n    click c_web "https://evil.example"\n    x["'
        raw["boundaries"][1]["name"] = "<img src=x onerror=alert(1)> & `code` #quot;"
        raw["flows"][0]["protocol"] = "HTTPS|\nend"
        source = to_mermaid(model_from_dict(raw))
        lines = source.splitlines()
        self.assertFalse(any(line.strip().startswith("click") for line in lines))
        self.assertNotIn("<img", source)
        self.assertNotIn("`", source)
        self.assertIn("#lt;img src=x onerror=alert(1)#gt; #amp; #96;code#96; #35;quot;", source)
        # Every label stays on its own statement line.
        self.assertEqual(len(lines), len(to_mermaid(model_from_dict(base_model())).splitlines()))

    def test_invalid_direction_rejected(self) -> None:
        with self.assertRaises(ValueError):
            to_mermaid(model_from_dict(base_model()), direction="LR\nclick")

    def test_risk_highlighting_only_with_analysis(self) -> None:
        raw = base_model()
        raw["flows"][0]["encrypted"] = False  # high: TS-I-001 on flow 0
        raw["components"][2]["controls"] = []  # high: TS-I-002 on db
        model = model_from_dict(raw)
        self.assertNotIn("linkStyle", to_mermaid(model))
        highlighted = to_mermaid(model, analyse(model), direction="TB")
        self.assertIn("flowchart TB", highlighted)
        self.assertIn("linkStyle 0 stroke:#d73a49", highlighted)
        self.assertIn("class c_db risk", highlighted)

    def test_fenced(self) -> None:
        self.assertEqual(fenced("flowchart LR\n"), "```mermaid\nflowchart LR\n```\n")


class ReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.analysis = analyse(load_model(EXAMPLES / "ecommerce-aws.yaml"))

    def test_markdown_sections(self) -> None:
        md = render_markdown(self.analysis)
        for heading in (
            "# Threat model: Small e-commerce shop on AWS",
            "## Summary",
            "## Data-flow diagram",
            "## Threats",
            "## Accepted risks",
        ):
            self.assertIn(heading, md)
        self.assertIn("```mermaid", md)
        self.assertIn("https://attack.mitre.org/techniques/T1565/002/", md)

    def test_summary_totals_match_open_threats(self) -> None:
        md = render_markdown(self.analysis)
        total = len(self.analysis.open_threats)
        self.assertIn(f"| **{total}** |", md)

    def test_every_open_threat_has_a_detail_section_and_working_anchor(self) -> None:
        md = render_markdown(self.analysis)
        for threat in self.analysis.open_threats:
            heading = f"### {threat.id}: {threat.title}"
            self.assertIn(heading, md)
            anchor = heading[4:].lower().replace(":", "").replace(" ", "-")
            self.assertIn(f"(#{anchor})", md)

    def test_clean_model_report(self) -> None:
        md = render_markdown(analyse(model_from_dict(base_model())))
        self.assertIn("No open threats found", md)
        self.assertNotIn("## Accepted risks", md)

    def test_model_text_is_escaped_in_markdown(self) -> None:
        raw = base_model()
        raw["name"] = "Shop <script>alert(1)</script>"
        raw["description"] = "- not a list\n[link](https://evil.example)"
        raw["components"][2]["name"] = "DB | <img src=x onerror=alert(1)>"
        raw["components"][2]["controls"] = []
        raw["accepted_risks"] = [{"rule": "TS-D-002", "target": "db", "reason": "**bold** | pipe"}]
        md = render_markdown(analyse(model_from_dict(raw)))
        self.assertIn("# Threat model: Shop \\<script\\>alert(1)\\</script\\>", md)
        self.assertIn("\\- not a list", md)
        self.assertIn("\\[link\\](https://evil.example)", md)
        self.assertNotIn("<img", md.replace("\\<img", ""))
        self.assertIn("DB \\| \\<img src=x onerror=alert(1)\\>", md)
        self.assertIn("\\*\\*bold\\*\\* \\| pipe", md)
        # JSON keeps the raw text: escaping is the renderer's job.
        data = to_dict(analyse(model_from_dict(raw)))
        self.assertIn("DB | <img", data["threats"][0]["target_label"])

    def test_md_escape(self) -> None:
        self.assertEqual(md_escape("1. x"), "1\\. x")
        self.assertEqual(md_escape("- x"), "\\- x")
        self.assertEqual(md_escape("a-b 3.5 (c)"), "a-b 3.5 (c)")
        self.assertEqual(md_escape("a_b`c"), "a\\_b\\`c")

    def test_json_report(self) -> None:
        data = json.loads(render_json(self.analysis))
        self.assertEqual(data["tool"], "threatsketch")
        self.assertEqual(len(data["threats"]), len(self.analysis.threats))
        first = data["threats"][0]
        self.assertEqual(first["severity"], "critical")
        self.assertIn("mitigations", first)
        self.assertEqual(to_dict(self.analysis)["summary"], self.analysis.counts())

    def test_committed_example_reports_are_up_to_date(self) -> None:
        for path in sorted(EXAMPLES.glob("*.yaml")):
            with self.subTest(example=path.name):
                committed = path.with_suffix(".report.md").read_text(encoding="utf-8")
                self.assertEqual(
                    committed,
                    render_markdown(analyse(load_model(path))),
                    "regenerate with: threatsketch report <model> -o <model>.report.md",
                )


if __name__ == "__main__":
    unittest.main()
