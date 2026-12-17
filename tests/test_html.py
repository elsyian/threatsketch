"""Tests for the self-contained HTML report."""

import base64
import hashlib
import re
import unittest
from html.parser import HTMLParser

from helpers import EXAMPLES, base_model

from threatsketch.engine import analyse
from threatsketch.html_report import MERMAID_URL, MERMAID_VERSION, render_html
from threatsketch.model import load_model, model_from_dict


class _Collector(HTMLParser):
    """Collects tags, attributes and script bodies so tests do not rely on string matching alone."""

    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.scripts: list[str] = []
        self._in_script = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))
        self._in_script = tag == "script"

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._in_script = False

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self.scripts.append(data)


def parse(document: str) -> _Collector:
    collector = _Collector()
    collector.feed(document)
    return collector


class HtmlReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.analysis = analyse(load_model(EXAMPLES / "ecommerce-aws.yaml"))
        self.page = render_html(self.analysis)

    def test_structure(self) -> None:
        self.assertTrue(self.page.startswith("<!DOCTYPE html>"))
        self.assertIn("<title>Threat model: Small e-commerce shop on AWS</title>", self.page)
        for heading in ("Summary", "Data-flow diagram", "Threats", "Accepted risks"):
            self.assertIn(f"<h2>{heading}</h2>", self.page)
        for threat in self.analysis.open_threats:
            self.assertIn(f'id="{threat.id.lower()}"', self.page)
            self.assertIn(f'href="#{threat.id.lower()}"', self.page)

    def test_severity_badges(self) -> None:
        self.assertIn('<span class="sev sev-critical">critical</span>', self.page)
        self.assertEqual(self.page.count('class="threat '), len(self.analysis.open_threats))

    def test_mermaid_is_pinned_and_only_script(self) -> None:
        self.assertRegex(MERMAID_VERSION, r"^\d+\.\d+\.\d+$")
        self.assertIn(f"mermaid@{MERMAID_VERSION}/", MERMAID_URL)
        doc = parse(self.page)
        scripts = [attrs for tag, attrs in doc.tags if tag == "script"]
        self.assertEqual(len(scripts), 1)
        self.assertNotIn("src", scripts[0])
        self.assertIn(MERMAID_URL, doc.scripts[0])
        self.assertIn('securityLevel: "strict"', doc.scripts[0])

    def test_csp_hash_matches_inline_script(self) -> None:
        doc = parse(self.page)
        csp = next(
            a["content"]
            for t, a in doc.tags
            if t == "meta" and a.get("http-equiv") == "Content-Security-Policy"
        )
        assert csp is not None
        digest = base64.b64encode(hashlib.sha256(doc.scripts[0].encode("utf-8")).digest()).decode()
        self.assertIn(f"'sha256-{digest}'", csp)
        self.assertIn("default-src 'none'", csp)
        self.assertNotIn("unsafe-eval", csp)

    def test_diagram_source_embedded(self) -> None:
        self.assertIn('<pre class="mermaid">', self.page)
        self.assertIn("flowchart LR", self.page)
        self.assertIn("c_shopper([&quot;Shopper&quot;])", self.page)

    def test_model_text_is_escaped(self) -> None:
        raw = base_model()
        raw["name"] = "<script>alert('name')</script>"
        raw["description"] = '"><img src=x onerror=alert(1)>'
        raw["components"][2]["name"] = "</pre><script>alert(2)</script>"
        raw["components"][2]["controls"] = []
        raw["accepted_risks"] = [{"rule": "TS-D-002", "target": "db", "reason": "<b>trust me</b>"}]
        page = render_html(analyse(model_from_dict(raw)))
        doc = parse(page)
        self.assertEqual(len([t for t, _ in doc.tags if t == "script"]), 1)
        self.assertNotIn("img", [t for t, _ in doc.tags])
        self.assertNotIn("<b>trust me</b>", page)
        self.assertIn("&lt;b&gt;trust me&lt;/b&gt;", page)
        self.assertIsNone(re.search(r"<script>alert", page))

    def test_clean_model(self) -> None:
        page = render_html(analyse(model_from_dict(base_model())))
        self.assertIn("No open threats found", page)
        self.assertNotIn("Accepted risks", page)


if __name__ == "__main__":
    unittest.main()
