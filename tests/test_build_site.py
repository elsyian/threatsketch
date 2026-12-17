"""The Pages demo builder renders every example and an index linking them."""

import importlib.util
import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import ModuleType

from helpers import EXAMPLES, ROOT


def load_builder() -> ModuleType:
    spec = importlib.util.spec_from_file_location("build_site", ROOT / "scripts" / "build_site.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class BuildSiteTests(unittest.TestCase):
    def test_build_renders_examples_and_index(self) -> None:
        builder = load_builder()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "site"
            written = {p.name for p in builder.build(out)}
            expected = {f"{p.stem}.html" for p in EXAMPLES.glob("*.yaml")} | {"index.html", ".nojekyll"}
            self.assertEqual(written, expected)
            index = (out / "index.html").read_text(encoding="utf-8")
            for path in EXAMPLES.glob("*.yaml"):
                self.assertIn(f'href="{path.stem}.html"', index)
            report = (out / "ecommerce-aws.html").read_text(encoding="utf-8")
            self.assertIn("<title>Threat model: Small e-commerce shop on AWS</title>", report)

    def test_main_prints_written_files(self) -> None:
        builder = load_builder()
        with tempfile.TemporaryDirectory() as tmp:
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(builder.main(["--out", str(Path(tmp) / "s")]), 0)
            self.assertIn("index.html", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
