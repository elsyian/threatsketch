"""Build the GitHub Pages demo site from the example models.

    python scripts/build_site.py [--out site]

Renders every ``examples/*.yaml`` to an HTML report and writes an index page
linking them. The Pages workflow runs this on every push to main.
"""

from __future__ import annotations

import argparse
import sys
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:  # allow running from a checkout without installing
    sys.path.insert(0, str(ROOT))

from threatsketch import __version__  # noqa: E402
from threatsketch.engine import analyse  # noqa: E402
from threatsketch.html_report import render_html  # noqa: E402
from threatsketch.model import load_model  # noqa: E402

REPO_URL = "https://github.com/elsyian/threatsketch"

INDEX_STYLE = """
body { margin: 0; font: 16px/1.6 -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
       background: #fff; color: #1f2328; }
@media (prefers-color-scheme: dark) { body { background: #0d1117; color: #e6edf3; } a { color: #4493f8; } }
main { max-width: 760px; margin: 0 auto; padding: 48px 24px; }
h1 { margin-bottom: 4px; }
ul { padding-left: 20px; }
li { margin: 14px 0; }
.muted { color: #8b949e; }
code { font: 14px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
"""


def build(out_dir: Path, examples_dir: Path = ROOT / "examples") -> list[Path]:
    """Render each example model into ``out_dir``; return the files written."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    entries: list[str] = []
    for model_path in sorted(examples_dir.glob("*.yaml")):
        analysis = analyse(load_model(model_path))
        page = out_dir / f"{model_path.stem}.html"
        page.write_text(render_html(analysis), encoding="utf-8")
        written.append(page)
        model = analysis.model
        entries.append(
            f'<li><a href="{escape(page.name)}"><b>{escape(model.name)}</b></a><br>'
            f'<span class="muted">{len(model.components)} components, {len(model.flows)} flows, '
            f"{len(analysis.open_threats)} open threats &middot; source: "
            f'<a href="{REPO_URL}/blob/main/examples/{escape(model_path.name)}"><code>'
            f"{escape(model_path.name)}</code></a></span></li>"
        )

    index = out_dir / "index.html"
    index.write_text(
        "\n".join(
            [
                "<!DOCTYPE html>",
                '<html lang="en">',
                "<head>",
                '<meta charset="utf-8">',
                '<meta name="viewport" content="width=device-width, initial-scale=1">',
                '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
                "style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">",
                "<title>threatsketch - live demo</title>",
                f"<style>{INDEX_STYLE}</style>",
                "</head>",
                "<body>",
                "<main>",
                "<h1>threatsketch</h1>",
                '<p class="muted">Threat models written as code - live demo</p>',
                "<p>Each report below is generated from a YAML model in the repository by "
                "<code>threatsketch report &lt;model&gt; --format html</code> on every push to main.</p>",
                "<ul>",
                *entries,
                "</ul>",
                f'<p class="muted">threatsketch {escape(__version__)} &middot; '
                f'<a href="{REPO_URL}">source on GitHub</a></p>',
                "</main>",
                "</body>",
                "</html>",
                "",
            ]
        ),
        encoding="utf-8",
    )
    written.append(index)
    # Serve files as-is; GitHub Pages would otherwise run them through Jekyll.
    nojekyll = out_dir / ".nojekyll"
    nojekyll.write_text("", encoding="utf-8")
    written.append(nojekyll)
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--out", type=Path, default=ROOT / "site", help="output directory (default: site/)")
    args = parser.parse_args(argv)
    for path in build(args.out):
        print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
