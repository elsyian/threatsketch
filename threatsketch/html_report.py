"""Render an analysis as a single self-contained HTML page.

Everything taken from the model is HTML-escaped. The only external resource is
Mermaid, loaded from a pinned jsDelivr URL to draw the data-flow diagram in the
browser; without it (offline, or blocked) the page still works and shows the
Mermaid source instead. A Content-Security-Policy restricts scripts to that CDN
and to the one inline module script, identified by its SHA-256 hash.
"""

from __future__ import annotations

import base64
import hashlib
from html import escape

from . import __version__
from .diagram import to_mermaid
from .engine import Analysis, Threat, describe
from .report import ATTACK_URL, target_label
from .rules import SEVERITIES, STRIDE

MERMAID_VERSION = "11.17.2"
MERMAID_URL = f"https://cdn.jsdelivr.net/npm/mermaid@{MERMAID_VERSION}/dist/mermaid.esm.min.mjs"

_SCRIPT = (
    f'import mermaid from "{MERMAID_URL}";\n'
    'mermaid.initialize({ startOnLoad: true, securityLevel: "strict", theme: '
    'window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "default" });\n'
)

_STYLE = """
:root { --bg: #ffffff; --fg: #1f2328; --muted: #59636e; --line: #d1d9e0; --card: #f6f8fa;
        --link: #0969da; --critical: #a40e26; --high: #bc4c00; --medium: #9a6700; --low: #0969da; }
@media (prefers-color-scheme: dark) {
  :root { --bg: #0d1117; --fg: #e6edf3; --muted: #9198a1; --line: #3d444d; --card: #151b23;
          --link: #4493f8; --critical: #ff7b72; --high: #ffa657; --medium: #d29922; --low: #79c0ff; }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--fg); line-height: 1.5;
       font: 15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; }
main { max-width: 1100px; margin: 0 auto; padding: 32px 24px 64px; }
h1 { margin: 0 0 4px; font-size: 28px; }
h2 { margin-top: 40px; padding-bottom: 6px; border-bottom: 1px solid var(--line); font-size: 21px; }
h3 { margin: 0 0 8px; font-size: 17px; }
a { color: var(--link); }
.meta, .muted { color: var(--muted); }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 12px;
         margin: 20px 0; }
.card { background: var(--card); border: 1px solid var(--line); border-radius: 8px; padding: 12px 14px; }
.card b { display: block; font-size: 26px; }
table { width: 100%; border-collapse: collapse; margin: 12px 0; font-size: 14px; }
th, td { text-align: left; padding: 7px 10px; border-bottom: 1px solid var(--line); vertical-align: top; }
th { background: var(--card); }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
.sev { display: inline-block; min-width: 72px; padding: 1px 8px; border-radius: 999px; font-size: 12px;
       font-weight: 600; text-align: center; color: #fff; }
.sev-critical { background: var(--critical); } .sev-high { background: var(--high); }
.sev-medium { background: var(--medium); } .sev-low { background: var(--low); }
@media (prefers-color-scheme: dark) { .sev { color: #0d1117; } }
.diagram { background: var(--card); border: 1px solid var(--line); border-radius: 8px; padding: 16px;
           overflow-x: auto; }
pre.mermaid { margin: 0; white-space: pre; font-size: 12px; }
.threat { border: 1px solid var(--line); border-left-width: 5px; border-radius: 8px; padding: 14px 18px;
          margin: 14px 0; }
.threat.critical { border-left-color: var(--critical); } .threat.high { border-left-color: var(--high); }
.threat.medium { border-left-color: var(--medium); } .threat.low { border-left-color: var(--low); }
.threat dl { display: grid; grid-template-columns: max-content 1fr; gap: 2px 14px; margin: 8px 0;
             font-size: 14px; }
.threat dt { color: var(--muted); }
.threat dd { margin: 0; }
code { font: 13px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
footer { margin-top: 48px; font-size: 13px; color: var(--muted); }
"""


def _csp() -> str:
    digest = base64.b64encode(hashlib.sha256(_SCRIPT.encode("utf-8")).digest()).decode("ascii")
    return (
        "default-src 'none'; "
        f"script-src 'sha256-{digest}' https://cdn.jsdelivr.net; "
        "style-src 'unsafe-inline'; img-src data:; font-src data:; "
        "base-uri 'none'; form-action 'none'"
    )


def _sev(severity: str) -> str:
    return f'<span class="sev sev-{escape(severity)}">{escape(severity)}</span>'


def _attack_links(threat: Threat) -> str:
    links = [
        f'<a href="{escape(ATTACK_URL.format(t.replace(".", "/")))}">{escape(t)}</a>'
        for t in threat.rule.attack
    ]
    return ", ".join(links)


def _summary(analysis: Analysis) -> list[str]:
    order = list(reversed(SEVERITIES))
    counts = analysis.counts()
    head = "".join(f'<th class="num">{s.capitalize()}</th>' for s in order)
    rows = [f'<table><thead><tr><th>STRIDE category</th>{head}<th class="num">Total</th></tr></thead><tbody>']
    totals = {s: 0 for s in order}
    for category in STRIDE:
        row = counts[category]
        cells = ""
        for s in order:
            totals[s] += row[s]
            cells += f'<td class="num">{row[s]}</td>'
        rows.append(f'<tr><td>{escape(category)}</td>{cells}<td class="num">{sum(row.values())}</td></tr>')
    total_cells = "".join(f'<td class="num"><b>{totals[s]}</b></td>' for s in order)
    rows.append(
        f'<tr><td><b>Total</b></td>{total_cells}<td class="num"><b>{sum(totals.values())}</b></td></tr>'
    )
    rows.append("</tbody></table>")
    return rows


def _threat_detail(analysis: Analysis, threat: Threat) -> list[str]:
    rule = threat.rule
    lines = [
        f'<section class="threat {escape(threat.severity)}" id="{escape(threat.id.lower())}">',
        f"<h3>{escape(threat.id)}: {escape(threat.title)}</h3>",
        "<dl>",
        f"<dt>Target</dt><dd>{target_label(analysis, threat, escape)} "
        f"<code>{escape(threat.target)}</code></dd>",
        f"<dt>STRIDE</dt><dd>{escape(threat.category)}</dd>",
        f"<dt>Severity</dt><dd>{_sev(threat.severity)}</dd>",
        f"<dt>Rule</dt><dd><code>{escape(rule.id)}</code></dd>",
        f"<dt>NCSC principle</dt><dd>{escape(rule.ncsc)}</dd>",
    ]
    if rule.attack:
        lines.append(f"<dt>MITRE ATT&amp;CK</dt><dd>{_attack_links(threat)}</dd>")
    lines += [
        "</dl>",
        f"<p>{describe(threat, analysis.model, escape)}</p>",
        "<p><b>Mitigations</b></p>",
        "<ul>",
        *(f"<li>{escape(m)}</li>" for m in rule.mitigations),
        "</ul>",
        "</section>",
    ]
    return lines


def render_html(analysis: Analysis) -> str:
    """Return a complete HTML document for the analysis."""
    model = analysis.model
    open_threats = analysis.open_threats
    accepted = analysis.accepted_threats
    by_severity = {s: sum(1 for t in open_threats if t.severity == s) for s in SEVERITIES}

    out = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f'<meta http-equiv="Content-Security-Policy" content="{_csp()}">',
        '<meta name="referrer" content="no-referrer">',
        f"<title>Threat model: {escape(model.name)}</title>",
        f"<style>{_STYLE}</style>",
        "</head>",
        "<body>",
        "<main>",
        f"<h1>Threat model: {escape(model.name)}</h1>",
        f'<p class="meta">Generated by threatsketch {escape(__version__)} &middot; '
        f"{len(model.components)} components, {len(model.flows)} data flows, "
        f"{len(model.boundaries)} trust boundaries</p>",
    ]
    if model.description:
        out.append(f"<p>{escape(model.description)}</p>")

    out.append('<div class="cards">')
    out.append(f'<div class="card"><b>{len(open_threats)}</b>open threats</div>')
    for s in reversed(SEVERITIES):
        out.append(f'<div class="card"><b>{by_severity[s]}</b>{_sev(s)}</div>')
    out.append(f'<div class="card"><b>{len(accepted)}</b>accepted</div>')
    out.append("</div>")

    out += ["<h2>Summary</h2>", *_summary(analysis)]

    out += [
        "<h2>Data-flow diagram</h2>",
        '<p class="muted">Dashed arrows are unencrypted flows. Red outlines mark components and flows with '
        "open high or critical threats. If the diagram does not render, the Mermaid source is shown.</p>",
        '<div class="diagram"><pre class="mermaid">',
        escape(to_mermaid(model, analysis)),
        "</pre></div>",
        "<h2>Threats</h2>",
    ]
    if open_threats:
        out.append(
            "<table><thead><tr><th>ID</th><th>Severity</th><th>STRIDE</th><th>Threat</th><th>Target</th>"
            "</tr></thead><tbody>"
        )
        for t in open_threats:
            out.append(
                f'<tr><td><a href="#{escape(t.id.lower())}">{escape(t.id)}</a></td>'
                f"<td>{_sev(t.severity)}</td>"
                f"<td>{escape(t.category)}</td><td>{escape(t.title)}</td>"
                f"<td>{target_label(analysis, t, escape)}</td></tr>"
            )
        out.append("</tbody></table>")
        for t in open_threats:
            out += _threat_detail(analysis, t)
    else:
        out.append("<p>No open threats found. Remember the rules only know what the model tells them.</p>")

    if accepted:
        out += [
            "<h2>Accepted risks</h2>",
            "<table><thead><tr><th>ID</th><th>Threat</th><th>Target</th><th>Reason</th></tr></thead><tbody>",
        ]
        for t in accepted:
            out.append(
                f"<tr><td>{escape(t.id)}</td><td>{escape(t.title)}</td>"
                f"<td>{target_label(analysis, t, escape)}</td><td>{escape(t.accepted_reason or '')}</td></tr>"
            )
        out.append("</tbody></table>")

    out += [
        '<footer>Generated by <a href="https://github.com/elsyian/threatsketch">threatsketch</a>. '
        "Findings are a starting point for discussion, not a risk assessment.</footer>",
        "</main>",
        f'<script type="module">{_SCRIPT}</script>',
        "</body>",
        "</html>",
    ]
    return "\n".join(out) + "\n"
