# Changelog

All notable changes to this project are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `threatsketch diff OLD NEW` compares two versions of a model and lists new, resolved, re-rated and
  newly accepted threats as Markdown or JSON. `--fail-on` fails only on new or worsened threats, so a
  project with existing findings can still block regressions.

## [0.2.0] - 2026-12-17

### Added

- HTML report: `threatsketch report model.yaml --format html -o report.html` writes a single
  self-contained page with severity-coloured threat table and a client-side Mermaid diagram
  (pinned version, `securityLevel: "strict"`, Content-Security-Policy).
- Live demo on GitHub Pages, built from the example models by `scripts/build_site.py`.
- Warning when an accepted risk no longer matches any threat.
- Explicit flow `id`s are validated and must be unique.
- Coloured status output on terminals (honours `NO_COLOR` / `FORCE_COLOR`); report content is never coloured.
- Ruff, mypy and coverage in CI, a package build check, a tag-driven release workflow with PyPI
  trusted publishing, Dependabot for Actions, `SECURITY.md` and issue templates.
- `docs/WRITEUP.md`: "Threat modelling as code".

### Changed

- **Python 3.10 or newer is required.**
- The PyPI distribution is named `threatsketch-cli` (the import package and command are still `threatsketch`).
- NCSC categories now use the NCSC's published wording (e.g. "Making compromise difficult").
- TS-E-002 matches remote-administration protocols as words, so `SSH/22` and `RDP over VPN` are detected.
- Multi-line names and protocols are collapsed to one line.

### Fixed

- Duplicate keys in the YAML model are rejected instead of silently keeping the last value.
- Ids with a trailing newline were accepted (`re.match` with `$`); ids now have to match exactly.
- List or mapping values where text was expected crashed validation with a `TypeError`; they are now reported as errors.
- Accepted risks naming a flow rule on a component (or vice versa), and duplicate acceptances, were silently ignored; they are now errors.
- Duplicate component ids were missed when the first definition was invalid.
- Mermaid labels only escaped double quotes: newlines could inject Mermaid statements and `<`, `>`, `&` and backticks passed through.
- Model text in Markdown reports was not escaped, so names or reasons could inject links, HTML or break tables.
- Writing a report to an unwritable path raised a traceback; it now exits with code 2 and a message.
- `-o` pointing at the input model would overwrite it; this is now refused.
- Removed the T1070 (Indicator Removal) ATT&CK mapping from the audit-logging rules: a logging gap is not that technique.

## [0.1.0] - 2026-12-17

### Added

- Initial release: YAML system models (components, trust boundaries, data flows, controls,
  accepted risks) with validation and "did you mean" suggestions.
- 23 STRIDE rules with severities, mitigations, NCSC design-principle categories and MITRE ATT&CK references.
- Mermaid data-flow diagrams, Markdown and JSON reports, `--fail-on` for CI.
- E-commerce and connected-car example models.

