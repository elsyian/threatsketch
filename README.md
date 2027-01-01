# threatsketch

**Threat models written as code.** Describe your system in YAML and get STRIDE threats, a Mermaid data-flow diagram and a Markdown, JSON or HTML report back.

[![CI](https://github.com/elsyian/threatsketch/actions/workflows/ci.yml/badge.svg)](https://github.com/elsyian/threatsketch/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![type checked: mypy](https://img.shields.io/badge/type%20checked-mypy-blue)](https://mypy-lang.org/)
![coverage ≥ 95%](https://img.shields.io/badge/coverage-%E2%89%A595%25-brightgreen)

**[Live demo](https://elsyian.github.io/threatsketch/)** - HTML reports generated from the [example models](examples/) on every push · **[Read the write-up](docs/WRITEUP.md)** - "Threat modelling as code"

![threatsketch report writing an HTML report and failing the build on high-severity threats](docs/img/report.svg)

![threatsketch validate reporting four typos in one pass with did-you-mean suggestions](docs/img/validate.svg)

## Contents

- [Why I built this](#why-i-built-this)
- [Features](#features)
- [Install](#install)
- [Quick start](#quick-start)
- [Usage](#usage)
- [Example output](#example-output)
- [Using it in CI](#using-it-in-ci)
- [How it works](#how-it-works)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [Releasing](#releasing)
- [Security](#security)
- [Licence](#licence)

## Why I built this

Threat models usually start life as a diagram on a whiteboard. The thinking that goes into them is valuable, but the artefact is not: a few weeks later the diagram is a photo nobody can find, the system has moved on, and nobody can tell which threats still apply. I wanted to see how far you could get by treating the model like any other source file - a small YAML description that lives next to the code, changes in the same pull requests, and gets a mechanical first pass ("that flow crosses a trust boundary unencrypted") every time it changes.

What makes it interesting to build is that most of the obvious findings really are mechanical once the model is explicit: whether a flow crosses a boundary, whether it is encrypted, what data it carries, which controls a component claims. Encoding those checks as data keeps the rules readable and reviewable, and leaves the people involved free to spend their time on the threats that need judgement. It is not a replacement for thinking hard about a system - it is a starting point that keeps itself up to date.

## Features

- **YAML system model** - components, trust boundaries, data flows (protocol, data classification, authenticated, encrypted) and the security controls each component has.
- **STRIDE rule engine** - 23 built-in rules covering all six STRIDE categories. Rules are plain data, so adding one is usually a few lines.
- **Context on every threat** - severity, a plain-English description, concrete mitigations, the related [NCSC cyber security design principle](https://www.ncsc.gov.uk/collection/cyber-security-design-principles) category and [MITRE ATT&CK](https://attack.mitre.org/) technique IDs where one genuinely fits.
- **Mermaid diagrams** - trust boundaries become subgraphs, unencrypted flows are dashed, risky components and flows are highlighted red. GitHub renders them natively.
- **Markdown, JSON and HTML reports** - a summary by STRIDE category and severity, the diagram, and a linked threat list. The HTML report is a single self-contained page.
- **Accepted risks** - record that a threat has been consciously accepted (with a reason) and it moves to its own section. Acceptances that no longer match anything are flagged so they cannot hide a later regression.
- **CI-friendly** - `--fail-on high` exits non-zero so a pipeline can stop a design change that introduces a high-severity threat.
- **Model diffs** - `threatsketch diff old.yaml new.yaml` lists only the threats a change adds, removes, re-rates or accepts.
- **Strict, helpful validation** - every problem reported at once, "did you mean" suggestions for typos, duplicate YAML keys rejected, safe YAML loading.
- **Safe output** - model text is escaped for Markdown, Mermaid and HTML, so a model edited in a pull request cannot inject links, scripts or diagram syntax into the reports.

## Install

Requires Python 3.10+. The only runtime dependency is PyYAML.

```bash
pip install git+https://github.com/elsyian/threatsketch
```

Once the first release is published, it will be on PyPI as **`threatsketch-cli`** (the name `threatsketch` is taken there; the command and import package are still `threatsketch`):

```bash
pip install threatsketch-cli   # not published yet
```

For development:

```bash
git clone https://github.com/elsyian/threatsketch.git
cd threatsketch
python -m pip install -e .
```

## Quick start

```bash
threatsketch validate examples/ecommerce-aws.yaml
threatsketch report examples/ecommerce-aws.yaml -o report.md
threatsketch report examples/ecommerce-aws.yaml --format html -o report.html
threatsketch diagram examples/ecommerce-aws.yaml --fenced
threatsketch rules
```

You can also run it from a checkout without installing: `python -m threatsketch report examples/ecommerce-aws.yaml`.

### A minimal model

```yaml
name: Tiny app
components:
  - id: visitor
    type: user
    public: true
  - id: web
    name: Web app
    type: web_app
    public: true
    controls: [waf, rate_limiting, input_validation]
  - id: db
    name: Postgres
    type: database
    controls: [encryption_at_rest, backups]

boundaries:
  - id: internet
    name: Internet
    components: [visitor]
  - id: cloud
    name: Cloud VPC
    components: [web, db]

flows:
  - from: visitor
    to: web
    protocol: HTTPS
    data: confidential        # public | internal | confidential | restricted
    authenticated: true
    encrypted: true
  - from: web
    to: db
    protocol: PostgreSQL
    data: restricted
    authenticated: true
    encrypted: false          # flows are assumed unauthenticated/unencrypted unless you say otherwise

accepted_risks:
  - rule: TS-R-002
    target: web
    reason: Covered by the platform's central request logging.
```

Component types: `user`, `web_app`, `api`, `service`, `database`, `storage`, `queue`, `external_service`, `device`.

Controls: `audit_logging`, `backups`, `dead_letter_queue`, `device_identity`, `encryption_at_rest`, `input_validation`, `least_privilege`, `mfa`, `rate_limiting`, `secret_management`, `signed_updates`, `waf`.

Flows get an id of `source->target` (with `#2`, `#3`... for repeats) unless you give them an explicit `id`, which is what `accepted_risks` refers to.

## Usage

| Command | What it does |
|---|---|
| `threatsketch validate MODEL` | Check the model and report every problem at once. |
| `threatsketch report MODEL [-f md\|json\|html] [-o FILE] [--fail-on SEVERITY]` | Analyse the model and write a report (Markdown by default, to stdout unless `-o` is given). |
| `threatsketch diff OLD NEW [-f md\|json] [-o FILE] [--fail-on SEVERITY]` | Compare two versions of a model: new, resolved, re-rated and newly accepted threats. |
| `threatsketch diagram MODEL [--fenced] [--plain] [--direction LR\|TB\|RL\|BT] [-o FILE]` | Print the Mermaid data-flow diagram. `--plain` turns off risk highlighting. |
| `threatsketch rules [--category PREFIX]` | List the built-in rules, optionally for one STRIDE category. |

Exit codes: `0` success, `1` open threats at or above `--fail-on` (for `diff`, only new or worsened ones), `2` invalid model, usage error or unwritable output.

Status lines are coloured on a terminal; set `NO_COLOR=1` to turn that off. Report content is never coloured.

### Comparing two versions

`diff` shows what a design change does to the threat list. Turning off encryption on the shopper-to-storefront flow in the example model gives:

````markdown
## Threat model changes: Small e-commerce shop on AWS

2 new, 0 resolved, 0 changed severity, 0 newly accepted, 16 unchanged.

### New threats

| Severity | Rule | Threat | Target |
|---|---|---|---|
| high | `TS-I-001` | Unencrypted flow crosses a trust boundary | Shopper -> Storefront (ECS) |
| medium | `TS-T-001` | Sensitive data in transit is not integrity-protected | Shopper -> Storefront (ECS) |
````

Threats are matched by rule and target id, so renaming a component's `id` shows up as one resolved and one new threat. Newly accepted threats are listed separately from resolved ones, because the weakness is still there.

## Example output

These come straight from `examples/ecommerce-aws.yaml`. The full generated reports are in [`examples/ecommerce-aws.report.md`](examples/ecommerce-aws.report.md) and [`examples/connected-car-telemetry.report.md`](examples/connected-car-telemetry.report.md) (a test fails if they are out of date), and the HTML versions are on the [live demo](https://elsyian.github.io/threatsketch/).

| STRIDE category | Critical | High | Medium | Low | Total |
|---|---:|---:|---:|---:|---:|
| Spoofing | 0 | 0 | 1 | 0 | 1 |
| Tampering | 0 | 1 | 1 | 0 | 2 |
| Repudiation | 0 | 0 | 1 | 3 | 4 |
| Information Disclosure | 1 | 2 | 2 | 0 | 5 |
| Denial of Service | 0 | 0 | 0 | 2 | 2 |
| Elevation of Privilege | 0 | 2 | 0 | 0 | 2 |
| **Total** | **1** | **5** | **5** | **5** | **16** |

The diagram (`threatsketch diagram examples/ecommerce-aws.yaml --fenced`):

```mermaid
flowchart LR
    subgraph b_internet["Internet"]
        c_shopper(["Shopper"])
        c_admin(["Shop admin"])
    end
    subgraph b_aws_public["AWS public subnet"]
        c_storefront["Storefront (ECS)"]
        c_bastion["Bastion host"]
        c_product_images[("Product images (S3)")]
    end
    subgraph b_aws_private["AWS private subnet"]
        c_orders_api{{"Orders API"}}
        c_orders_db[("Orders DB (RDS Postgres)")]
        c_order_events[["Order events (SQS)"]]
        c_fulfilment["Fulfilment worker"]
    end
    subgraph b_third_parties["Third parties"]
        c_payments>"Payment provider"]
        c_email>"Email provider"]
    end
    c_shopper -->|"HTTPS, confidential, unauthenticated"| c_storefront
    c_shopper -->|"HTTPS, public, unauthenticated"| c_product_images
    c_storefront -->|"HTTPS, confidential"| c_orders_api
    c_orders_api -->|"PostgreSQL/TLS, restricted"| c_orders_db
    c_orders_api -->|"HTTPS, restricted"| c_payments
    c_orders_api -->|"SQS, internal"| c_order_events
    c_order_events -->|"SQS, internal"| c_fulfilment
    c_fulfilment -.->|"SMTP, confidential"| c_email
    c_admin -->|"SSH, restricted"| c_bastion
    c_bastion -.->|"PostgreSQL, restricted"| c_orders_db
    linkStyle 1,4,7,8,9 stroke:#d73a49,stroke-width:2px
```

One threat from the report:

> ### T-001: Unencrypted flow crosses a trust boundary
>
> - **Target:** Bastion host -> Orders DB (RDS Postgres), id `bastion->orders_db`
> - **STRIDE:** Information Disclosure
> - **Severity:** critical
> - **Rule:** `TS-I-001`
> - **NCSC principle:** Making compromise difficult
> - **MITRE ATT&CK:** [T1040](https://attack.mitre.org/techniques/T1040/), [T1557](https://attack.mitre.org/techniques/T1557/)
>
> Restricted data leaves one trust zone for another (Bastion host -> Orders DB (RDS Postgres)) over PostgreSQL without encryption and can be read in transit.
>
> **Mitigations**
>
> - Encrypt the flow with TLS 1.2+ and verify certificates.
> - If the protocol cannot do TLS, tunnel it (VPN/IPsec) across the boundary.

The full rule list (`threatsketch rules`):

![threatsketch rules listing all 23 STRIDE rules with severity and ATT&CK technique IDs](docs/img/rules.svg)

## Using it in CI

```yaml
- run: python -m pip install git+https://github.com/elsyian/threatsketch.git
- run: threatsketch report docs/threat-model.yaml -o docs/threat-model.md --fail-on high
```

The job fails when the model has an open threat at or above the threshold, and the stale-acceptance warning shows up in the log. The [write-up](docs/WRITEUP.md#using-it-in-ci) has a fuller workflow.

## How it works

```
YAML --> model.py --> engine.py --> report.py / html_report.py / diagram.py
         (validate)   (apply rules)  (Markdown, JSON, HTML, Mermaid)
```

- **`model.py`** parses the YAML with a safe loader that also rejects duplicate keys, turns it into small frozen dataclasses and validates it. It collects every error rather than stopping at the first, and uses `difflib` for the "did you mean" hints. Flows default to *unauthenticated and unencrypted* - a threat model should assume the worst until told otherwise.
- **`rules.py`** holds the rule set as data. Each rule says whether it applies to a component or a flow and lists conditions such as `{"crosses_boundary": True, "encrypted": False}` or `{"type": ["database", "storage"], "missing_control": "audit_logging"}`.
- **`engine.py`** maps each condition name to a small predicate and fires a rule when all its conditions hold. Some flow rules escalate one severity level when the flow carries `restricted` data. Rule definitions are checked at import time (and in the tests), so a typo in a condition name fails loudly. Threats are sorted (open before accepted, worst first, then STRIDE order) and numbered so reports diff cleanly between runs.
- **`diff.py`** compares two analyses. It matches threats by rule and target rather than T-number, because one new critical threat renumbers everything after it.
- **`diagram.py`** emits Mermaid `flowchart` source. Node IDs are prefixed (`c_`, `b_`) so component names like `end` cannot clash with Mermaid keywords, and labels are escaped with Mermaid entity codes.
- **`report.py`** and **`html_report.py`** build the Markdown, JSON and HTML. Model text is escaped for each format; the HTML page loads a pinned Mermaid version from jsDelivr under a Content-Security-Policy and falls back to showing the diagram source.

## Limitations

- The rules only know what the model tells them. If you forget a flow or claim a control you do not really have, the report will be confidently wrong. It is a first pass, not a substitute for people reviewing the design.
- Rules are deliberately simple pattern matches on single components or flows. There is no multi-hop attack-path reasoning (e.g. "internet -> web -> db" as one chain).
- Severities are generic. They do not know your business impact or threat actors, so treat them as a starting point for discussion, not a risk rating.
- The ATT&CK and NCSC mappings are my judgement of the closest fit, not an official mapping. Rules about missing logging have no ATT&CK technique on purpose.
- Large models produce large Mermaid diagrams; GitHub's renderer starts to struggle somewhere past ~50 nodes.
- The HTML report needs network access to jsDelivr to draw the diagram; offline it shows the Mermaid source.

## Roadmap

- Custom rules loaded from a YAML file alongside the model.
- Attack-path analysis across multiple hops using the flow graph.
- Export to SARIF so threats show up in GitHub code scanning, and to OWASP Threat Dragon.
- Per-boundary trust levels so "internal to more-internal" crossings can be treated differently from "internet to anything".

## Contributing

Issues and pull requests are welcome. For a new rule, please include the STRIDE category, the conditions it should fire on, mitigations and any ATT&CK technique that genuinely fits.

```bash
python -m pip install -e . ruff mypy types-PyYAML coverage
python -m ruff check . && python -m ruff format --check .
python -m mypy
python -m coverage run -m unittest discover -s tests && python -m coverage report
```

If you change a rule or the report format, regenerate the example reports:

```bash
threatsketch report examples/ecommerce-aws.yaml -o examples/ecommerce-aws.report.md
threatsketch report examples/connected-car-telemetry.yaml -o examples/connected-car-telemetry.report.md
```

To preview the demo site locally: `python scripts/build_site.py` and open `site/index.html`.

## Releasing

1. Update the version in `pyproject.toml` and `threatsketch/__init__.py`, and move the changelog entries under the new version in [CHANGELOG.md](CHANGELOG.md).
2. Tag and push: `git tag v0.2.0 && git push origin v0.2.0`.
3. The [release workflow](.github/workflows/release.yml) checks the tag matches the version, builds the sdist and wheel, attaches them to a GitHub Release and publishes to PyPI.

PyPI publishing uses [trusted publishing](https://docs.pypi.org/trusted-publishers/), so no API token is stored in the repository. Before the first release, the owner must configure it on pypi.org: add a (pending) trusted publisher for project `threatsketch-cli`, owner `elsyian`, repository `threatsketch`, workflow `release.yml`, environment `pypi`, and create a `pypi` environment in the repository settings. Until then the PyPI job will fail and the GitHub Release will still be created.

GitHub Pages must be enabled with **Source: GitHub Actions** for the live demo workflow to deploy.

## Security

See [SECURITY.md](SECURITY.md). Please report vulnerabilities privately through GitHub's **Report a vulnerability** button rather than in a public issue.

## Licence

MIT - see [LICENSE](LICENSE).
