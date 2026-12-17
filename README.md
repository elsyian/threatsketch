# threatsketch

**Threat models written as code.** Describe your system in YAML, get STRIDE threats, a Mermaid data-flow diagram and a Markdown report back.

[![CI](https://github.com/elsyian/threatsketch/actions/workflows/ci.yml/badge.svg)](https://github.com/elsyian/threatsketch/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

## Why I built this

I run threat-modelling workshops as part of my job as a cyber security consultant, and the same thing happens every time: we draw a great diagram on a whiteboard, find a load of sensible threats, and a month later the diagram is a photo nobody can find and the system has changed. I wanted something that lives in the repo next to the code, gets reviewed in pull requests like everything else, and does the boring first pass ("that flow crosses a trust boundary unencrypted") automatically so the workshop time goes on the interesting stuff. It is not a replacement for people thinking hard about a system - it is a starting point that keeps itself up to date.

## Features

- **YAML system model** - components, trust boundaries, data flows (protocol, data classification, authenticated, encrypted) and the security controls each component has.
- **STRIDE rule engine** - 23 built-in rules covering all six STRIDE categories. Rules are plain data, so adding one is usually a few lines.
- **Useful context on every threat** - severity, a plain-English description, concrete mitigations, the related [NCSC secure design principle](https://www.ncsc.gov.uk/collection/cyber-security-design-principles) category and [MITRE ATT&CK](https://attack.mitre.org/) technique IDs where one fits.
- **Mermaid diagrams** - trust boundaries become subgraphs, unencrypted flows are dashed, risky components and flows are highlighted red. GitHub renders it natively.
- **Markdown and JSON reports** - a summary table by STRIDE category and severity, the diagram, and a linked threat list.
- **Accepted risks** - record that you have consciously accepted a threat (with a reason) and it moves to its own section instead of nagging forever.
- **CI-friendly** - `--fail-on high` exits non-zero so a pipeline can stop a design change that introduces a high-severity threat.
- **Helpful validation** - every problem reported at once, with "did you mean" suggestions for typos.

## Quick start

```bash
git clone https://github.com/elsyian/threatsketch.git
cd threatsketch
python -m pip install .

threatsketch validate examples/ecommerce-aws.yaml
threatsketch report examples/ecommerce-aws.yaml -o report.md
threatsketch diagram examples/ecommerce-aws.yaml --fenced
threatsketch rules
```

You can also run it without installing: `python -m threatsketch report examples/ecommerce-aws.yaml`.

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

## Example output

These come straight from `examples/ecommerce-aws.yaml` - the full generated reports are in [`examples/ecommerce-aws.report.md`](examples/ecommerce-aws.report.md) and [`examples/connected-car-telemetry.report.md`](examples/connected-car-telemetry.report.md).

```text
$ threatsketch report examples/ecommerce-aws.yaml -o examples/ecommerce-aws.report.md
Wrote examples/ecommerce-aws.report.md: 16 open threats (1 critical, 5 high, 5 medium, 5 low)
```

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
> - **NCSC principle:** Make compromise difficult
> - **MITRE ATT&CK:** [T1040](https://attack.mitre.org/techniques/T1040/), [T1557](https://attack.mitre.org/techniques/T1557/)
>
> Restricted data leaves one trust zone for another (Bastion host -> Orders DB (RDS Postgres)) over PostgreSQL without encryption and can be read in transit.
>
> **Mitigations**
>
> - Encrypt the flow with TLS 1.2+ and verify certificates.
> - If the protocol cannot do TLS, tunnel it (VPN/IPsec) across the boundary.

Validation catches the usual typos in one go:

```text
$ threatsketch validate broken.yaml
broken.yaml: 4 problem(s) found
  - components[web].type: unknown type 'webapp' (did you mean 'web_app'?); expected one of: user, web_app, api, service, database, storage, queue, external_service, device
  - components[db].controls: unknown control 'encryption' (did you mean 'encryption_at_rest'?)
  - flows[0].to: unknown component 'dbb' (did you mean 'db'?)
  - flows[0].data: unknown classification 'secret'; expected one of: public, internal, confidential, restricted
```

And the rule list (filtered):

```text
$ threatsketch rules --category elev
ID        SEVERITY  APPLIES TO TITLE                                                    ATT&CK
TS-E-001  high      flow       Untrusted zone reaches a data store directly             T1190
TS-E-002  high      flow       Remote administration protocol crosses a trust boundary  T1021, T1078
TS-E-003  medium    component  Service runs with more privilege than it needs           T1078

3 rule(s)
```

## Using it in CI

```yaml
- run: python -m pip install git+https://github.com/elsyian/threatsketch.git
- run: threatsketch report docs/threat-model.yaml -o docs/threat-model.md --fail-on high
```

Exit codes: `0` success, `1` open threats at or above `--fail-on`, `2` invalid model or usage error.

## How it works

```
YAML --> model.py --> engine.py --> report.py / diagram.py
         (validate)   (apply rules)  (Markdown, JSON, Mermaid)
```

- **`model.py`** parses the YAML into small frozen dataclasses and validates it. It collects every error rather than stopping at the first, and uses `difflib` for the "did you mean" hints. Flows default to *unauthenticated and unencrypted* - a threat model should assume the worst until told otherwise.
- **`rules.py`** holds the rule set as data. Each rule says whether it applies to a component or a flow and lists conditions such as `{"crosses_boundary": True, "encrypted": False}` or `{"type": ["database", "storage"], "missing_control": "audit_logging"}`.
- **`engine.py`** maps each condition name to a tiny predicate and fires a rule when all its conditions hold. Some flow rules escalate one severity level when the flow carries `restricted` data. Rule definitions are checked at import time (and in the tests), so a typo in a condition name fails loudly. Threats are sorted (open before accepted, worst first, then STRIDE order) and numbered so reports diff cleanly between runs.
- **`diagram.py`** emits Mermaid `flowchart` source. Node IDs are prefixed (`c_`, `b_`) so component names like `end` cannot clash with Mermaid keywords.
- **`report.py`** builds the Markdown and JSON. A test regenerates the example reports and fails if the committed copies are stale.

The only dependency is PyYAML; everything else is the standard library.

## Limitations

- The rules only know what the model tells them. If you forget a flow or claim a control you do not really have, the report will be confidently wrong. It is a first pass, not a substitute for a workshop.
- Rules are deliberately simple pattern matches on single components or flows. It does not reason about multi-hop attack paths (e.g. "internet -> web -> db" as one chain).
- Severities are generic. They do not know your business impact or threat actors, so treat them as a starting point for discussion, not a risk rating.
- The ATT&CK and NCSC mappings are my own judgement of the closest fit, not an official mapping.
- Large models produce large Mermaid diagrams; GitHub's renderer starts to struggle somewhere past ~50 nodes.

## Roadmap ideas

- Custom rules loaded from a YAML file alongside the model.
- Attack-path analysis across multiple hops using the flow graph.
- A `diff` command that compares two versions of a model and reports new threats (handy in pull requests).
- Export to OWASP Threat Dragon / SARIF so threats show up in GitHub code scanning.
- Per-boundary trust levels so "internal to more-internal" crossings can be treated differently from "internet to anything".

## Running the tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT - see [LICENSE](LICENSE).
