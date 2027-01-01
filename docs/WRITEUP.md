# Threat modelling as code

Most threat models are drawn, not written. Someone sketches the system on a whiteboard, the group walks each data flow asking "what could go wrong here?", and the output is a photo plus a list of findings in a document. The conversation is the valuable part. The artefact is usually the weak part: it is hard to update, hard to review, and quietly drifts away from the system it describes.

threatsketch is an experiment in keeping the conversation but changing the artefact. The model is a small YAML file that lives in the repository. A rule engine does the mechanical first pass, and the output - Markdown, JSON, HTML and a Mermaid diagram - is regenerated whenever the model changes. This write-up covers why that is worth doing, how the engine works, how to use it in CI, and where it falls short.

## Why a model in version control beats a whiteboard diagram

**It changes with the code.** When a pull request adds a queue or opens a new integration, the same pull request can update `threat-model.yaml`. The reviewer sees the design change and its security consequences side by side, instead of finding out months later that the diagram is wrong.

**It has history.** `git log -p threat-model.yaml` answers questions a diagram cannot: when did the bastion start talking to the database directly? Who accepted the risk on the email relay, and why? Accepted risks carry a mandatory reason, so the "why" is in the diff.

**It is precise enough to check.** A diagram can be ambiguous about whether an arrow is encrypted. YAML cannot: a flow is `encrypted: true` or it is not, and if you do not say, threatsketch assumes it is not. Forcing those facts to be stated is half the value - many real findings come from someone noticing they cannot honestly write `encrypted: true`.

**The diagram becomes an output.** threatsketch renders the model as a Mermaid flowchart with trust boundaries as subgraphs, dashed lines for unencrypted flows and red highlights for high-severity findings. Because it is generated, it is never out of date relative to the model.

## How the rule engine works

The pipeline is short:

```mermaid
flowchart LR
    yaml[/"model.yaml"/] --> model["model.py<br/>parse + validate"]
    model --> engine["engine.py<br/>apply rules"]
    rules[("rules.py<br/>rules as data")] --> engine
    engine --> md["Markdown / JSON"]
    engine --> html["HTML report"]
    engine --> dfd["Mermaid diagram"]
```

**Validation is strict and collects everything.** The YAML is read with a safe loader (no object construction) that also rejects duplicate keys - otherwise `encrypted: true` followed later by `encrypted: false` would silently keep the last value. Every problem is reported in one pass, with `difflib` suggestions for typos such as `webapp` or `encryption`.

**Rules are data, not code.** Each rule says what it applies to, the conditions under which it fires, and what to tell the reader:

```python
Rule(
    id="TS-I-001",
    title="Unencrypted flow crosses a trust boundary",
    category="Information Disclosure",
    severity="high",
    applies_to="flow",
    when={"crosses_boundary": True, "encrypted": False},
    description="{Data} data leaves one trust zone for another ({source} -> {target}) over "
    "{protocol} without encryption and can be read in transit.",
    mitigations=(...),
    ncsc=COMPROMISE_DIFFICULT,
    attack=("T1040", "T1557"),
    escalate_on_restricted=True,
)
```

**Conditions are tiny predicates.** The engine keeps a table from condition name to function, and a rule fires when all its conditions hold:

```python
FLOW_CONDITIONS = {
    "crosses_boundary": lambda m, f, v: m.crosses_boundary(f) is v,
    "encrypted": lambda m, f, v: f.encrypted is v,
    "min_data": lambda m, f, v: CLASSIFICATIONS.index(f.data) >= CLASSIFICATIONS.index(v),
    ...
}
```

A flow "crosses a boundary" when its two ends sit in different trust zones. Component rules look for missing controls (`missing_control: audit_logging`) on particular component types, or for properties such as `public: true`. Adding a rule is usually a few lines of data; adding a *kind* of condition is one more entry in the table. Rule definitions are checked when the module is imported, so a misspelt condition name fails immediately rather than silently never matching.

**Severity is adjusted, not invented.** Some flow rules escalate one level when the flow carries `restricted` data - an unencrypted boundary crossing is high on its own and critical when it carries card or health data. Otherwise severities are fixed per rule.

**Output is stable.** Threats are sorted (open before accepted, worst first, then STRIDE order) and numbered T-001, T-002 and so on. The same model always produces the same report, so a change to the model produces a readable diff of the report too. The repository's own tests regenerate the example reports and fail if the committed copies are stale.

**Output is escaped.** A threat model is something people edit in pull requests, so its text is untrusted input to the renderers. Names and reasons are escaped for Markdown, Mermaid labels use Mermaid's entity codes (a raw newline in a label would otherwise start a new Mermaid statement), and the HTML report escapes everything and restricts scripts with a Content-Security-Policy.

Each threat also carries the NCSC cyber security design principle category its mitigations support and, where one genuinely fits, MITRE ATT&CK technique IDs. The mappings are deliberately conservative: rules about missing audit logging have no technique at all, because a logging gap is a detection weakness rather than an attacker behaviour.

## Using it in CI

The point of a model in the repository is that the pipeline can check it. `--fail-on` makes the report command exit with status 1 when any open threat is at or above a severity:

```yaml
name: Threat model
on:
  pull_request:
    paths: ["docs/threat-model.yaml"]

permissions:
  contents: read

jobs:
  threat-model:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: python -m pip install git+https://github.com/elsyian/threatsketch
      - run: threatsketch validate docs/threat-model.yaml
      - run: threatsketch report docs/threat-model.yaml -o threat-model.md --fail-on high
```

To fail only on what a pull request *adds*, compare it with the base branch. This needs `fetch-depth: 0` on the checkout step:

```yaml
      - env:
          BASE: ${{ github.base_ref }}
        run: |
          git show "origin/$BASE:docs/threat-model.yaml" > base.yaml
          threatsketch diff base.yaml docs/threat-model.yaml --fail-on high >> "$GITHUB_STEP_SUMMARY"
```

A few practical notes:

- **Start with a threshold you can meet.** Introduce the check with `--fail-on critical`, fix or accept what it finds, then tighten it.
- **Accepting a risk is a reviewed change.** Adding an entry to `accepted_risks` requires a reason and shows up in the diff, which is exactly where a reviewer should challenge it. If the underlying issue is later fixed, threatsketch warns that the acceptance no longer matches anything, so it can be removed before it hides a future regression.
- **Publish the HTML report as an artefact or a Pages site** if non-developers need to read it - but remember that a threat model is a map of your weaknesses. Publishing it publicly is a decision, not a default.

## Honest limits

threatsketch is useful precisely because it is simple, and the simplicity has costs.

- **It only knows what the model says.** Forget a flow, or claim a control you do not really have, and the report will be confidently wrong. A clean report means "no rule matched", not "secure".
- **Rules look at one component or one flow at a time.** There is no attack-path reasoning: it will not notice that an internet-facing service with weak input validation sits one hop from an unencrypted database. Chaining findings is still a human job.
- **Severities are generic.** They know nothing about your data, your users or who would attack you. Treat them as a prompt for discussion, not a risk rating.
- **Twelve controls are a coarse vocabulary.** "Has `input_validation`" says nothing about how good it is. The model records intent, not verification.
- **Mappings are judgement.** The NCSC and ATT&CK references are my reading of the closest fit, not an official mapping.

None of that replaces a group of people thinking carefully about a design. What it does is make the boring, mechanical part repeatable, keep the model honest as the system changes, and give that conversation a better starting point than last quarter's whiteboard photo.
