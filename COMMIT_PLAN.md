# Commit plan

A suggested order for building this repository up in small, reviewable commits.
Each step should leave the tests passing. Commit them as you genuinely work
through the code - read each file, run it, tweak it - rather than all at once.

1. **`chore: initial project skeleton`**
   - `pyproject.toml` (name, version, PyYAML dependency, console script), `LICENSE`, `.gitignore`
   - `threatsketch/__init__.py`, a one-paragraph `README.md`

2. **`feat(model): load components, boundaries and flows from YAML`**
   - `threatsketch/model.py`: dataclasses (`Component`, `Boundary`, `Flow`, `SystemModel`), `load_model`, `model_from_dict`
   - `tests/helpers.py`, first tests in `tests/test_model.py` (loading, flow defaults, boundary crossing)

3. **`feat(model): validate models and suggest fixes for typos`**
   - `ModelError` collecting all errors, unknown type/control/classification checks, duplicate ids,
     component in two boundaries, `difflib` "did you mean" hints, no cascading errors
   - `ValidationTests` in `tests/test_model.py`

4. **`feat(rules): add STRIDE rule definitions as data`**
   - `threatsketch/rules.py`: `Rule` dataclass, `STRIDE`, `SEVERITIES`, `escalate`
   - Start with the flow rules (TS-S-001, TS-S-002, TS-T-001, TS-I-001)

5. **`feat(engine): evaluate rules against a model`**
   - `threatsketch/engine.py`: condition tables, `matches`, `analyse`, `Threat`/`Analysis`, rule self-checks
   - `tests/test_engine.py` covering the first rules and a clean model producing no threats

6. **`feat(rules): component rules for missing controls`**
   - Remaining component rules (MFA, input validation, WAF, audit logging, encryption at rest,
     secrets, rate limiting, backups, least privilege, queues, devices, external services)
   - `controls` list on components; more engine tests

7. **`feat(rules): boundary-aware elevation-of-privilege rules and severity escalation`**
   - TS-E-001, TS-E-002, `escalate_on_restricted`; tests for restricted data and admin protocols

8. **`feat(diagram): render Mermaid data-flow diagrams`**
   - `threatsketch/diagram.py` (subgraphs per boundary, node shapes per type, dashed unencrypted flows,
     label escaping, risk highlighting)
   - Diagram tests in `tests/test_output.py`

9. **`feat(report): Markdown and JSON threat reports`**
   - `threatsketch/report.py` (summary table, linked threat list, ATT&CK links, JSON export)
   - Report tests in `tests/test_output.py`

10. **`feat(cli): report, diagram, validate and rules commands`**
    - `threatsketch/cli.py`, `threatsketch/__main__.py`, `--fail-on` exit codes
    - `tests/test_cli.py`

11. **`feat(model): support accepted risks`**
    - `accepted_risks` section and validation, accepted threats listed separately and numbered last
    - Tests for accepted-risk handling

12. **`docs(examples): add e-commerce and connected-car example models`**
    - `examples/ecommerce-aws.yaml`, `examples/connected-car-telemetry.yaml` and their generated
      `*.report.md` files; test that committed reports are up to date

13. **`ci: run tests on Python 3.9 and 3.12`**
    - `.github/workflows/ci.yml`

14. **`docs: full README with example output and design notes`**
    - `README.md`: badges (swap in your GitHub username), why, features, quick start, example output,
      how it works, limitations, roadmap
