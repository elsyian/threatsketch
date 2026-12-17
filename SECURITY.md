# Security policy

## Supported versions

threatsketch is a small project maintained in spare time. Security fixes are made on the latest
minor release only.

| Version | Supported |
|---------|-----------|
| 0.2.x   | Yes       |
| < 0.2   | No        |

## Reporting a vulnerability

Please **do not open a public issue** for a security problem.

Report it privately through GitHub's private vulnerability reporting: go to the repository's
**Security** tab and choose **Report a vulnerability**
(<https://github.com/elsyian/threatsketch/security/advisories/new>). This creates a draft
advisory that only you and the maintainer can see.

Please include:

- the threatsketch version (`threatsketch --version`) and Python version;
- a minimal model file or command that demonstrates the problem;
- what an attacker could achieve, as you understand it.

## What to expect

- An acknowledgement within **7 days**.
- An initial assessment (confirmed / not a vulnerability / need more information) within **14 days**.
- For confirmed issues, a fix and a published GitHub security advisory as soon as practical,
  normally within 90 days. You will be credited in the advisory unless you would rather not be.

## Scope

In scope - problems in threatsketch itself, for example:

- a model file that causes code execution, file writes outside the requested output path, or
  unbounded resource use when loaded;
- injection through model content into the generated Markdown, Mermaid or HTML output
  (e.g. script execution when a generated report is viewed);
- a workflow in this repository that could be abused (e.g. to obtain the publishing identity).

Out of scope:

- the *content* of the rule set - a threat the rules do not detect, or a severity you disagree
  with, is a normal issue or feature request, not a vulnerability;
- vulnerabilities in the systems you model with threatsketch;
- issues in third-party dependencies (PyYAML, Mermaid) that are not made exploitable by how
  threatsketch uses them - please report those upstream.

## Safe use

- threatsketch only reads the model file you pass it and writes only to the output path you
  give with `-o`. It makes no network requests. The HTML report loads Mermaid from jsDelivr
  in the viewer's browser to draw the diagram; without it, the diagram source is shown instead.
- Models are parsed with a safe YAML loader (no arbitrary object construction).
- Threat models describe weaknesses in your systems. Treat model files and generated reports as
  sensitive and think before publishing them (for example to a public GitHub Pages site).
- The output is a starting point for review, not an assurance that a design is secure.
