# CRA Readiness Check (GitHub Action)

Free GitHub Action that scans your repository for **indicative signals** related to the EU Cyber Resilience Act (Regulation (EU) 2024/2847): vulnerability disclosure policy, SBOM, dependency update automation, security scanning, support period, and more. It prints a score and a fix list in the job summary.

> **Disclaimer:** This is not legal advice and not a conformity assessment. It checks repository hygiene only; most CRA obligations (risk assessment, technical file, incident reporting, conformity procedure) cannot be seen from a repo. Verify against the regulation and qualified counsel.

## Usage

```yaml
name: CRA readiness
on: [push, pull_request]
jobs:
  cra:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: GerardD95/cra-readiness-action@v1
        with:
          fail-under: 0   # raise later to enforce a minimum score
```

Inputs: `path` (default workspace), `fail-under` (0-100, default 0).
Outputs: `score`, `passed`, `total`.

No network calls, no dependencies, no data leaves your runner.

Example summary:

```
## EU CRA readiness check: 42/100
| | Signal | CRA theme | How to fix |
| ✅ | License file | ... | |
| ❌ | SBOM committed or generated in CI | Annex I Part II (1) | Generate a CycloneDX or SPDX SBOM in CI ... |
```

## What it checks

SECURITY.md and a reporting contact, supported-versions/support period, SBOM (committed or generated in CI), lockfile, Dependabot/Renovate, CI, security scanning (CodeQL, Trivy, OSV, etc.), advisory/patch process, LICENSE, CHANGELOG, and a started threat model / technical documentation. Rules and CRA theme mappings live in [`src/checks.js`](src/checks.js).

## Deadlines (verify at the [Commission page](https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act))

Reporting obligations from 11 Sep 2026; main obligations from 11 Dec 2027.

## Next step

The [full questionnaire](https://gerardd95.github.io/cra-readiness-site/) covers the process and product questions a repo scan cannot.

## Development

`npm test` (Node 20+). MIT licensed. Issues and rule suggestions welcome.
