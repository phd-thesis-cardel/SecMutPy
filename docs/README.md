# MutPy (security fork) — documentation

This `docs/` folder is the detailed documentation for this maintenance and
research fork of [MutPy](https://github.com/mutpy/mutpy). On top of the upstream
mutation-testing engine (brought up to CPython 3.12–3.14), SecMutPy adds a
catalog of **security mutation operators derived from the OWASP API Security
Top 10 (2023)** and a **quality CI pipeline** (tests + coverage, SonarQube and
Codacy with HTML dashboard reports).

## Contents

| Document | What it covers |
|----------|----------------|
| [architecture.md](architecture.md) | How SecMutPy extends MutPy: the AST-visitor operator model, the security operator registry, severity weights, the decorator-removal base class, and the higher-order mechanism. |
| [operators.md](operators.md) | The **13 first-order operators (FOMs)** in full: ID, OWASP category, implementing class and file, code construct, precondition, mutation rule, resign conditions, and severity. |
| [higher-order-operators.md](higher-order-operators.md) | The **5 higher-order cross-cutting operators (HOMs)**: their FOM compositions, thematic groups, OWASP categories, and severities. |
| [usage.md](usage.md) | Installing and running the tool; running a security mutation campaign; the bundled `example/security/` mini-banking demo; severity weights and the Weighted Mutation Score; higher-order mode. |
| [ci-quality.md](ci-quality.md) | The two GitHub Actions workflows (`ci.yml`, `quality.yml`), the four quality jobs, the SonarQube and Codacy **HTML dashboard reports**, and how to read the artifacts. |
| [testing-contributing.md](testing-contributing.md) | Test discipline, the anatomy of a `MutationOperator`, and the step-by-step protocol for adding a new security operator with its tests. |

## Authoritative companion files (repository root)

These predate this folder and remain the source of truth for their topic; the
docs above summarize and cross-reference them:

- [`README.rst`](../README.rst) — project overview, installation, full feature list.
- [`Changelog.md`](../Changelog.md) — changes against the 0.6.1 upstream release.

## At a glance

- **13 FOMs**, at least one per OWASP API Security category → OWASP Coverage Breadth = 1.0.
- **5 HOMs** recorded as compositions of the FOMs (higher-order mutation; Jia & Harman, 2011).
- Operators are AST visitors (`mutate_<NodeType>`) that resign (no mutant) when the precondition does not hold.
- Severity is CVSS-aligned (`Critical`/`High`/`Medium`/`Low`) and feeds the Weighted Mutation Score.
