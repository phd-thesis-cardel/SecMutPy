# CI and quality pipeline

SecMutPy runs two GitHub Actions workflows under `.github/workflows/`.

## `ci.yml`: tests across Python versions, and the security catalog

### `test`: the matrix

A matrix job (`fail-fast: false`) over CPython **3.12, 3.13, 3.14**:

1. install runtime deps + pytest;
2. `python -m unittest discover -s mutpy/test -v`;
3. a CLI smoke test that runs `bin/mut.py` on `example.simple`.

This is the fast gate that proves the engine and the operators import and run on
every supported interpreter.

The discovery root is `mutpy/test`, not the repository root. Discovering from the
root also sweeps `example/test/` and `example/security/tests/`, which are the
suites of the *targets the engine mutates*. They are fixtures, and counting them
as engine tests inflates the suite by seventeen; the engine suite is what
`-s mutpy/test` reports.

### `security-operators`: the OWASP API catalog on a real target

The matrix job proves the engine runs. It does not prove the catalog still works,
because every operator is unit-tested against a snippet rather than against an
application. This job closes that gap in four steps.

1. **A non-editable `pip install .`**, deliberately. `quality.yml` installs with
   `-e`, which puts the source tree on the path and would hide a subpackage
   missing from `setup.py`. That is not hypothetical: `mutpy.operators.security`
   was absent from `packages=` until 2026-08-09, so a real install shipped the
   engine with no security operators at all, and nothing caught it because CI,
   the containers and every local run used the source tree.
2. **The installed package must expose thirteen operators.** A count, not a
   smoke test: if the catalog is retriaged or an operator is dropped, this fails
   until the number is changed deliberately.
3. **Apply the catalog** to `example/security/app.py`, a small Flask banking API
   whose endpoints carry an ownership guard, a role decorator, password hashing
   and a debug flag, with `--security-operators --site-census`.
4. **Gate on applicability and competence, never on kills.** The job fails only
   when

   - no mutants are generated, so the matchers stopped finding their sites;
   - any mutant is incompetent, so a rewrite emitted code that does not run;
   - fewer than four distinct operators find a site.

   The third condition is the one that catches a silently narrowed matcher. The
   demo target exercises `MO-API1-01`, `MO-API2-02`, `MO-API5-01` and
   `MO-API8-01`; a change that stopped one of them matching would still produce
   mutants and still pass a naive "did it run" check.

The site census goes to the run summary, so every run records how many sites each
operator matched and how many the residual guard admitted.

A kill-based gate would be wrong here. A surviving security mutant is a detected
gap in the test suite, which is the finding the method exists to produce; failing
the build on survivors would create pressure to write tests that kill mutants
rather than to report the gap.

## `quality.yml`: build, coverage, SonarQube, Codacy

Four jobs:

### 1. `build`: compile

Installs `requirements/production.txt` + the package, then byte-compiles
(`python -m compileall mutpy bin`).

### 2. `test`: tests and coverage

Runs the suite under coverage scoped to the package, then publishes a coverage
table to the run summary and uploads `coverage.xml` as an artifact:

```bash
coverage run --source=mutpy -m unittest discover -s mutpy/test
coverage xml -i -o coverage.xml
coverage report -i
```

`--source=mutpy` scopes coverage to the package (excluding the synthetic
`mutant` module MutPy `exec()`s); `-i` ignores residual "no source" entries so
`xml`/`report` do not fail.

### 3. `sonarqube`: SonarQube in a service container

A `sonarqube:community` service container plus the `sonar-scanner-cli` container.
Steps: wait for the server to be `UP`, rotate the default admin password and mint
a token, run the scanner, then **poll the Compute Engine task** to completion
before reading the dashboard data.

Two details that were necessary to make this reliable:

- `-Dsonar.exclusions=mutpy/test/**` keeps `sonar.sources=mutpy` and
  `sonar.tests=mutpy/test` disjoint (otherwise the scanner fails with *"can't be
  indexed twice"*).
- The dashboard data is fetched **only after** the asynchronous Compute Engine
  task reports `SUCCESS` (resolved via `/api/ce/activity`), because the project
  has empty measures until the CE task finishes. The scanner runs as a non-root
  user, so `report-task.txt` is not readable on the mounted volume, and the CE task
  is polled through the API instead.

The job then pulls measures, quality gate, issues, hotspots, per-file measures,
and per-issue source snippets, and renders an **HTML dashboard report**
(`.github/scripts/sonar_html_report.py`).

### 4. `codacy`: static analysis with pylint and bandit

The HTML dashboard is fed by **pylint + bandit run natively** (the same
analyzers Codacy wraps for Python), which runs reliably on the runner; the Codacy
CLI container is attempted best-effort to also emit a SARIF for GitHub code
scanning. The report is rendered by `.github/scripts/codacy_html_report.py`.

> The native-tools path was adopted because the Codacy CLI orchestrates tools in
> nested Docker-in-Docker containers that produced no output on the runner.

## The HTML dashboard reports

Two self-contained, dependency-free HTML reports are produced and uploaded as
artifacts (Stanford cardinal `#8C1515` palette):

| Artifact | Contents |
|----------|----------|
| `sonarqube-report` → `sonar-report.html` | quality-gate banner, overview cards with A–E ratings (reliability/security/maintainability), technical debt, coverage, duplications; issues table with effort/tags/rule and per-issue **code snippets**; security hotspots; per-file measures. Plus the raw JSON under `sonar/`. |
| `codacy-results` → `codacy-report.html` | summary cards by level (Error/Warning/Info) and by tool; breakdown by file, pattern and category; full issue table (pylint + bandit). Plus the raw `codacy/*.json` and the SARIF. |

Both generators are fault-tolerant: a missing data file renders an empty section
rather than failing, so the artifact is always written.

## Reading the results

- **Actions → (run) → Artifacts** → download `sonarqube-report` / `codacy-results`
  and open the `.html` files locally.
- The run **summary** page also shows the coverage table, the SonarQube measures
  table, and the static-analysis output inline.
- SonarQube and Codacy only run on GitHub-hosted runners (they need the service
  container / Docker socket); locally, validate the workflow YAML and run the
  analyzers directly (`pylint mutpy`, `bandit -r mutpy`).
