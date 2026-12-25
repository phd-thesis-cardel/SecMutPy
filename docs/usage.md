# Usage

## Install

From source (SecMutPy targets CPython 3.12–3.14):

```bash
git clone https://github.com/phd-thesis-cardel/SecMutPy.git
cd mutpy
pip install -e .
```

The entry point is `bin/mut.py` (installed as `mut.py`).

## Run a standard mutation campaign

```bash
PYTHONPATH=. mut.py \
    --target  my_package.module \
    --unit-test tests.test_module \
    --report-html build/mutation
```

Common flags:

| Flag | Meaning |
|------|---------|
| `--target` | module(s) to mutate |
| `--unit-test` | test module(s) that form the oracle |
| `--operator` / `-o` | restrict to specific operators by name |
| `--list-operators` | print all registered operators and exit |
| `--report-html DIR` | write an HTML report |
| `--runner pytest` | use the pytest runner instead of unittest |
| `--runner pytest-subprocess` | write each mutant to its file and run pytest in a fresh process |
| `--quiet` | reduce console output |

### Which pytest runner

`--runner pytest` loads the mutant in the process that runs the tests and
swaps it into the test modules. That reaches the mutated code when the tests
import the target module directly, as in a single-file application. It does
not when an application object was built from other modules: a FastAPI or
Flask application keeps the handlers it imported, the mutant loaded beside it
serves no request, and every mutant of a handler module is reported as a
survivor. On an application split across modules, use
`--runner pytest-subprocess`. It writes each mutant to the file of its module,
runs the tests in a fresh process and restores the file.

## Run the security catalog

The security operators register under their catalog IDs. List them:

```bash
PYTHONPATH=. mut.py --list-operators | grep MO-API
```

Restrict a run to specific security operators with `-o`:

```bash
PYTHONPATH=. mut.py \
    --target  myapi.views \
    --unit-test tests.test_views \
    -o MO-API1-01 -o MO-API2-01 -o MO-API5-01 \
    --report-html build/mutation
```

A surviving security mutant means the suite never asserts the corresponding
control (e.g. no cross-user read test for `MO-API1-01`). The intended workflow is
**survive → write the killing test → re-run → killed**.

## The bundled demo: `example/security/`

A small Flask + SQLite mini-banking service ships under `example/security/` so
the catalog can be exercised end-to-end. Its routes are wired so that each one
triggers at least one operator, and its tests include an explicit *adversarial*
section (cross-user reads, missing tokens, missing roles, rate-limit overruns,
configuration assertions) — without those assertions the security mutants
survive.

```bash
pip install flask
PYTHONPATH=. mut.py \
    --target  example.security.app \
    --unit-test example.security.tests.test_security \
    --report-md build/mutation \
    --quiet
cat build/mutation/report.md
```

See the *Demo: mini-banking REST API* section of [`../README.rst`](../README.rst)
for the data model and the route→operator table.

## Severity weights and the Weighted Mutation Score

Each operator carries a CVSS-aligned severity. The default weights are:

```python
SEVERITY_WEIGHTS = {'Critical': 10, 'High': 7, 'Medium': 4, 'Low': 1, 'None': 0}
```

The metrics report uses them for the **Weighted Mutation Score (WMS)** — killed
mutants contribute their operator's weight rather than counting equally — and
reports the **OWASP Coverage Breadth (OCB)**, the fraction of the 10 OWASP
categories the applied catalog touches. Override the weights via a YAML file on
the command line.

Each operator also declares `cvss_base_score`, the base score of its catalog
sheet. The report gives the score weighted by those base scores as
`weighted_mutation_score_cvss_percent` and keeps the band variant as
`weighted_mutation_score_percent`.

## Higher-order mode

The five HOMs (`XG1-01 … XG4-01`) are compositions recorded in
`mutpy/operators/security/hom.py`. Select one by identifier; the order follows
from its composition, so `--order` is not passed:

```sh
mut.py --operator XG1-01 --target app --unit-test test_app --runner pytest
```

They are listed with their constituents under `--list-operators`. See
[higher-order-operators.md](higher-order-operators.md) for each composition and
for why a run can legitimately report zero mutants.
