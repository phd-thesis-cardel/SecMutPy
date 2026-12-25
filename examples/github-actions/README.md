# Using the OWASP API security mutation suite in GitHub Actions

This suite ships as a **composite action** (`action.yml` at the repo root), so any
Python project can run the OWASP API Security Top 10 mutation operators against its
own test suite in one step.

## Quick start

Copy [`mutation-testing.yml`](./mutation-testing.yml) into your project at
`.github/workflows/mutation-testing.yml` and adjust the inputs:

```yaml
- uses: actions/checkout@v4
- uses: phd-thesis-cardel/SecMutPy@master
  with:
    target: myapp        # module/package to mutate
    unit-test: tests     # test module/package that should kill the mutants
```

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `target` | — (required) | Module or package to mutate (`mut.py --target`). |
| `unit-test` | — (required) | Test module/package expected to kill the mutants. |
| `runner` | `pytest` | Test runner: `pytest` or `unittest`. |
| `python-version` | `3.11` | Python version set up on the runner. |
| `install` | `pip install -r requirements.txt` | Command that installs the project under test. |
| `extra-args` | `""` | Extra args passed verbatim to `mut.py` (e.g. `--operator MO-API7-01`). |
| `report-dir` | `mutation-report` | Where `metrics.{md,json}` are written. |
| `threshold` | `""` | Fail the job when the mutation score is below this percent. Empty disables the gate. |

## Outputs

- A **job summary** table (mutants, killed, survived, mutation score, weighted score,
  OWASP coverage breadth, and a list of surviving mutants).
- An uploaded artifact `mutation-report` with `metrics.md` and `metrics.json`.
- An optional **pull-request comment** with the markdown report (see the example).

## Interpreting the result

- A **surviving mutant** is a test-suite gap: the operator injected a specific OWASP
  API vulnerability and the suite did not kill it. Write a test that does.
- **Coverage breadth (OCB)** reports how many of the ten OWASP API categories the run
  actually exercised. A high mutation score with **low OCB** means the suite is strong
  only on the categories whose operator preconditions your code realizes — it is *not*
  evidence that the other categories are safe. Read the two numbers together.

## Access

`phd-thesis-cardel/SecMutPy` is public, so a consuming repository needs no extra setup.
