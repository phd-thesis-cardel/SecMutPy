# Testing and contributing

## Test discipline

Every security operator must ship with unit tests in
`mutpy/test/test_operators.py` before it is committed. The standing rule for this
fork: **a new operator is not done until its tests and the full `discover` run
pass.**

```bash
python3 -m unittest mutpy.test.test_operators      # operator visitor tests
python3 -m unittest mutpy.test.test_views          # registry/metrics tests
python3 -m unittest discover -s mutpy/test         # everything
```

Tests use the engine's `OperatorTestCase` helpers:

- `assert_mutation(before, after)` — the operator turns `before` into `after`
  (one mutant per match shape);
- `assert_no_mutation(source)` — the operator resigns (no mutant) when the
  precondition does not hold.

`mutpy.utils.f` (a dedent helper) is used to write multi-line source fixtures.

Each operator's test class includes **at least one positive case per match shape**
and **one resign case per disjunct of the precondition**. For example, the JWT
operator tests a `jwt.decode(...)` match, an `algorithms=`-only match, and resign
cases for a non-`decode` call and for an already-present `options=` keyword.

## Anatomy of a security operator

```python
import ast
from mutpy.operators.base import MutationOperator, MutationResign

class MyOperator(MutationOperator):
    severity = 'High'                  # CVSS-aligned: Critical/High/Medium/Low

    def mutate_Call(self, node):       # one mutate_<NodeType> per targeted node
        if not <precondition over node>:
            raise MutationResign()     # resign → no mutant here
        new_node = <rewrite of node>
        return ast.fix_missing_locations(ast.copy_location(new_node, node))

    @classmethod
    def name(cls):
        return 'MO-APIx-yy'            # catalog ID
```

For operators that delete a decorator, subclass
`mutpy.operators.security.base._DecoratorRemovalOperator` and only declare a name
set + `matches()` (see [architecture.md](architecture.md) §3).

## Protocol: adding a new operator

1. Read the specification of the operator in [operators.md](operators.md).
2. Add the visitor to `mutpy/operators/security/<name>.py` and export the class
   in `mutpy/operators/security/__init__.py` (add it to `security_operators` and
   `__all__`).
3. Add the import to `mutpy/operators/__init__.py`.
4. Add a test class in `mutpy/test/test_operators.py` (positive + resign cases).
5. Add an entry to `Changelog.md` with the tests added and the reason.
6. Run the test commands above and confirm they pass before committing.
7. Update this `docs/` folder ([operators.md](operators.md), and
   [higher-order-operators.md](higher-order-operators.md) if a HOM changes).

## Mapping types

When documenting a new operator, classify the model→code relationship as one of:

- **Direct (1:1)**: the specified precondition and rule translate verbatim to the visitor.
- **Generalization**: the visitor matches a strict superset of the specified precondition.
- **Alternative layer** — the visitor mutates a different program element than the
  one named in the specification (e.g. the gate decorator instead of the crypto call),
  same threat class, different mutant population.

## CI expectations

A pull request must keep both workflows green:

- `ci.yml` — unit tests on CPython 3.12/3.13/3.14 + the CLI smoke test;
- `quality.yml` — build, coverage, SonarQube, Codacy (see
  [ci-quality.md](ci-quality.md)).
