# Architecture

SecMutPy keeps MutPy's engine intact and adds a self-contained package of
security mutation operators plus the registry that exposes them to the engine.
This document explains the pieces a contributor needs to understand to read or
extend the security catalog.

## 1. The MutPy engine in one paragraph

MutPy applies mutation **at the AST level**. For a target module it parses the
source into a Python AST, and for each registered *mutation operator* it walks
the tree looking for nodes the operator can transform. Every match yields one
**mutant** (a modified copy of the AST, regenerated to source and executed
against the test suite). A test suite that fails on the mutant **kills** it; a
suite that still passes leaves the mutant **surviving** — a surviving mutant
marks a gap in the suite. Higher-order mode composes several first-order
mutations into a single mutant.

Relevant engine modules (unchanged by SecMutPy):

- `mutpy/operators/base.py` — `MutationOperator` base class, `MutationResign`.
- `mutpy/controller.py` — the mutation loop (generate → run → score).
- `mutpy/codegen.py`, `mutpy/utils.py` — AST↔source, `create_ast`, helpers.
- `mutpy/views.py` — YAML/HTML report writers.

## 2. The operator model: an AST visitor

A security operator is a subclass of `mutpy.operators.base.MutationOperator`
that implements one or more `mutate_<NodeType>` methods. The engine calls
`mutate_If`, `mutate_Call`, `mutate_Assign`, … for every node of that type. The
method either:

- **returns a new node** → the engine emits a mutant with that node substituted; or
- **raises `MutationResign()`** → this node is not a match; no mutant here.

Each operator also overrides `name()` to return its catalog ID
(`MO-API{N}-{SEQ}`), and sets a class attribute `severity` (see §4).

A minimal example, the TLS-verification operator (`MO-API10-01`):

```python
class TlsVerificationRemoval(MutationOperator):
    severity = 'High'

    def mutate_Call(self, node):
        for index, kw in enumerate(node.keywords):
            if kw.arg == 'verify' and isinstance(kw.value, ast.Constant) \
                    and kw.value.value is True:
                new_keywords = list(node.keywords)
                new_keywords[index] = ast.keyword(
                    arg='verify', value=ast.Constant(value=False))
                new_node = ast.Call(func=node.func, args=node.args,
                                    keywords=new_keywords)
                return ast.fix_missing_locations(ast.copy_location(new_node, node))
        raise MutationResign()

    @classmethod
    def name(cls):
        return 'MO-API10-01'
```

The two invariants every operator respects:

1. **Decidable precondition.** The match test is a syntactic predicate over the
   node (constant value, attribute name, keyword presence). No type inference,
   no data flow.
2. **Resign on non-match.** Anything that is not exactly the targeted shape
   raises `MutationResign()`, so the operator never produces an off-target or
   malformed mutant.

## 3. The security package layout

```
mutpy/operators/security/
├── __init__.py            # registry: security_operators, SEVERITY_WEIGHTS, __all__
├── base.py                # _DecoratorRemovalOperator, _decorator_final_name
├── authentication.py      # JwtSignatureRemoval (API2-01), WeakPasswordHashing (API2-02)
├── authorization.py       # BrokenObjectLevelAuthorization (API1-01), BrokenFunctionLevelAuthorization (API5-01)
├── property_exposure.py   # PrivilegedFieldExposure (API3-01)
├── raw_serializer.py      # RawSerializer (API3-03)
├── resource.py            # RateLimitWeakening (API4-01)
├── business_flow.py       # BotDetectionRemoval (API6-01)
├── ssrf.py                # UrlSchemeValidationRemoval (API7-01)
├── misconfig.py           # DebugModeEnable (API8-01), CorsWildcard (API8-02)
├── inventory.py           # DebugEndpointExposure (API9-02)
├── unsafe_consumption.py  # TlsVerificationRemoval (API10-01)
└── hom.py                 # HOM_COMPOSITIONS, HOM_METADATA (XG1-01 … XG4-01)
```

### The registry (`__init__.py`)

`security_operators` is the set of the 13 FOM classes — the public surface the
engine consumes. `SEVERITY_WEIGHTS` maps each severity bucket to a CVSS-aligned
weight. `HOM_COMPOSITIONS`/`HOM_METADATA` are re-exported from `hom.py`.

### The decorator-removal base (`base.py`)

Two operators delete a single decorator from an endpoint (the BFLA role check,
`MO-API5-01`, and the bot/CAPTCHA guard, `MO-API6-01`). They share
`_DecoratorRemovalOperator`, which:

- walks `decorator_list` on both `FunctionDef` and `AsyncFunctionDef`;
- resolves each decorator to its final identifier via `_decorator_final_name`
  (handles `@name`, `@module.name`, `@name(args)`, `@module.name(args)`);
- removes the first decorator whose name a subclass's `matches()` accepts;
- resigns when no decorator matches.

A subclass only declares its name set and `matches()`:

```python
class BrokenFunctionLevelAuthorization(_DecoratorRemovalOperator):
    severity = 'Critical'
    _ROLE_DECORATORS = frozenset({'admin_required', 'role_required', ...})
    def matches(self, decorator_name):
        return decorator_name in self._ROLE_DECORATORS
```

## 4. Severity and the Weighted Mutation Score

Every operator carries a CVSS-aligned `severity` (`Critical`/`High`/`Medium`/
`Low`). `SEVERITY_WEIGHTS` turns it into a weight:

```python
SEVERITY_WEIGHTS = {'Critical': 10, 'High': 7, 'Medium': 4, 'Low': 1, 'None': 0}
```

These weights drive the band variant of the **Weighted Mutation Score (WMS)**: instead of
counting killed mutants equally, each killed mutant contributes its operator's
weight, so killing a `Critical` BOLA mutant counts more than killing a `Medium`
projection mutant. The unweighted mutation score and the OWASP Coverage Breadth
(OCB, the fraction of the 10 OWASP categories the catalog touches) are the other
two headline metrics.

## 5. The higher-order mechanism (`hom.py`)

The five cross-cutting operators are **not** new single-node visitors. Each is a
composition of first-order operators applied to disjoint sites — higher-order
mutation in the sense of Jia & Harman (2011). `hom.py` records, for each `XG…`
ID, the ordered tuple of constituent FOM classes (`HOM_COMPOSITIONS`) and its
group/severity/OWASP metadata (`HOM_METADATA`), so the compositions can be
generated and reported programmatically through MutPy's higher-order mode. See
[higher-order-operators.md](higher-order-operators.md).

## 6. How an operator flows through a run

```mermaid
flowchart LR
  src[source.py] -->|parse| ast[AST]
  ast --> vis{{"mutate_&lt;NodeType&gt;<br/>visitor matches?"}}
  vis -->|resign| ast
  vis -->|match| nn[new node] --> mut[mutant source]
  mut -->|codegen| run[run test suite]
  run -->|suite fails| killed[KILLED]
  run -->|suite passes| surv[SURVIVED]
  classDef good fill:#dff0df,stroke:#275D38,color:#000;
  classDef bad fill:#f4d9d9,stroke:#8C1515,color:#000;
  class killed good
  class surv bad
```

The verdict per mutant, aggregated over the catalog, is the mutation score; the
surviving mutants are the actionable output (each localizes a missing security
assertion in the suite). A **surviving** mutant (cardinal) is the actionable
case: the suite did not assert the control the operator weakened.
