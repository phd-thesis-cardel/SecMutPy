# Higher-order operators (HOMs)

The catalog defines **5 cross-cutting, higher-order operators**. Each one is a
**composition of first-order operators applied to disjoint sites** — higher-order
mutation in the sense of Jia & Harman (2011) — not a new single-node AST visitor.
They model attacks that only manifest when several security controls are weakened
together (e.g. removing the ownership check *and* over-exposing a property).

They live in `mutpy/operators/security/hom.py` as two dictionaries:

- `HOM_COMPOSITIONS[id]` — the ordered tuple of constituent FOM **classes**.
- `HOM_METADATA[id]` — `{group, severity, owasp}` for the metrics report.

The higher-order mode generates the combined mutant from the constituent
operators; recording the compositions here makes them programmatically
enumerable and reportable.

## Running one

Each composition is selectable by identifier, and appears under
`--list-operators` with its constituents:

```sh
mut.py --operator XG1-01 --target app --unit-test test_app --runner pytest
```

The order is taken from the composition, so `--order` is not passed; an
`--order` that contradicts it is refused, as is a second composition in the
same run or a mixture with a first-order operator.

A compound is emitted for each way of choosing one site per constituent. A
subject that does not present every constituent yields **no** mutants rather
than a lower-order mutant under the composition's name, so an empty run means
the subject does not carry the composition.

### Site disjointness is not AST disjointness

The engine's generic higher-order rule refuses to combine a node with any node
in its subtree, since two arbitrary mutations may rewrite the same syntax. The
catalog composes on *disjoint sites*, which is weaker: a role decorator and an
ownership guard inside the handler it decorates are two distinct sites even
though one encloses the other. Under the generic rule every authorization-stack
composition was ungenerable, so the composition path (`CompositionHOMStrategy`)
applies the catalog's rule instead.

## The five HOMs

| ID | Group | Composition (FOMs) | OWASP | Severity |
|----|-------|--------------------|-------|----------|
| `XG1-01` | G1 — Authorization stack | `MO-API1-01` + `MO-API3-01` + `MO-API5-01` | API1, API3, API5 | Critical |
| `XG1-02` | G1 — Authorization stack | `MO-API1-01` + `MO-API3-03` | API1, API3 | Critical |
| `XG2-01` | G2 — Resource & flow protection | `MO-API4-01` + `MO-API6-01` | API4, API6 | High |
| `XG3-01` | G3 — External interface | `MO-API7-01` + `MO-API10-01` | API7, API10 | Critical |
| `XG4-01` | G4 — Configuration & inventory | `MO-API8-01` + `MO-API8-02` + `MO-API9-02` | API8, API8, API9 | Critical |

### Composition graph

```mermaid
graph LR
  xg101["XG1-01"] --> a101["MO-API1-01"] & a301["MO-API3-01"] & a501["MO-API5-01"]
  xg102["XG1-02"] --> a101 & a303["MO-API3-03"]
  xg201["XG2-01"] --> a401["MO-API4-01"] & a601["MO-API6-01"]
  xg301["XG3-01"] --> a701["MO-API7-01"] & a1001["MO-API10-01"]
  xg401["XG4-01"] --> a801["MO-API8-01"] & a802["MO-API8-02"] & a902["MO-API9-02"]
  classDef hom fill:#f4d9d9,stroke:#8C1515,color:#000;
  classDef fom fill:#eef1f4,stroke:#4D4F53,color:#000;
  class xg101,xg102,xg201,xg301,xg401 hom
  class a101,a301,a501,a303,a401,a601,a701,a1001,a801,a802,a902 fom
```

### Why these compositions

- **`XG1-01` — authorization pipeline removal.** Drops the object-level guard,
  widens the property allowlist, and removes the function-level role check at
  once: the full authorization stack of a privileged endpoint.
- **`XG1-02` — BOLA + property over-exposure.** Removes ownership *and* returns
  the raw record — the over-exposed fields are exactly what the missing guard
  was protecting.
- **`XG2-01` — rate-limit + bot-detection removal.** Both anti-abuse controls of
  a sensitive flow are disabled together.
- **`XG3-01` — outbound client security bypass.** Both protections on an
  outbound request (scheme allowlist and TLS verification) are removed, the SSRF
  + unsafe-consumption pair.
- **`XG4-01` — development configuration in production.** Debug mode, CORS
  wildcard, and a debug endpoint are enabled together — a realistic
  misconfiguration cluster.

## Novelty

All five HOMs argue intrinsic novelty by their **composition criterion**: prior
higher-order mutation work composes by fitness (Langdon/Harman/Jia) or by
exhaustive chaining (FUSE, ACBreaker), whereas these compose first-order
operators along a **shared security concern** (the thematic group), which no
prior catalog anticipates. Literature support is in
[literature-support.md](literature-support.md).
