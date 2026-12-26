# Changelog

All notable changes of SecMutPy against MutPy 0.6.1 are documented in this file.

## [Unreleased]

### Tests: compositions end to end and guards with an `else` branch

- MO-API9-02 declines a registration guard that carries an `else` or an `elif`: forcing the test would stop the program from running that branch. An inverted guard, which registers the debug routes in its `else`, is now counted as a residual site of the control. No site of the evaluated subjects has either shape, and their mutant sets are unchanged.
- Composition mutants are sampled once per compound. With `--percentage` below 100, each constituent used to be sampled again on replay, which kept about p^k of the compounds of k constituents. Runs at the default percentage are unchanged.
- `CompositionHOMStrategy` raises `ValueError` when it receives mutations of more operators than its order.
- **`mutpy/test/test_operators.py`**: fifteen tests fix behavior that had no
  coverage. `CompositionMutatorTest` runs a composition through the mutator in
  both orders of application, with nested sites, with a combination whose
  second site the first rewrite deleted, and with two role decorators on one
  handler. The other tests cover `if/elif/else` for the guard-removal family
  and for `MO-API9-02`, which forces the guard and keeps the `else` branch.
  No operator changed. `pytest mutpy/test` reports 404 tests.

## [1.2.0] (2026-12-25)

### Added: `MM-DECORATOR` deletes an injected dependency

- **`mutpy/operators/security/base.py`**: `_DependencyRemovalOperator` is the
  twelfth rewrite of the six kernel families and the second of `MM-DECORATOR`.
  It deletes a control that a framework attaches by dependency injection: the
  parameter of a handler whose default or `Annotated` annotation is
  `Depends(c)`, together with its default, or the element `Depends(c)` of the
  `dependencies=[...]` list of one of the handler's decorators. The selector
  is `matches_dependency` on the final identifier of `c`. A parameter whose
  name the handler body reads is a residual site, since the mutant would fail
  on the read and weaken nothing. `dependency_removal_operator` mints an
  operator on the rewrite from a set of names.
- **`mutpy/operators/security/authorization.py`**: `MO-API5-01` inherits both
  rewrites of the family, so a role check is a site whether it is a decorator
  or an injected dependency.
- **`mutpy/operators/security/profiles.py`**: new slot `role_dependencies`,
  empty in every profile except `fastapi`, which names twenty role checkers
  and role-bound user getters. Under any other profile the operator behaves
  as in version 1.1.0.
- On the folders of the 1.1.0 census, the 1,306 mutants and 1,255 residual
  sites are unchanged, and six mutants are new: the six route-level
  `dependencies=[Depends(get_current_active_superuser)]` lists of the FastAPI
  full-stack template. On the Damn Vulnerable RESTaurant API Game under the
  `fastapi` profile, `MO-API5-01` produces five mutants on the distributed
  build and seven on the build with the six game levels repaired. Run with
  `--runner pytest-subprocess`, the 57 tests of the subject kill one mutant on
  each build and the other four and six survive. The in-process runner
  reports all of them as survivors on this subject, because the application
  keeps the handlers it imported; `docs/usage.md` says when to use each
  runner.
- **`mutpy/test/test_operators.py`**: `DependencyRemovalTest` covers the three
  places a dependency is injected, the residual site, the default profile,
  the alignment of defaults after a parameter leaves, and the factory.
  `pytest mutpy/test` reports 389 tests.

## [1.1.0] (2026-12-25)

### Changed: every kernel family resolves its visitor from a shared base

- **`mutpy/operators/security/base.py`**: the module holds one base class for
  each of the eleven rewrites of the six kernel families, and one factory per
  rewrite that mints an operator from a selector value. Until this version
  only `MM-DECORATOR` had both; the operators of the other five families each
  declared their own visitor.
- **`mutpy/operators/security/*.py`**: the thirteen first-order operators
  state a selector and inherit the rewrite. None declares a `mutate_` visitor.
- The change is a refactoring. On the ten open-source subjects, the seven
  controlled subjects and the engine's fixtures, read under their selector
  profiles, the fourteen operators produce the same mutants at the same sites
  and decline the same residual sites as version 1.0.0: 1,306 mutants and
  1,255 residual sites over 4,512 source files.
- **`mutpy/test/test_operators.py`**: `KernelFamilyFactoryTest` mints one
  operator per rewrite for a control outside the catalog and checks a mutant,
  a residual site and a miss; `KernelFamilyResolutionTest` checks that each
  operator inherits the base class of its family and declares no visitor.
- **`docs/operators.md`**: the table of families, rewrites and factories.

## [1.0.0] (2026-12-25)

First public release under the name SecMutPy. The distribution is renamed from
MutPy to SecMutPy and the Python package keeps the name `mutpy`. The tag
`evaluation-2026-12-24` marks the state of the code that the reported
evaluation used.

### Added: weighted score under CVSS base scores (2026-12-25)

- **`mutpy/operators/security/*.py`**: each of the thirteen first-order
  operators declares `cvss_base_score`, the base score of its catalog sheet,
  next to its severity band.
- **`mutpy/views.py`**: the metrics report adds
  `weighted_mutation_score_cvss_percent` to the summary and `cvss_base_score`
  to each per-operator row. `weighted_mutation_score_percent` keeps its
  meaning, the score under the integer band weights, so existing consumers
  read the same value as before.
- Recomputed from the recorded per-operator counts of the seven controlled
  subjects, the new figure is 72.91 % for the bank (22 of 31 mutants killed),
  against 74.18 % under the band weights.
- Tests: 359 pass with `pytest mutpy/test` (357 before).

### Changed: one pytest call for the baseline (2026-12-25)

- **`mutpy/test_runners/pytest_runner.py`**, **`base.py`**,
  **`pytest_subprocess_runner.py`** and **`mutpy/controller.py`**: both pytest
  runners run the original suite in one `pytest.main` call with all the test
  modules, instead of one call per module. pytest-django prefixed the test
  database name on each call, and on Plane (55 test modules) Postgres rejected
  the name past about twelve modules. The unittest runner still runs module by
  module, and the execution of mutants is unchanged.
- The time listed per test module is now the sum of its tests' setup, call and
  teardown. The total that sets the mutant timeout is the duration of the single
  call, so it no longer counts pytest startup once per module.
- A collection, usage or internal error of pytest in the baseline is reported
  as a failure of the original suite; before, the module counted as passed with
  no tests. Tests: `BaselineRunTest` in `mutpy/test/test_runners.py`.
- Docstrings of `mutpy/operators/security/` name the operators and the catalog
  directly, without LaTeX macros.

### Changed: MO-API3-03 declines update serializers (2026-12-24)

- **`mutpy/operators/security/raw_serializer.py`**: under `drf`, a serializer
  built from an instance and `data=` is a residual site. The handler validates
  and saves through it, and the raw record that the rewrite puts in its place
  has no `is_valid` or `save`, so the mutant failed on that call and exposed no
  field. On the corpus this declines 44 of 276 sites on Plane and 1 of 40 on
  LibrePhotos. The test of 2026-12-23 that recorded the old behavior is
  replaced.
  The same holds when the request data is the second positional argument,
  one more site on Plane.

- Tests only (2026-12-23): `mutpy/test/test_operators.py` records that MO-API8-01 yields no mutant on `DEBUG: bool = False`, and that MO-API3-03 under `drf` mutates a serializer built from an instance and `data=` but not one built from `data=` alone.

### Changed: MO-API1-01 declines role and header guards (2026-12-23)

- **`mutpy/operators/security/authorization.py`**: ownership tokens match
  whole words of an identifier or string instead of substrings. The names
  `owner_id` and `ownerId` match `owner`; `HTTP_AUTHORIZATION` and
  `is_authorized` no longer match `author`. Identifiers in capitals, such as `Role.OWNER`, are
  not read for tokens.
- A guard that relates the principal only to class names, constants, the
  bare name of a called function, or a bare name ending in a word of the new
  profile slot `permission_words` is declined, because it has no resource
  operand. Examples are `current_user.role != Role.ADMIN` and
  `current_user.can(permission)`. A permission call that also passes an
  object is mutated as before. Tests: `BrokenObjectLevelAuthorizationTest`
  in `mutpy/test/test_operators.py`.

### Changed: MO-API3-01 reads allowlists by profile (2026-12-23)

- **`mutpy/operators/security/profiles.py`**: new slot
  `allowlist_in_class_only`, set for `drf`. Under it a `fields` list outside
  a class body is a residual site: Django REST framework declares the
  allowlist in a class, and a local `fields` in a view holds search lookups
  or column names. The Flask profiles keep the local tuple, which is how the
  bank projects a row.
- **`mutpy/operators/security/property_exposure.py`**: an empty `fields`
  list is a residual site under every profile.
- Tests: `MatchedVersusAdmittedSiteTest`.

### Changed: MO-API3-01 declines Django form field lists (2026-12-23)

- **`mutpy/operators/security/property_exposure.py`**: two more residual
  sites. A `fields` list in a `Meta` that inherits from another `Meta`,
  which can bind `model` out of sight. A `fields` list in the body of a
  class whose base name ends in `Admin`, `Inline`, `Form` or `View`: Django
  builds a model form from it and raises `FieldError` for a name the model
  lacks. Found on WebODM, where both admitted sites were admin classes.
  Census on ten subjects: NetBox 17 to 2 admitted, Plane 28 to 27, WebODM
  2 to 0. Tests: `MatchedVersusAdmittedSiteTest`.

### Changed: MO-API3-01 declines model-bound allowlists (2026-12-23)

- **`mutpy/operators/security/property_exposure.py`**: a `fields` allowlist
  inside a nested `class Meta` that also binds `model` is now a residual
  site. Django REST Framework validates those names against the model, so
  appending a name the model lacks raised `ImproperlyConfigured` instead of
  exposing a field. Other allowlists are mutated as before. Tests:
  `MatchedVersusAdmittedSiteTest` in `mutpy/test/test_operators.py`.

### Changed: MO-API7-01 matches URL prefix guards (2026-12-23)

- **`mutpy/operators/security/ssrf.py`**: the selector also admits a guard
  that tests `x.startswith(...)`, negated or not, and rejects with a `raise`,
  an `abort` or a returned 4xx status. The name `x` must later be the URL of
  a `requests`, `httpx` or `urlopen` call in the same function, with no
  rebinding in between. The scheme selector is unchanged. Tests:
  `UrlSchemeValidationRemovalTest` and `MatchedVersusAdmittedSiteTest` in
  `mutpy/test/test_operators.py`.

### Changed: jwt_auth_required is an authentication gate (2026-12-23)

- **`mutpy/operators/security/extensibility_demo.py`**: the selector of
  `MO-API2-03` lists `jwt_auth_required`, the token check of OWASP crAPI. The
  `drf` profile does not list it, because `role_decorators` holds role checks
  and the decorator names no role. `MO-API2-03` runs only when requested with
  `--operator MO-API2-03`. Tests: `ExtensibilityDemoTest` in
  `mutpy/test/test_operators.py` and `RoleDecoratorProfileTest` in
  `mutpy/test/test_profiles.py`.

### Added: security oracle and distinguishing witnesses (2026-06-27)

- **`mutpy/operators/security/kill_oracle.py`**: the security oracle.
  `verdict` and `is_kill` classify a pair of `(status, body)` observations
  (original, mutant) as `Mode.CONFORMANT`, `OVER_GRANT`, `OVER_EXPOSE` or
  `DENY_WITH_EXPOSURE`. The controller does not call it.
- **`mutpy/operators/security/witnesses.py`**: `FOM_WITNESSES`, one witness
  per first-order operator; the nine in `RESPONSE_WITNESSES` kill in their
  expected mode. Tests: `SecKillOracleTest` and `SecWitnessTest` in
  `mutpy/test/test_operators.py` (XG4-01 case 2026-10-26, witness table
  aligned 2026-11-09).

### Added: observation recording in the subprocess runner (2026-10-20)

- **`mutpy/test_runners/pytest_subprocess_runner.py`**: with
  `MUTPY_OBS_DIR` set, the runner omits `-x` and exports
  `MUTPY_OBS_MUTANT` (`m01`, `m02`, ...) to each pytest child. Off by
  default; verdicts are unchanged. Test:
  `PytestSubprocessRecordingHookTest` in `mutpy/test/test_runners.py`.

### Added — duplicate screening (three stages)

- **`mutpy/views.py:DuplicateScreeningView`** — new view class that
  records three complementary fingerprints per mutant during a
  normal `mut.py` run:
  - **Stage A** — SHA-256 over `ast.unparse(mutant_ast)` (canonical
    Python source).
  - **Stage C** — SHA-256 over `marshal.dumps(compile(mutant_ast,
    '<mutant>', 'exec'))` (Trivial Compiler Equivalence on the
    bytecode). Catches mutants that share bytecode despite differing
    ASTs (compiler folding).
  - **Stage B** — test-suite verdict per mutant. With
    `--no-failfast` the verdict is the sorted tuple of every failing
    test (full pass/fail vector); otherwise it is the single
    first-killer test.

  Output mirrors
  `MetricsReportView`: `foo.md` → Markdown, `foo.json` → JSON, `foo`
  (no extension) → both.
- **`mutpy/commandline.py`** — two new flags:
  - `--duplicate-screening PATH` registers `DuplicateScreeningView`
    for the run.
  - `--no-failfast` switches off the runner's early-stop so Stage B
    receives the full pass/fail vector instead of just the first
    killer.
- **`mutpy/test_runners/base.py`** — `SerializableMutationTestResult`
  gains an `all_killers` field that carries the full set of failing
  test names. The controller forwards it to view notifications as a
  keyword argument; existing views (`TextView`, `MetricsReportView`,
  etc.) ignore it without changes thanks to their `**kwargs`
  signatures.
- **`mutpy/test_runners/unittest_runner.py`** — `UnittestTestSuite`
  and `UnittestMutationTestResult` now honor a per-runner `failfast`
  attribute (default `True`); the controller wires it from the CLI
  flag.
- **`example/security/reports/duplicate-screening.{md,json}`** —
  baseline output of the screening on the bundled demo app
  (17 mutants, 0 syntactic duplicates, 0 TCE duplicates, 1 Stage B
  cluster of size 17 reflecting **test-suite entanglement** —
  every test fails for every mutant because the demo tests share
  the same security pipeline).

## [0.7.0] — 2026-04-29 — Mutation testing metrics report

The first release of this fork. Bundles the Python 3.14 compatibility
work, the OWASP API Security operator catalog, and a new aggregate
metrics report that adds the Weighted Mutation Score (WMS) and the
OWASP Coverage Breadth (OCB).

### Added — metrics report

- **`mutpy/views.py:MetricsReportView`** — new view that emits a
  comprehensive Markdown + JSON report. Sections:
  - Run metadata (timestamp, targets, tests, duration).
  - Summary: total / killed / survived / incompetent / timeout,
    Mutation Score (MS), Weighted Mutation Score (WMS), OWASP Coverage
    Breadth (OCB).
  - Per-operator breakdown with severity, kill rate and mean execution
    time.
  - Per-module breakdown.
  - Per-OWASP-category breakdown (only populated when at least one
    `MO-API<N>-<SEQ>` operator is active).
  - Surviving-mutant list (file:line + operator + duration).
  - Test effectiveness ranking (which test killed how many mutants).
  - Cost metrics (mean / median / max per mutant).
- **`--report-metrics PATH`** — new CLI flag. Extension-based format
  detection: `.md` and `.json` pick a single format, any other path
  emits both `<path>.md` and `<path>.json`.
- **`--severity-weights YAML_FILE`** — optional override for the
  default severity-weight mapping used by WMS.
- **`severity` class attribute** added to every security operator.
  Defaults: `MO-API1-01` High, `MO-API2-01` Critical, `MO-API4-01`
  Medium, `MO-API5-01` High, `MO-API8-01` High.
- **`SEVERITY_WEIGHTS`** constant exported from
  `mutpy.operators.security` and re-exported from `mutpy.operators`.
  Defaults: `Critical=10, High=7, Medium=4, Low=1, None=0`.
- **`example/security/reports/banking-report.md` /
  `banking-report.json`** — reference outputs committed for the demo
  run, useful as a regression diff and as documentation of the report
  shape.

### Added — tests

- **`mutpy/test/test_views.py:MetricsReportViewTest`** — eight unit
  tests covering: empty run, single killed mutant, mixed outcomes
  (verifies WMS = 14/24 = 58.33 %), OCB across distinct categories,
  Markdown-only output, JSON-only output, surviving-mutant rendering,
  no-OWASP-operators short-circuiting WMS/OCB. Total project suite is
  now **186 tests, zero failures**.

### Verified

- End-to-end demo run with the new flag:
  ```bash
  PYTHONPATH=. mut.py \
      --security-operators \
      --target example.security.app \
      --unit-test example.security.tests.test_security \
      --report-metrics example/security/reports/banking-report
  ```
  produces the committed reference report (17 mutants, 17 killed,
  MS = 100 %, WMS = 100 %, OCB = 0.5).

---

## 2026-04-29 — OWASP API Security operator catalog

First slice of the security mutation operator catalog. Five operators land, opt-in via a new CLI
flag, alongside a Flask + SQLite mini-banking demo and an adversarial test
suite that exercises every operator end-to-end.

### Added — security operators

- **`mutpy/operators/security/`** — new package shipping five operators
  mapped to the OWASP API Security Top 10 (2023). Operator names follow
  the convention `MO-API<N>-<SEQ>`:
  - `MO-API1-01` `BrokenObjectLevelAuthorization` — drops an `If` whose
    body is exclusively an `abort(...)` call or a `raise` of an
    HTTP-error exception (`Forbidden`, `Unauthorized`, `PermissionDenied`,
    `NotFound`).
  - `MO-API2-01` `BrokenAuthentication` — drops a decorator whose final
    identifier matches a fixed set of authentication gates
    (`login_required`, `jwt_required`, `token_required`, `requires_auth`,
    `auth_required`, `authenticate`, `authentication_required`).
  - `MO-API4-01` `UnrestrictedResourceConsumption` — drops a decorator
    whose identifier contains `limit`, `throttle`, `rate_limit` or
    `ratelimit` (case-insensitive). Captures `@limiter.limit(...)`,
    `@rate_limit(...)`, `@throttle(...)`, `@RateLimiter(...)`.
  - `MO-API5-01` `BrokenFunctionLevelAuthorization` — drops a decorator
    that gates access on a role or permission (`requires_role`,
    `requires_permission`, `admin_required`, `staff_required`,
    `permission_required`, `roles_required`, `has_role`, `has_permission`
    and family).
  - `MO-API8-01` `SecurityMisconfiguration` — flips the boolean value of
    an `Assign` whose target identifies a security-relevant key, either
    as a subscript on a `config` attribute/name (`app.config['DEBUG']`)
    or as an `Attribute` (`settings.DEBUG`). The recognized key set
    covers Flask and Django defaults (`DEBUG`, `TESTING`,
    `SESSION_COOKIE_SECURE`, `SESSION_COOKIE_HTTPONLY`,
    `WTF_CSRF_ENABLED`, `CSRF_COOKIE_SECURE`, `SECURE_SSL_REDIRECT`,
    `SECURE_HSTS_INCLUDE_SUBDOMAINS`, …).
- **`mutpy/operators/security/base.py`** — `_DecoratorRemovalOperator`
  abstract helper that visits both `FunctionDef` and `AsyncFunctionDef`
  nodes and rebuilds them without the matching decorator while
  preserving locations.
- **`mutpy/operators/__init__.py`** — exports the new classes and a
  `security_operators` set.

### Added — CLI

- **`--security-operators` / `-s`** flag on `mut.py`. When set, the
  security operators are added to the run; passing it without
  `--operator` swaps the standard catalog out (so a security-only run is
  the default behavior of the flag) but it still composes with
  `--experimental-operators` and explicit `--operator`. The `-l`
  listing now prints a third section for the security catalog.

### Added — Flask + SQLite demo

- **`example/security/`** — dependency-light Flask service backed by
  SQLite, exercising every operator. ER model:

  ```
  User    (id PK, email UNIQUE, password_hash, role, is_active)
     |
     | 1..N
     v
  Account (id PK, user_id FK, account_number UNIQUE, balance, currency)
     |
     | 1..N
     v
  Transaction (id PK, account_id FK, kind, amount,
               counterparty_account_id FK NULL, created_at)
  ```

  Endpoints map to operators as:

  | Route                                            | Operators triggered                  |
  | ------------------------------------------------ | ------------------------------------ |
  | `GET /accounts/<id>`                             | `MO-API1-01`, `MO-API2-01`           |
  | `GET /accounts/<id>/transactions`                | `MO-API1-01`, `MO-API2-01`           |
  | `POST /accounts/<id>/transfer`                   | `MO-API1-01`, `MO-API2-01`, `MO-API4-01` |
  | `GET /admin/users`                               | `MO-API2-01`, `MO-API5-01`           |
  | `app.config['SESSION_COOKIE_SECURE'] = True`     | `MO-API8-01`                         |

  Auth, role and rate-limit decorators are hand-rolled in
  `example/security/auth.py` so the demo only depends on Flask itself —
  the AST shape is identical to what production frameworks emit, which
  is what the operators target.

### Added — tests

- **`mutpy/test/test_operators.py`** — 25 new unit tests, five test
  classes (`BrokenObjectLevelAuthorizationTest`,
  `BrokenAuthenticationTest`, `UnrestrictedResourceConsumptionTest`,
  `BrokenFunctionLevelAuthorizationTest`,
  `SecurityMisconfigurationTest`) following the existing
  `assert_mutation` style. Each operator has positive cases for every
  recognized shape and explicit `assert_no_mutation` cases for
  near-misses (unrelated `If` bodies, non-sensitive config keys,
  non-boolean values, etc.). The total suite is now **178 unit tests,
  zero failures** on CPython 3.14.4.
- **`example/security/tests/test_security.py`** — 17 integration
  tests split into a happy-path class and one adversarial class per
  operator. Without the adversarial classes the security mutants would
  survive — they are what turns the suite into a kill oracle.

### Verified

- Mutpy run on the demo with the new flag:
  ```bash
  PYTHONPATH=. mut.py \
      --security-operators \
      --target example.security.app \
      --unit-test example.security.tests.test_security
  ```
  produces **17 mutants, 17 killed (100% mutation score), 0 survived,
  0 incompetent**.

### Implementation notes

- All five operators ship `name()` overrides returning the
  catalog IDs (`MO-API1-01`, …). The CLI accepts these IDs directly
  (`--operator MO-API1-01`).
- Synthesized AST nodes (`Pass`, flipped `Assign`, cloned
  `FunctionDef`) are wrapped with `ast.copy_location(...)` so
  `compile()` accepts them on Python 3.12+, where `end_lineno >=
  lineno` is enforced.

---

## 2026-04-29 — Python 3.14 compatibility

### Changed — source

- **`mutpy/codegen.py`** — the `astmonkey`-based code generator was replaced
  with `ast.unparse` (standard library since Python 3.9). `astmonkey` breaks on
  `ast.Constant` and is no longer maintained. The public signature of
  `to_source` is preserved.
- **`mutpy/utils.py`**
  - `is_docstring` now matches `ast.Constant` with `value: str` (the `ast.Str`
    node was removed in 3.12). It also covers `AsyncFunctionDef`.
  - `InjectImporter` rewritten on the modern `MetaPathFinder` API
    (`find_spec` + `create_module` + `exec_module`); the legacy
    `find_module`/`load_module` pair was removed in 3.12.
  - The mutation runner is pinned to an explicit `fork` `multiprocessing`
    context. Python 3.14 changed the POSIX default to `forkserver`, which
    requires the worker to unpickle its target — that fails because the mutant
    module is constructed in memory.
  - `Thread.isAlive()` → `is_alive()` (renamed in 3.9).
  - `from _pyio import StringIO` → `from io import StringIO`.
  - Removed the `sys.version_info >= (3, 5)` branch for `ExtensionFileLoader` /
    `EXTENSION_SUFFIXES`; both are now imported directly from
    `importlib.machinery`.
- **`mutpy/test_runners/__init__.py`** — `importlib.find_loader` →
  `importlib.util.find_spec` (the former was removed in 3.12).
- **`mutpy/coverage.py`** — `generate_coverage_node` now sets `end_lineno` and
  `end_col_offset` on the synthesized node and all of its descendants. Since
  3.12, `compile()` validates `end_lineno >= lineno` and rejects the injected
  AST otherwise.
- **`mutpy/operators/misc.py`** — `ConstantReplacement` migrated from
  `mutate_Num`/`mutate_Str` to three `mutate_Constant_*` visitors that dispatch
  on `type(node.value)`. Booleans are excluded from numeric mutation to avoid
  turning `True` into `2`.
- **`mutpy/operators/loop.py`** — removed `starargs=None, kwargs=None` from the
  synthesized `ast.Call` in `ReverseIterationLoop`. Those fields were
  deprecated in 3.5, emit `DeprecationWarning` since 3.13, and are scheduled
  for removal in 3.15.
- **`mutpy/termcolor.py`** — the wrapper now passes `force_color=True` to the
  underlying `termcolor.colored`. `termcolor` 2.x suppresses ANSI escapes when
  stdout is not a TTY, which broke `test_decorate_with_color`.

### Changed — tests

Five cases in `mutpy/test/test_operators.py` compared against strings produced
by `astmonkey`'s redundant formatting. They were updated to match the
precedence-aware canonical output of `ast.unparse`:

- `ConstantReplacementTest.test_numbers_increment`: `(3 + 3) - 99` →
  `3 + 3 - 99`.
- `ArithmeticOperatorReplacementTest.test_add_to_sub_replacement`:
  `(x - y) + z` → `x - y + z`.
- `LogicalConnectorReplacementTest.test_and_to_or` / `test_or_to_and`: outer
  parentheses removed.
- `HidingVariableDeletionTest.test_delete_variable_if_one_hiding_in_three_targets`
  / `..._two_hiding_in_two_targets`: `(y, z) = (3, 4)` → `y, z = (3, 4)`.
- `SuperCallingInsertTest.test_change_position_from_first_to_last`: canonical
  call ordering `super().foo(x, *args, y=1, **kwargs)` (positional + starred
  before keywords).

### Changed — packaging

- **`requirements/production.txt`** — removed the `astmonkey>=0.2.2`
  dependency. Simplified the conditional `PyYAML` pin (the
  `python_version <= '3.3'` branch no longer applies).
- **`setup.py`** — `python_requires>=3.12`. Guard message updated. Classifiers
  set to `Programming Language :: Python :: 3.12`, `3.13`, `3.14`. Older
  releases are no longer supported because several fixes (e.g. `ast.Constant`
  exclusivity, `find_spec`-based importer, `end_lineno` validation) target
  AST/importlib changes that landed in 3.12.

### Added

- **`.github/workflows/ci.yml`** — GitHub Actions workflow running the unit
  test suite and a CLI smoke test against CPython 3.12, 3.13 and 3.14 on
  `ubuntu-latest`.

### Verified

- Full suite: `python -m unittest discover -s mutpy/test` → **153 tests, 0
  failures** on CPython 3.14.4.
- CLI smoke test:

  ```bash
  PYTHONPATH=. python bin/mut.py \
      --target example.simple \
      --unit-test example.test.simple_good_test
  ```

  runs end-to-end, generates 48 mutants, and reports kills.
