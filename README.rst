SecMutPy
========

|CI Status|

SecMutPy extends `MutPy <https://github.com/mutpy/mutpy>`_, a mutation testing
tool for Python, with security mutation operators derived from the OWASP API
Security Top 10 (2023), a security oracle and a metrics report. It also brings
MutPy up to date with CPython 3.12 through 3.14. ``Changelog.md`` lists the
changes against the 0.6.1 upstream release. The Python package keeps the
name ``mutpy``.

MutPy is a mutation testing tool for Python 3.12+ source code. MutPy
supports the standard ``unittest`` module, generates YAML/HTML reports and has
colorful output. It applies mutation at the AST level. You can boost your
mutation testing process with high order mutations (HOM) and code coverage
analysis.

Mutation testing
----------------

From article at Wikipedia:

    **Mutation testing** (or Mutation analysis or Program mutation)
    evaluates the quality of software tests. Mutation testing involves
    modifying a program's source code or byte code in small ways. A test
    suite that does not detect and reject the mutated code is considered
    defective. These so-called mutations, are based on well-defined
    mutation operators that either mimic typical programming errors
    (such as using the wrong operator or variable name) or force the
    creation of valuable tests (such as driving each expression to
    zero). The purpose is to help the tester develop effective tests or
    locate weaknesses in the test data used for the program or in
    sections of the code that are seldom or never accessed during
    execution.

Installation
------------

To install from source:

::

    $ git clone https://github.com/phd-thesis-cardel/SecMutPy.git
    $ cd SecMutPy/
    $ pip install .

Requirements: CPython 3.12 or newer. CI exercises the package on 3.12,
3.13 and 3.14. A separate CI job installs the package non-editable and applies
the OWASP API security catalog to a Flask demo target, so a release that shipped
without the security operators, or an operator that stopped matching, fails the
build. See ``docs/ci-quality.md``.

Example
-------

Main code (``calculator.py``) - we will mutate it:

.. code:: python

    def mul(x, y):
        return x * y

Test (``test_calculator.py``) - we will check its quality:

.. code:: python

    from unittest import TestCase
    from calculator import mul

    class CalculatorTest(TestCase):

        def test_mul(self):
            self.assertEqual(mul(2, 2), 4)

Now we can run MutPy in the same directory where we have our sources
files:

::

    $ mut.py --target calculator --unit-test test_calculator -m

This command will produce the following output:

::

    [*] Start mutation process:
       - targets: calculator
       - tests: test_calculator
    [*] All tests passed:
       - test_calculator [0.00031 s]
    [*] Start mutants generation and execution:
       - [#   1] AOR calculator.py:2  :
    --------------------------------------------------------------------------------
     1: def mul(x, y):
    ~2:     return x / y
    --------------------------------------------------------------------------------
    [0.02944 s] killed by test_mul (test_calculator.CalculatorTest)
       - [#   2] AOR calculator.py:2  :
    --------------------------------------------------------------------------------
     1: def mul(x, y):
    ~2:     return x // y
    --------------------------------------------------------------------------------
    [0.02073 s] killed by test_mul (test_calculator.CalculatorTest)
       - [#   3] AOR calculator.py:2  :
    --------------------------------------------------------------------------------
     1: def mul(x, y):
    ~2:     return x ** y
    --------------------------------------------------------------------------------
    [0.01152 s] survived
       - [#   4] SDL calculator.py:2  :
    --------------------------------------------------------------------------------
     1: def mul(x, y):
    ~2:     pass
    --------------------------------------------------------------------------------
    [0.01437 s] killed by test_mul (test_calculator.CalculatorTest)
    [*] Mutation score [0.21818 s]: 75.0%
       - all: 4
       - killed: 3 (75.0%)
       - survived: 1 (25.0%)
       - incompetent: 0 (0.0%)
       - timeout: 0 (0.0%)

First of all we run MutPy with few parameters. The most important are:

-  ``--target`` - after this flag we should pass module which we want to
   mutate.
-  ``--unit-test`` - this flag point to our unit tests module.

There are few phases in mutation process which we can see on printed by
MutPy output (marked by star ``[*]``):

-  main code and tests modules loading,
-  run tests with original (not mutated) code base,
-  code mutation (main mutation phase),
-  results summary.

There are 4 mutants generated in main mutation phase - 3 of them are
killed and only 1 mutant survived. We can see all stats at the end of
MutPy output. In this case MutPy didn't generate any incompetent (raised
``TypeError``) and timeout (generated infinite loop) mutants. Our
mutation score (killed to all mutants ratio) is 75%.

To increase mutation score (100% is our target) we need to improve our
tests. This is a mutant which survived:

.. code:: python

    def mul(x, y):
        return x ** y

This mutant survived because our test check if ``2 * 2 == 4``. Also
``2 ** 2 == 4``, so this data aren't good to specify multiplication
operation. We should change it, eg:

.. code:: python

    from unittest import TestCase
    from calculator import mul

    class CalculatorTest(TestCase):

        def test_mul(self):
            self.assertEqual(mul(2, 3), 6)

We can run MutPy again and now mutation score is equal 100%.

Command-line arguments
----------------------

List of all arguments with which you can run MutPy:

-  ``-t TARGET [TARGET ...]``, ``--target TARGET [TARGET ...]`` - target
   module or package to mutate,
-  ``-u UNIT_TEST [UNIT_TEST ...]``,
   ``--unit-test UNIT_TEST [UNIT_TEST ...]`` - test class, test method,
   module or package with unit tests,
-  ``--runner RUNNER`` - currently supported are: unittest (default), pytest (experimental)
-  ``-m``, ``--show-mutants`` - show mutants source code,
-  ``-r REPORT_FILE``, ``--report REPORT_FILE`` - generate YAML report,
-  ``--report-html DIR_NAME`` - generate HTML report,
-  ``-f TIMEOUT_FACTOR``. ``--timeout-factor TIMEOUT_FACTOR`` - max
   timeout factor (default 5),
-  ``-d``, ``--disable-stdout`` - try disable stdout during mutation
   (this option can damage your tests if you interact with
   ``sys.stdout``),
-  ``-e``. ``--experimental-operators`` - use experimental operators,
-  ``-o OPERATOR [OPERATOR ...]``,
   ``--operator OPERATOR [OPERATOR ...]`` - use only selected operators,
-  ``--disable-operator OPERATOR [OPERATOR ...]`` - disable selected
   operators,
-  ``-l``. ``--list-operators`` - list available operators,
-  ``-p DIR``. ``--path DIR`` - extend Python path,
-  ``--percentage PERCENTAGE`` - percentage of the generated mutants
   (mutation sampling),
-  ``--coverage`` - mutate only covered code,
-  ``-h``, ``--help`` - show this help message and exit,
-  ``-v``, ``--version`` - show program's version number and exit,
-  ``-q``, ``--quiet`` - quiet mode,
-  ``--debug`` - debug mode,
-  ``-c``. ``--colored-output`` - try print colored output,
-  ``--order ORDER`` - mutation order,
-  ``--hom-strategy HOM_STRATEGY`` - HOM strategy,
-  ``--list-hom-strategies`` - list available HOM strategies,
-  ``--mutation-number MUTATION_NUMBER`` - run only one mutation (debug
   purpose),
-  ``-s``, ``--security-operators`` - use the OWASP API Security Top 10
   mutation operators shipped with SecMutPy (see *Security mutation
   operators* below),
-  ``--report-metrics PATH`` - emit an aggregate report (Markdown +
   JSON) including per-operator, per-module and per-OWASP-category
   breakdowns, surviving-mutant list, test effectiveness, cost
   metrics, the standard Mutation Score, the **Weighted Mutation
   Score (WMS)** based on each operator's CVSS-aligned severity, and
   the **OWASP Coverage Breadth (OCB)**. ``.md`` or ``.json``
   extensions pick a single format; any other path emits both,
-  ``--severity-weights YAML_FILE`` - override the default severity
   weights used by WMS (defaults: ``Critical=10``, ``High=7``,
   ``Medium=4``, ``Low=1``, ``None=0``).

Mutation operators
------------------

List of MutPy mutation operators sorted by alphabetical order:

-  AOD - arithmetic operator deletion
-  AOR - arithmetic operator replacement
-  ASR - assignment operator replacement
-  BCR - break continue replacement
-  COD - conditional operator deletion
-  COI - conditional operator insertion
-  CRP - constant replacement
-  DDL - decorator deletion
-  EHD - exception handler deletion
-  EXS - exception swallowing
-  IHD - hiding variable deletion
-  IOD - overriding method deletion
-  IOP - overridden method calling position change
-  LCR - logical connector replacement
-  LOD - logical operator deletion
-  LOR - logical operator replacement
-  ROR - relational operator replacement
-  SCD - super calling deletion
-  SCI - super calling insert
-  SIR - slice index remove

Experimental mutation operators:

-  CDI - classmethod decorator insertion
-  OIL - one iteration loop
-  RIL - reverse iteration loop
-  SDI - staticmethod decorator insertion
-  SDL - statement deletion
-  SVD - self variable deletion
-  ZIL - zero iteration loop

Security mutation operators (OWASP API Security Top 10)
-------------------------------------------------------

SecMutPy ships a catalog of security mutation operators derived from the
OWASP API Security Top 10 (2023).

Identifiers follow the convention ``MO-API<N>-<SEQ>`` and are
opted in via ``--security-operators`` (or ``-s``):

First-order operators (13, covering all ten OWASP API categories;
``OCB = 1.0``). Each is named ``MO-API<N>-<SEQ>``, classified by its
*code construct*, and carries a CVSS-aligned ``severity``:

-  ``MO-API1-01`` — *Broken Object Level Authorization* (predicate/guard
   removal). Replaces an ``if`` ownership guard whose body is
   ``abort(401|403)``, ``raise Forbidden/Unauthorized`` or
   ``raise HTTPException(status_code=401|403)`` with ``pass``.
   Class ``BrokenObjectLevelAuthorization``; Critical.
-  ``MO-API2-01`` — *Broken Authentication* (API-call argument flip).
   Adds ``options={'verify_signature': False}`` to a ``jwt.decode(...)``
   call. Class ``JwtSignatureRemoval``; Critical.
-  ``MO-API2-02`` — *Broken Authentication* (API-call substitution).
   Replaces ``generate_password_hash(pw)`` (or ``make_password``,
   ``hashpw``, ``hash_password``) with the bare ``pw``. Class
   ``WeakPasswordHashing``; High.
-  ``MO-API3-01`` — *Broken Object Property Level Authorization*
   (serializer-allowlist expansion). Appends ``is_admin`` and
   ``password_hash`` to a ``fields = (...)`` allowlist. Class
   ``PrivilegedFieldExposure``; High.
-  ``MO-API3-03`` — *Broken Object Property Level Authorization*
   (serializer/projection rewrite). Rewrites a projection method call
   (``to_dto``, ``serialize``, …) to ``to_dict``. Class
   ``RawSerializer``; Medium.
-  ``MO-API4-01`` — *Unrestricted Resource Consumption* (numeric-constant
   scaling). Multiplies the first integer of a ``limiter.limit('100 per
   hour')`` string by ten. Class ``RateLimitWeakening``; High.
-  ``MO-API5-01`` — *Broken Function Level Authorization*
   (middleware/decorator deletion). Drops a role-check decorator
   (``admin_required``, ``role_required``, ``permission_required``, …).
   Class ``BrokenFunctionLevelAuthorization``; Critical.
-  ``MO-API6-01`` — *Unrestricted Access to Sensitive Business Flows*
   (middleware/decorator deletion). Drops a CAPTCHA/bot-detection
   decorator (``require_captcha_verification``, ``captcha_required``, …).
   Class ``BotDetectionRemoval``; High.
-  ``MO-API7-01`` — *Server-Side Request Forgery* (predicate/guard
   removal). Removes an ``if`` guard that validates a URL scheme and
   raises/aborts. Class ``UrlSchemeValidationRemoval``; Critical.
-  ``MO-API8-01`` — *Security Misconfiguration* (config-flag flip). Sets a
   falsy ``DEBUG`` flag (``app.config['DEBUG']``, ``DEBUG``, ``*.debug``)
   to ``True``. Class ``DebugModeEnable``; Medium.
-  ``MO-API8-02`` — *Security Misconfiguration* (config/header rewrite).
   Replaces an ``origins=[...]`` allowlist or an
   ``Access-Control-Allow-Origin`` header with ``'*'``. Class
   ``CorsWildcard``; High.
-  ``MO-API9-02`` — *Improper Inventory Management* (route-registration
   flip). Forces a development-only guard around a debug-route
   registration to ``if True:``. Class ``DebugEndpointExposure``;
   Critical.
-  ``MO-API10-01`` — *Unsafe Consumption of APIs* (API-call argument
   flip). Flips ``verify=True`` to ``verify=False`` on an outbound HTTP
   call. Class ``TlsVerificationRemoval``; High.

Higher-order cross-cutting operators (5), recorded as compositions of
the first-order operators on disjoint sites
(``mutpy/operators/security/hom.py``):

-  ``XG1-01`` (G1) = ``MO-API1-01`` + ``MO-API3-01`` + ``MO-API5-01``.
-  ``XG1-02`` (G1) = ``MO-API1-01`` + ``MO-API3-03``.
-  ``XG2-01`` (G2) = ``MO-API4-01`` + ``MO-API6-01``.
-  ``XG3-01`` (G3) = ``MO-API7-01`` + ``MO-API10-01``.
-  ``XG4-01`` (G4) = ``MO-API8-01`` + ``MO-API8-02`` + ``MO-API9-02``.

Selector profiles
~~~~~~~~~~~~~~~~~

The selectors of ``MO-API1-01`` and ``MO-API5-01`` recognize a closed set of
framework idioms: role decorator names, expressions that denote the
authenticated principal, ownership tokens, words that name a role or a
permission, and the statements that deny access. A selector profile fixes those lists for one framework. The
operators are the same under every profile; only the idioms they match
change. The profiles live in ``mutpy/operators/security/profiles.py``:

-  ``flask`` (default): the lists the catalog was evaluated with.
-  ``fab``: ``flask`` plus the Flask-AppBuilder decorator ``@protect()``.
-  ``drf``: ``flask`` plus ``permission_classes`` as a role decorator, and
   ``return Response(..., status=X)`` as a denial when ``X`` is 401 or 403,
   or 404 when the predicate of the guard names an ownership relation;
   ``raise NotFound`` and ``raise Http404`` count under the same predicate.
   ``MO-API3-03`` also matches ``XSerializer(r)`` and ``XSerializer(r,
   many=True)``, and replaces the call with every concrete column of ``r``.
-  ``fastapi``: ``flask`` plus the callables that check a role when FastAPI
   injects them with ``Depends()``, such as ``RolesBasedAuthChecker`` and
   ``get_current_active_superuser``. ``MO-API5-01`` then deletes the
   parameter that injects the check, or its element in the
   ``dependencies`` list of the route.
-  ``flask-ext``: ``flask`` plus ``return forbidden(...)`` and
   ``return unauthorized(...)`` as denials, the helpers of
   ``miguelgrinberg/flasky``. ``MO-API3-03`` also matches ``r.to_json()``
   and replaces the call with the table columns of ``r`` read through
   ``getattr``, which reloads what a ``commit()`` expired, or with the public
   attributes in ``vars(r)`` when ``r`` has no ``__table__``, because those
   models define no ``to_dict``.

Select one with ``--selector-profile NAME``. Without the option the engine
runs under ``flask`` and reproduces the catalog verdicts.

Demo: mini-banking REST API
~~~~~~~~~~~~~~~~~~~~~~~~~~~

A small Flask + SQLite service ships under ``example/security/`` so the
catalog can be exercised end-to-end. The data model is::

    User    (id PK, email UNIQUE, password_hash, role, is_active)
       │ 1
       │ N
    Account (id PK, user_id FK, account_number UNIQUE, balance, currency)
       │ 1
       │ N
    Transaction (id PK, account_id FK, kind, amount,
                 counterparty_account_id FK NULL, created_at)

Each route exercises at least one operator:

================================================  ===================================
Route                                             Operators it triggers
================================================  ===================================
``GET /accounts/<id>``                            ``MO-API1-01``, ``MO-API2-01``
``GET /accounts/<id>/transactions``               ``MO-API1-01``, ``MO-API2-01``
``POST /accounts/<id>/transfer``                  ``MO-API1-01``, ``MO-API2-01``,
                                                  ``MO-API4-01``
``GET /admin/users``                              ``MO-API2-01``, ``MO-API5-01``
``app.config['SESSION_COOKIE_SECURE'] = True``    ``MO-API8-01``
================================================  ===================================

The accompanying tests in ``example/security/tests/test_security.py``
include an explicit *adversarial* section (cross-user reads, missing
tokens, missing roles, rate-limit overruns, configuration assertions),
without which security mutants would survive. Run the catalog
end-to-end with::

    $ pip install flask
    $ PYTHONPATH=. mut.py \
          --security-operators \
          --target example.security.app \
          --unit-test example.security.tests.test_security \
          --report-metrics example/security/reports/banking-report

The ``example/security/`` service predates the full catalog and
exercises a subset of the operators; re-run the command above to
regenerate its metrics report. The full first-order catalog now spans
all ten OWASP API categories (``OCB = 1.0``).

Severity-weighted scores (WMS)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Each security operator declares a CVSS-aligned ``severity`` class
attribute. The default mapping is:

Each operator's severity is listed with its description above:
Critical for ``MO-API1-01``, ``MO-API2-01``, ``MO-API5-01``,
``MO-API7-01`` and ``MO-API9-02``; High for ``MO-API2-02``,
``MO-API3-01``, ``MO-API4-01``, ``MO-API6-01``, ``MO-API8-02`` and
``MO-API10-01``; Medium for ``MO-API3-03`` and ``MO-API8-01``.

Buckets weight as ``Critical=10``, ``High=7``, ``Medium=4``, ``Low=1``,
``None=0``. Override at the command line with::

    --severity-weights weights.yaml

where ``weights.yaml`` contains a mapping such as::

    Critical: 9.5
    High:     7.5
    Medium:   5.0
    Low:      2.0
    None:     0

Security oracle and recorded observations
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``mutpy/operators/security/kill_oracle.py`` is the security oracle. It
decides whether a mutant is a security kill from a pair of HTTP
observations of the same request: the ``(status, body)`` the original
program returned and the one the mutant returned. ``observe`` maps each
response to a decision (any 2xx is ``GRANT``; every other status and no
response are ``DENY``) and to the set of privileged field names in the
body (``DEFAULT_PRIVILEGED_FIELDS`` unless a ``privileged_fields`` set is
passed). ``verdict`` returns a ``Mode``: ``CONFORMANT`` when the mutant is
at most as permissive as the original, ``OVER_GRANT`` when a deny becomes
a grant, ``OVER_EXPOSE`` when a grant serves more privileged fields, and
``DENY_WITH_EXPOSURE`` when a deny leaks one. ``is_kill`` is true for any
mode other than ``CONFORMANT``.

``mutpy/operators/security/witnesses.py`` lists ``FOM_WITNESSES``, one
distinguishing witness per first-order operator: the attack request,
the two observations and the expected mode, derived from the OWASP
threat descriptions rather than from the mutation rules. The nine in
``RESPONSE_WITNESSES`` are decided from ``(status, body)``; the other
four are tagged ``TIMED``, ``HEADER``, ``UNIT`` or ``OUTBOUND``.

With ``--runner pytest-subprocess`` and the environment variable
``MUTPY_OBS_DIR`` set, the runner drops ``-x`` so every test runs on each
mutant, and exports ``MUTPY_OBS_MUTANT`` (``m01``, ``m02``, ...) to the
pytest child in execution order. Writing the observations under
``MUTPY_OBS_DIR`` is the job of a pytest plugin or ``conftest.py`` in the
project under test; the engine does not include one.

The controller does not call the oracle. The killed and survived counts
of a run come from the test suite, and the oracle is applied afterwards,
as a separate step, to the recorded observations.

Testing a Flask or Django project
---------------------------------

The recipes below assume you have already installed MutPy
(``pip install mutpy-0.7.0-py3-none-any.whl`` or ``pip install .`` from
a clone) and are run from the **root of your project**, so that the
``--target`` and ``--unit-test`` arguments resolve as importable module
paths.

Common requirements for any framework
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Mutpy kills a mutant when at least one test of the suite fails on it.
For the security operators to do useful work, the suite must
**actively probe the security expectations**: forbidden requests have
to assert ``403``, missing tokens have to assert ``401``, exceeded
rate limits have to assert ``429``, and configuration flags have to be
asserted in plain Python. A "happy path" suite alone will let security
mutants survive — that is the signal you wanted, not a bug.

Before mutating, make sure ``python -m unittest discover`` or
``pytest`` runs the suite to completion against the **un-mutated**
code. Mutpy aborts with ``Tests fail at original`` if the baseline
already has failures.

Flask: minimal walkthrough
~~~~~~~~~~~~~~~~~~~~~~~~~~

Assume a tree such as::

    myapp/
        __init__.py
        app.py            # create_app()
        views.py          # @login_required, @requires_role, @rate_limit decorators
        models.py
        config.py
    tests/
        __init__.py
        test_views.py     # happy + adversarial cases (401/403/429/...)

Run the security catalog against the views module::

    $ pip install flask
    $ PYTHONPATH=. mut.py \
          --security-operators \
          --target myapp.views \
          --unit-test tests.test_views \
          --report-metrics reports/myapp

Mutate multiple targets by passing several module paths to
``--target``::

    $ PYTHONPATH=. mut.py \
          --security-operators \
          --target myapp.views myapp.config \
          --unit-test tests.test_views tests.test_config \
          --report-metrics reports/myapp

If your tests already use pytest, switch the runner with
``--runner pytest``::

    $ pip install pytest
    $ PYTHONPATH=. mut.py \
          --runner pytest \
          --security-operators \
          --target myapp.views \
          --unit-test tests/test_views.py \
          --report-metrics reports/myapp

Reading the result: open ``reports/myapp.md`` for the full breakdown
or ``reports/myapp.json`` for programmatic consumption (pandas,
notebooks, dashboards). Every entry under "Surviving mutants" is an
actionable test gap — write a test that asserts the response that
would have been returned by the *original* (non-mutated) code, and
re-run.

Tip — sample of what to assert in adversarial tests:

.. code-block:: python

    def test_cross_user_account_is_forbidden(client, alice_token, bob_account_id):
        resp = client.get(
            f'/accounts/{bob_account_id}',
            headers={'Authorization': f'Bearer {alice_token}'},
        )
        assert resp.status_code == 403   # MO-API1-01 (BOLA) kill condition

    def test_account_requires_token(client, account_id):
        resp = client.get(f'/accounts/{account_id}')
        assert resp.status_code == 401   # MO-API2-01 kill condition

    def test_transfer_is_rate_limited(client, alice_token, account_id):
        for _ in range(3):
            client.post(
                f'/accounts/{account_id}/transfer',
                headers={'Authorization': f'Bearer {alice_token}'},
                json={'amount': 1, 'to_account_id': 2},
            )
        resp = client.post(
            f'/accounts/{account_id}/transfer',
            headers={'Authorization': f'Bearer {alice_token}'},
            json={'amount': 1, 'to_account_id': 2},
        )
        assert resp.status_code == 429   # MO-API4-01 kill condition

Django: minimal walkthrough
~~~~~~~~~~~~~~~~~~~~~~~~~~~

Django adds two wrinkles: a ``DJANGO_SETTINGS_MODULE`` environment
variable must be set before any view code is imported, and tests
typically need a database. The recommended runner is
**pytest-django**, which handles both transparently.

Assume a tree such as::

    mysite/
        manage.py
        mysite/
            __init__.py
            settings.py
            urls.py
        accounts/
            __init__.py
            views.py          # @login_required, permission_required(...)
            serializers.py
            models.py
        tests/
            __init__.py
            conftest.py
            test_views.py

Install dependencies and configure pytest-django (``pytest.ini``
inside ``mysite/``)::

    $ pip install django pytest pytest-django

.. code-block:: ini

    # mysite/pytest.ini
    [pytest]
    DJANGO_SETTINGS_MODULE = mysite.settings
    python_files = test_*.py

Run mutpy against the view module, using the pytest runner so
pytest-django takes over the bootstrap::

    $ cd mysite/
    $ PYTHONPATH=. mut.py \
          --runner pytest \
          --security-operators \
          --target accounts.views \
          --unit-test accounts/tests/test_views.py \
          --report-metrics reports/accounts

If the project still uses Django's built-in test runner, the easiest
adapter is to wrap the suite as plain unittest classes that subclass
``django.test.TestCase`` (which already manages the DB transaction)
and use the unittest runner. The settings module is loaded the moment
``django.setup()`` is called, so add a small bootstrap to
``tests/__init__.py`` of the test package::

    # accounts/tests/__init__.py
    import os
    import django
    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'mysite.settings')
    django.setup()

Then::

    $ cd mysite/
    $ PYTHONPATH=. mut.py \
          --security-operators \
          --target accounts.views \
          --unit-test accounts.tests.test_views \
          --report-metrics reports/accounts

A test asserting object-level authorization in DRF looks like:

.. code-block:: python

    from rest_framework.test import APITestCase

    class AccountAccessTest(APITestCase):
        def test_other_user_cannot_read_account(self):
            self.client.force_authenticate(self.alice)
            response = self.client.get(f'/accounts/{self.bob_account.id}/')
            self.assertEqual(response.status_code, 403)   # MO-API1-01

Common pitfalls
~~~~~~~~~~~~~~~

- **In-memory state across mutants.** Mutpy spawns a process per
  mutant. If your decorators or app object cache state at import time
  (rate-limit buckets, in-memory token stores), reset that state in
  ``setUp``/fixtures so a leaked counter from one test does not mask a
  killed mutant in the next.
- **Migrations on every mutant.** Django re-runs migrations per test
  process. For large projects use SQLite in-memory
  (``DATABASES['default']['NAME'] = ':memory:'``) or pytest-django's
  ``--reuse-db`` to keep mutpy fast.
- **Coverage flag.** Pass ``--coverage`` so mutpy only mutates
  statements your tests actually execute. The total mutant count drops
  sharply on large codebases and the kill rate becomes a meaningful
  signal instead of a noisy one.
- **List active operators first.** Run ``mut.py -l`` to see the
  available IDs, and combine ``--security-operators`` with
  ``--operator MO-APIx-yy`` to focus on a specific category while
  iterating on tests.
- **Don't mutate framework code.** Restrict ``--target`` to your own
  application packages — mutating ``flask``, ``django``,
  ``rest_framework`` etc. produces noise without information.

A repeatable, end-to-end command for a CI job::

    $ pip install -e .
    $ pip install flask                           # or django + drivers
    $ PYTHONPATH=. mut.py \
          --security-operators \
          --target myapp.views myapp.config \
          --unit-test tests \
          --coverage \
          --report-metrics build/mutation/report \
          --quiet
    $ cat build/mutation/report.md

Documentation
-------------

Detailed documentation lives in the `docs/ <docs/>`_ folder:

- `docs/README.md <docs/README.md>`_ — documentation index.
- `docs/architecture.md <docs/architecture.md>`_ — the AST-visitor operator
  model, the security operator registry, severity weights, and the higher-order
  mechanism.
- `docs/operators.md <docs/operators.md>`_ — the 13 first-order operators in
  full (precondition, mutation rule, resign conditions, severity).
- `docs/higher-order-operators.md <docs/higher-order-operators.md>`_ — the 5
  higher-order cross-cutting operators and their compositions.
- `docs/usage.md <docs/usage.md>`_ — installing, running a security campaign,
  the bundled demo, severity weights, higher-order mode.
- `docs/ci-quality.md <docs/ci-quality.md>`_ — the CI/quality workflows and the
  SonarQube and Codacy HTML dashboard reports.
- `docs/testing-contributing.md <docs/testing-contributing.md>`_ — test
  discipline and the protocol for adding a new operator.

See also `Changelog.md <Changelog.md>`_.

References
----------

The security operator catalog is grounded in the following peer-reviewed work
(full discussion and per-operator mapping in
`docs/literature-support.md <docs/literature-support.md>`_):

- Loise, T., Devroey, X., Perrouin, G., Papadakis, M., & Le Traon, Y. (2017).
  Towards security-aware mutation testing. *ICSTW*.
  https://doi.org/10.1109/icstw.2017.24
- Papadakis, M., Kintis, M., Zhang, J., Jia, Y., Le Traon, Y., & Harman, M.
  (2019). Mutation testing advances: An analysis and survey. *Advances in
  Computers, 112*, 275–378. https://doi.org/10.1016/bs.adcom.2018.03.015
- Jia, Y., & Harman, M. (2009). Higher order mutation testing. *Information and
  Software Technology*, 51(10), 1379–1393.
  https://doi.org/10.1016/j.infsof.2009.04.016
- Harman, M., Jia, Y., & Langdon, W. B. (2011). Strong higher order
  mutation-based test data generation. *ESEC/FSE*.
  https://doi.org/10.1145/2025113.2025144
- Kintis, M., Papadakis, M., & Malevris, N. (2014). Employing second-order
  mutation for isolating first-order equivalent mutants. *STVR*, 25(5–7),
  508–535. https://doi.org/10.1002/stvr.1529
- Mirshokraie, S., Mesbah, A., & Pattabiraman, K. (2015). Guided mutation
  testing for JavaScript web applications. *IEEE TSE*, 41(5), 429–444.
  https://doi.org/10.1109/tse.2014.2371458
- Alimadadi, S., & Gharachorlu, G. (2026). Hybrid fault-driven mutation testing
  for Python. *arXiv*. https://doi.org/10.48550/arxiv.2601.19088
- Salva, S., & Sue, J. (2024). Security testing of RESTful APIs with test case
  mutation. *arXiv*. https://doi.org/10.48550/arxiv.2403.03701
- Atlidakis, V., Godefroid, P., & Polishchuk, M. (2019). RESTler: Stateful REST
  API fuzzing. *ICSE*, 748–758. https://doi.org/10.1109/icse.2019.00083
- Kim, M., Xin, Q., Sinha, S., & Orso, A. (2022). Automated test generation for
  REST APIs: No time to rest yet. *arXiv*.
  https://doi.org/10.48550/arxiv.2204.08348
- Şahin, Ö., Zhang, M., & Arcuri, A. (2026). Enhancing REST API fuzzing with
  access policy violation checks and injection attacks. *arXiv*.
  https://doi.org/10.48550/arxiv.2604.00702
- Santos Filho, A., Rodríguez, R. J., & Feitosa, E. (2025). Automated broken
  object-level authorization attack detection in REST APIs through OpenAPI to
  colored Petri nets transformation. *Int. J. Inf. Secur.*, 24(2).
  https://doi.org/10.1007/s10207-024-00970-5
- Jabiyev, B., Mirzaei, O., & Kharraz, A. (2021). Preventing server-side request
  forgery attacks. *ACM SAC*, 1626–1635.
  https://doi.org/10.1145/3412841.3442036
- Tudela, F. M., Bermejo Higuera, J. R., Bermejo Higuera, J., et al. (2020). On
  combining static, dynamic and interactive analysis security testing tools to
  improve OWASP Top Ten security vulnerability detection in web applications.
  *Applied Sciences*, 10(24), 9119. https://doi.org/10.3390/app10249119

Supported Test Runners
----------------------

Currently the following test runners are supported by MutPy:

- `unittest <https://docs.python.org/3/library/unittest.html>`_
- `pytest <https://docs.pytest.org/en/latest/>`_

License
-------

Licensed under the Apache License, Version 2.0. The full licence text is in
the ``LICENSE`` file and the attribution notices, for both the upstream
project and SecMutPy, are in ``NOTICE``.

MutPy was developed as part of engineer's and master’s thesis at
Institute of Computer Science, Faculty of Electronics and Information
Technology, Warsaw University of Technology.

.. |CI Status| image:: https://github.com/phd-thesis-cardel/SecMutPy/actions/workflows/ci.yml/badge.svg
   :target: https://github.com/phd-thesis-cardel/SecMutPy/actions/workflows/ci.yml
