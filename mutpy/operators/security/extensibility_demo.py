"""Extensibility demonstration for the meta-operator layer.

The meta-operator layer, which derives each operator from a code construct and a
selector, carries a *falsifiable durability* claim: a security control absent
from the catalog's 13 first-order operators is covered iff weakening it
instantiates one of the six code constructs and the control is expressible as a
selector. The complementary test is to instantiate such a selector and confirm
that the result is a valid operator requiring **no new transformation code** in
the mutation engine.

This module carries out that test on the ``MM-DECORATOR`` construct. The control
chosen is the **route-level authentication gate** (``@authed_only``,
``@login_required``, ...). It is absent from the 13 operators by design:
``MO-API5-01`` (BFLA) is scoped to *authorization* role decorators, not to
*authentication* gates, and the exhaustive CTFd campaign recorded that
``CTFd.api.v1.tokens`` -- gated by ``@authed_only`` -- yielded zero mutants under
the catalog. Removing the authentication gate exposes an endpoint that should
require a session, which is OWASP API2:2023 (Broken Authentication) at the route
layer.

The operator below is produced by :func:`decorator_removal_operator` from a
selector value only; there is no operator class authored here and no AST-rewrite
code. It is **not** a member of :data:`security_operators` -- the catalog stays
frozen at 13 first-order operators (the 2026-05-05 triage). It is exposed only
through the operator name map so the demonstration can be run with
``--operator MO-API2-03``.
"""

from mutpy.operators.security.base import decorator_removal_operator

# The selector sigma_new: decorator names that denote a route-level
# authentication gate. CTFd uses ``authed_only``; the rest are the common
# Flask / Flask-Login / DRF-style synonyms so the demonstration generalizes
# beyond the one subject. ``jwt_auth_required`` is the gate of OWASP crAPI.
_AUTH_GATE_SELECTOR = frozenset({
    'authed_only', 'login_required', 'requires_authentication',
    'auth_required', 'require_login', 'authenticated_only',
    'jwt_required', 'token_required', 'jwt_auth_required',
})

# MM-DECORATOR(authentication-gate) -- instantiated as data, no new class body,
# no new transformation code. Severity High: an endpoint that silently drops its
# authentication requirement is a Broken Authentication exposure.
MissingAuthenticationGate = decorator_removal_operator(
    'MO-API2-03', _AUTH_GATE_SELECTOR, severity='High',
)

# Runnable via ``--operator MO-API2-03``; deliberately separate from the frozen
# 13-operator catalog (``security_operators``).
extensibility_demo_operators = {MissingAuthenticationGate}
