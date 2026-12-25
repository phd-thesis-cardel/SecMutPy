"""Authorization operators: BOLA (MO-API1-01) and BFLA (MO-API5-01).

Each operator's specification is in the catalog reference sheets.
"""

import ast
import re

from mutpy.operators.base import (
    MutationOperator, MutationResign, ResidualSiteResign,
)
from mutpy.operators.security import profiles
from mutpy.operators.security.base import _DecoratorRemovalOperator

# The closed lists the selectors read (abort codes, denial exceptions,
# denial status prefixes, principal expressions, ownership tokens, role
# decorators) live in the selector profiles and are read from the active
# profile at match time. The default profile, ``flask``, holds the lists the
# catalog was evaluated with. The ownership selector requires the guard to
# mention a principal expression, or to name an ownership relation outright;
# a guard that does neither is not an object-level authorization check.


def _principal_roots(principal_exprs):
    return frozenset(expr.split('.')[0] for expr in principal_exprs)


def _status_denies(code, profile):
    """True if the status node ``code`` carries a denial under ``profile``."""
    if isinstance(code, ast.Constant):
        return isinstance(code.value, int) and code.value in profile['abort_codes']
    if isinstance(code, ast.Attribute):
        return code.attr.startswith(profile['deny_status_prefixes'])
    if isinstance(code, ast.Name):
        return code.id.startswith(profile['deny_status_prefixes'])
    return False


def _status_is_not_found(code):
    """True if the status node ``code`` is 404, as a constant or a name."""
    if isinstance(code, ast.Constant):
        return code.value == 404
    if isinstance(code, ast.Attribute):
        return code.attr.startswith('HTTP_404')
    if isinstance(code, ast.Name):
        return code.id.startswith('HTTP_404')
    return False


def _http_exception_denies(exc):
    """True if ``exc`` constructs an ``HTTPException`` with status 401 or 403.

    FastAPI and Starlette export the same class, so the name decides, bare
    or dotted. The status is the ``status_code`` keyword or, failing that,
    the first positional argument; it counts when it is an integer constant
    in the ``abort_codes`` of the active profile or a ``status`` constant
    whose name starts with one of its ``deny_status_prefixes`` (``HTTP_401``
    or ``HTTP_403`` in every shipped profile). Any other code, or no
    recognizable code, is not a denial: the same class carries 404 and 422.
    """
    if not isinstance(exc, ast.Call):
        return False
    func = exc.func
    name = func.id if isinstance(func, ast.Name) else (
        func.attr if isinstance(func, ast.Attribute) else None)
    if name != 'HTTPException':
        return False
    code = next((kw.value for kw in exc.keywords if kw.arg == 'status_code'),
                exc.args[0] if exc.args else None)
    return _status_denies(code, profiles.current())


def _hides_as_denial(stmt, test):
    """Whether a 404 ``return`` under an ownership predicate is a denial.

    Reached only under a profile with ``return_denial`` set, for a guard
    whose body returns a response with status 404 (``404`` or a name that
    starts with ``HTTP_404``). The open question: when the predicate names
    an ownership relation (``_names_an_ownership_relation(test)``), does
    answering 404 count as denial by concealment for MO-API1-01,
    so that removing the guard exposes another caller's object? Or is a 404
    a lookup failure that the operator must leave alone, as it does for
    ``abort(404)``? Decided 2026-09-26: it is a denial when the predicate
    names an ownership relation, because the guard's purpose is read from
    its predicate and not from the status code, and OWASP recommends the
    404 for exactly this check. A 404 under any other predicate stays a
    lookup failure.
    """
    return _names_an_ownership_relation(test)


def _returns_denial(stmt, test, profile):
    """True if ``stmt`` is ``return <call>(..., status=X)`` that denies.

    The callee does not matter (``Response``, ``JsonResponse`` or any other
    name); the ``status`` keyword decides. A 404 status is handed to
    ``_hides_as_denial``.
    """
    if not (isinstance(stmt, ast.Return) and isinstance(stmt.value, ast.Call)):
        return False
    code = next((kw.value for kw in stmt.value.keywords if kw.arg == 'status'),
                None)
    if code is None:
        return False
    if _status_denies(code, profile):
        return True
    if _status_is_not_found(code):
        return _hides_as_denial(stmt, test)
    return False


def _returns_deny_helper(stmt, profile):
    """True if ``stmt`` is ``return <helper>(...)`` with a denial helper.

    The helper is named by the final identifier of the callee, bare or
    dotted, and must be in ``deny_helpers`` of ``profile``. The slot is
    empty in every profile but ``flask-ext``, where it holds ``forbidden``
    and ``unauthorized``.
    """
    if not (profile['deny_helpers'] and isinstance(stmt, ast.Return)
            and isinstance(stmt.value, ast.Call)):
        return False
    func = stmt.value.func
    name = func.id if isinstance(func, ast.Name) else (
        func.attr if isinstance(func, ast.Attribute) else None)
    return name in profile['deny_helpers']


def _is_denial(stmt, test=None):
    """True if ``stmt`` denies access.

    Three forms: ``abort(401|403)``; ``raise`` of a named denial exception
    (``deny_exceptions`` of the active profile); and the FastAPI idiom
    ``raise HTTPException(...)`` with status 401 or 403 as read by
    ``_http_exception_denies``. A profile with ``return_denial`` set adds a
    fourth, the Django REST idiom ``return Response(..., status=X)``, read
    by ``_returns_denial``; ``test`` is the guard predicate it passes on.
    A ``raise`` of a name in ``conceal_exceptions`` (``NotFound`` or
    ``Http404`` under ``drf``) is the exception form of the 404 ``return``
    and denies only when ``_hides_as_denial`` says so. A ``return`` of a
    call to a helper in ``deny_helpers`` (``return forbidden(...)`` under
    ``flask-ext``) denies as well, read by ``_returns_deny_helper``.
    """
    profile = profiles.current()
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
        func = stmt.value.func
        name = func.id if isinstance(func, ast.Name) else (
            func.attr if isinstance(func, ast.Attribute) else None)
        if name == 'abort' and stmt.value.args:
            arg = stmt.value.args[0]
            if isinstance(arg, ast.Constant) and arg.value in profile['abort_codes']:
                return True
    if isinstance(stmt, ast.Raise) and stmt.exc is not None:
        target = stmt.exc.func if isinstance(stmt.exc, ast.Call) else stmt.exc
        name = target.id if isinstance(target, ast.Name) else (
            target.attr if isinstance(target, ast.Attribute) else None)
        if name in profile['deny_exceptions']:
            return True
        if name in profile['conceal_exceptions']:
            return test is not None and _hides_as_denial(stmt, test)
        if _http_exception_denies(stmt.exc):
            return True
    if profile['return_denial'] and _returns_denial(stmt, test, profile):
        return True
    if _returns_deny_helper(stmt, profile):
        return True
    return False


def _dotted(node):
    """Dotted source form of a Name/Attribute chain, or ``None``."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    parts.append(node.id)
    return '.'.join(reversed(parts))


_WORD = re.compile(r'[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+')


def _words(text):
    """Lowercase words of an identifier or a string.

    Underscores, any other non-alphanumeric character and camelCase
    boundaries separate words: ``owner_id`` and ``ownerId`` both give
    ``['owner', 'id']``.
    """
    return [word.lower() for word in _WORD.findall(text)]


def _contains_words(words, token):
    """True if the words of ``token`` appear in ``words``, adjacent and in order."""
    wanted = _words(token)
    return any(words[i:i + len(wanted)] == wanted
               for i in range(len(words) - len(wanted) + 1))


def _is_constant_name(identifier):
    """True if PEP 8 reads ``identifier`` as a class or a constant."""
    return identifier.lstrip('_')[:1].isupper()


def _names_an_ownership_relation(test):
    """True if the predicate names an ownership relation explicitly.

    The tokens are the ``ownership_tokens`` of the active profile, compared
    word by word: ``author`` matches ``post.author`` and ``author_id``, and
    does not match ``is_authorized`` or ``HTTP_AUTHORIZATION``. An identifier
    in capitals (``Role.OWNER``) names a constant and is not read.
    """
    tokens = profiles.current()['ownership_tokens']
    for sub in ast.walk(test):
        text = None
        if isinstance(sub, ast.Name):
            text = sub.id
        elif isinstance(sub, ast.Attribute):
            text = sub.attr
        if text is not None and text.isupper():
            continue
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            text = sub.value
        if text:
            words = _words(text)
            if any(_contains_words(words, token) for token in tokens):
                return True
    return False


def _names_that_are_not_resources(test):
    """Identities of the ``Name`` nodes of ``test`` that denote no resource.

    Three positions qualify. The bare callee of a call (``has_role`` in
    ``has_role(current_user, 'admin')``) names a check; the receiver of a
    method call does not qualify, because in ``doc.visible_to(current_user)``
    it is the resource. A dotted chain with a class or constant name in it
    (``Role.ADMIN``, ``UserRole.CHEF.value``, ``ALLOWED_ROLES``) names a fixed
    value. A name used whole whose last word is in ``permission_words`` of the
    active profile (``permission``, ``required_role``) names what the
    principal must hold; ``role.org_id`` reads a field of an object and does
    not qualify.
    """
    permission_words = profiles.current()['permission_words']
    excluded = set()
    receivers = set()
    for sub in ast.walk(test):
        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name):
            excluded.add(id(sub.func))
        elif isinstance(sub, (ast.Attribute, ast.Subscript)):
            receivers.add(id(sub.value))
            root, constant = sub, False
            while isinstance(root, ast.Attribute):
                constant = constant or _is_constant_name(root.attr)
                root = root.value
            if constant:
                excluded.add(id(root))
    for sub in ast.walk(test):
        if isinstance(sub, ast.Name):
            if _is_constant_name(sub.id):
                excluded.add(id(sub))
            elif (id(sub) not in receivers
                    and permission_words.intersection(_words(sub.id)[-1:])):
                excluded.add(id(sub))
    return excluded


def _compares_principal_with_resource(test):
    """True if the predicate relates the principal to a distinct operand.

    The principal alone is not enough: ``if not g.user['is_admin']`` names
    a role held by the principal and carries no resource operand, so it is
    a function-level check (MO-API5-01), not an object-level one.
    The same holds for ``current_user.role != Role.ADMIN`` and
    ``current_user.can(permission)``, whose other operands
    ``_names_that_are_not_resources`` discards. A permission call that passes
    an object (``request.user.has_perm('app.view', obj=doc)``) keeps ``doc``
    as its resource. The principal expressions are the ``principal_exprs``
    of the active profile.
    """
    principal_exprs = profiles.current()['principal_exprs']
    principal_roots = _principal_roots(principal_exprs)
    not_resources = _names_that_are_not_resources(test)
    principal = False
    resource = False
    for sub in ast.walk(test):
        if not isinstance(sub, (ast.Name, ast.Attribute)):
            continue
        dotted = _dotted(sub)
        if dotted and any(dotted == expr or dotted.startswith(expr + '.')
                          for expr in principal_exprs):
            principal = True
        elif (isinstance(sub, ast.Name) and sub.id not in principal_roots
                and id(sub) not in not_resources):
            resource = True
    return principal and resource


def _is_ownership_predicate(test):
    """The ``ownership`` selector of MO-API1-01.

    Admits a guard that either names an ownership relation or compares the
    authenticated principal against a resource operand. Authentication
    guards (``if user is None``), role and permission guards
    (``if not g.user['is_admin']``, ``if not current_user.can(permission)``)
    and URL-scheme allowlists (the MO-API7-01 selector) satisfy
    neither, so they are not mutation sites for this operator.
    """
    return (_names_an_ownership_relation(test)
            or _compares_principal_with_resource(test))


class BrokenObjectLevelAuthorization(MutationOperator):
    """MO-API1-01 — remove an object-level ownership guard.

    OWASP API1:2023 (BOLA). Code construct: MM-GUARD (predicate/guard
    removal), applied through the ``ownership`` selector. The handler contains
    ``if <ownership predicate>: abort(403)`` (or a ``raise Forbidden()``);
    the mutation deletes the guard, so the resource is returned without
    verifying that the caller owns it. Under a selector profile with
    ``return_denial`` set, a ``return`` whose ``status`` is 401 or 403 is
    a denial as well.

    The selector reads the predicate, not only the denial in the body:
    a guard that denies access without relating a principal to a resource
    belongs to another control (authentication, role, URL-scheme
    allowlist) and is left to the operator that names it.
    """

    severity = 'Critical'
    cvss_base_score = 9.1

    def mutate_If(self, node):
        # Matcher first, residual guard second, so that a conditional carrying
        # an ``else`` is only counted as a residual site when it is in fact an
        # ownership guard. Reversing the two would report every ``if/else`` in
        # the subject as a site this operator declined.
        if not any(_is_denial(stmt, node.test) for stmt in node.body):
            raise MutationResign()
        if not _is_ownership_predicate(node.test):
            raise MutationResign()
        if node.orelse:
            raise ResidualSiteResign()
        return ast.copy_location(ast.Pass(), node)

    @classmethod
    def name(cls):
        return 'MO-API1-01'


class BrokenFunctionLevelAuthorization(_DecoratorRemovalOperator):
    """MO-API5-01 — remove a role-check decorator from an endpoint.

    OWASP API5:2023 (BFLA). Code construct: MM-DECORATOR (middleware/decorator
    deletion).
    The decorator names that count as role checks come from the active
    selector profile.
    """

    severity = 'Critical'
    cvss_base_score = 9.1

    def matches(self, decorator_name):
        # The role decorator names are the ``role_decorators`` of the active
        # selector profile, read at match time.
        return decorator_name in profiles.current()['role_decorators']

    @classmethod
    def name(cls):
        return 'MO-API5-01'
