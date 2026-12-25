"""SSRF operator: URL validation removal (MO-API7-01)."""

import ast
import re

from mutpy.operators.base import (
    MutationOperator, MutationResign, ResidualSiteResign,
)


def _has_raise_or_abort(body):
    for stmt in body:
        if isinstance(stmt, ast.Raise):
            return True
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            func = stmt.value.func
            name = func.id if isinstance(func, ast.Name) else (
                func.attr if isinstance(func, ast.Attribute) else None)
            if name == 'abort':
                return True
    return False


def _mentions_scheme(test):
    for sub in ast.walk(test):
        if isinstance(sub, ast.Name) and 'scheme' in sub.id.lower():
            return True
        if isinstance(sub, ast.Attribute) and 'scheme' in sub.attr.lower():
            return True
    return False


# Outbound calls that take their destination as an argument.
_OUTBOUND = re.compile(
    r'(requests|httpx)\.(get|post|put|patch|delete|head|options|request)'
    r'|(urllib\.request\.)?urlopen')
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


def _prefix_checked_name(test):
    """``x`` if ``test`` is ``x.startswith(...)`` or its negation, else None."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        test = test.operand
    func = test.func if isinstance(test, ast.Call) else None
    if (isinstance(func, ast.Attribute) and func.attr == 'startswith'
            and isinstance(func.value, ast.Name)):
        return func.value.id
    return None


def _returns_client_error(stmt):
    """True for ``return f(..., status=4xx)`` and ``return body, 4xx``."""
    value = stmt.value if isinstance(stmt, ast.Return) else None
    code = None
    if isinstance(value, ast.Call):
        code = next((kw.value for kw in value.keywords
                     if kw.arg in ('status', 'status_code')), None)
    elif isinstance(value, ast.Tuple) and len(value.elts) > 1:
        code = value.elts[1]
    if isinstance(code, ast.Constant):
        return isinstance(code.value, int) and 400 <= code.value < 500
    return getattr(code, 'attr', getattr(code, 'id', '')).startswith('HTTP_4')


def _following_nodes(node):
    """Nodes that follow ``node`` in its function, in source order.

    Reads the later statements of its block and of each enclosing block, so a
    sibling branch does not count. Nested scopes are skipped, and a statement
    outside a function has no following nodes.
    """
    pending = []
    while not isinstance(node, _FUNCTIONS):
        parent = getattr(node, 'parent', None)
        if parent is None:
            return
        for _, block in ast.iter_fields(parent):
            if isinstance(node, ast.stmt) and isinstance(block, list):
                position = next((i for i, n in enumerate(block) if n is node), None)
                if position is not None:
                    pending.extend(block[position + 1:])
        node = parent
    pending.reverse()
    while pending:
        current = pending.pop()
        if not isinstance(current, _FUNCTIONS + (ast.Lambda, ast.ClassDef)):
            yield current
            pending.extend(reversed(list(ast.iter_child_nodes(current))))


def _reaches_outbound_call(node, name):
    """True if ``name``, before any rebinding, is the URL of a later call."""
    for sub in _following_nodes(node):
        if isinstance(sub, ast.Name) and sub.id == name:
            if not isinstance(sub.ctx, ast.Load):
                return False
        elif isinstance(sub, ast.Call) and _OUTBOUND.fullmatch(ast.unparse(sub.func)):
            position = 1 if ast.unparse(sub.func).endswith('.request') else 0
            urls = sub.args[position:position + 1] + [
                kw.value for kw in sub.keywords if kw.arg == 'url']
            if any(isinstance(url, ast.Name) and url.id == name for url in urls):
                return True
    return False


def _is_url_prefix_guard(node):
    """A prefix check that rejects a name later used as an outbound URL."""
    name = _prefix_checked_name(node.test)
    rejects = _has_raise_or_abort(node.body) or any(
        _returns_client_error(stmt) for stmt in node.body)
    return name is not None and rejects and _reaches_outbound_call(node, name)


class UrlSchemeValidationRemoval(MutationOperator):
    """MO-API7-01 — remove a URL validation guard.

    OWASP API7:2023 (SSRF). Code construct: MM-GUARD (predicate/guard
    removal).
    Deletes ``if parsed.scheme not in ALLOWED_SCHEMES: raise ...``, so a
    user-supplied URL with an arbitrary scheme is fetched. Also deletes
    ``if not url.startswith(prefix): return Response(..., status=400)`` when
    ``url`` is later the destination of an outbound call in the same function
    and is not rebound in between.
    """

    severity = 'Critical'
    cvss_base_score = 9.1

    def mutate_If(self, node):
        # Matcher first, residual guard second: an ``if/else`` that is not a
        # URL check is a miss, not a site this operator declined.
        if not ((_mentions_scheme(node.test) and _has_raise_or_abort(node.body))
                or _is_url_prefix_guard(node)):
            raise MutationResign()
        if node.orelse:
            raise ResidualSiteResign()
        return ast.copy_location(ast.Pass(), node)

    @classmethod
    def name(cls):
        return 'MO-API7-01'
