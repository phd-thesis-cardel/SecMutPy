"""Inventory operator: debug endpoint exposure (MO-API9-02)."""

import ast

from mutpy.operators.security.base import _GuardForcingOperator


def _registers_debug(body):
    for stmt in body:
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            func = stmt.value.func
            name = func.id if isinstance(func, ast.Name) else (
                func.attr if isinstance(func, ast.Attribute) else None)
            if name and 'debug' in name.lower() \
                    and ('regist' in name.lower() or 'route' in name.lower()):
                return True
    return False


class DebugEndpointExposure(_GuardForcingOperator):
    """MO-API9-02 — register debug endpoints unconditionally.

    OWASP API9:2023 (Improper Inventory Management). Code construct:
    MM-CONFIGFLIP (route-registration flip). Forces the development-only guard around a
    debug-route registration to be always true.
    """

    severity = 'Critical'
    cvss_base_score = 9.1

    def matches(self, node):
        # An inverted guard registers the debug routes in its ``else``. It is
        # a site of this control and, having an ``else``, a residual one.
        return _registers_debug(node.body) or _registers_debug(node.orelse)

    @classmethod
    def name(cls):
        return 'MO-API9-02'
