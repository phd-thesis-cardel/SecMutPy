"""Inventory operator: debug endpoint exposure (MO-API9-02)."""

import ast

from mutpy.operators.base import (
    MutationOperator, MutationResign, ResidualSiteResign,
)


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


class DebugEndpointExposure(MutationOperator):
    """MO-API9-02 — register debug endpoints unconditionally.

    OWASP API9:2023 (Improper Inventory Management). Code construct:
    MM-CONFIGFLIP (route-registration flip). Forces the development-only guard around a
    debug-route registration to be always true.
    """

    severity = 'Critical'
    cvss_base_score = 9.1

    def mutate_If(self, node):
        # Matcher first: only a guard that registers debug routes is a site of
        # this operator, so a conditional already reading ``True`` counts as a
        # residual site rather than a miss.
        if not _registers_debug(node.body):
            raise MutationResign()
        if isinstance(node.test, ast.Constant) and node.test.value is True:
            raise ResidualSiteResign()
        new_node = ast.If(
            test=ast.Constant(value=True),
            body=node.body,
            orelse=node.orelse,
        )
        return ast.fix_missing_locations(ast.copy_location(new_node, node))

    @classmethod
    def name(cls):
        return 'MO-API9-02'
