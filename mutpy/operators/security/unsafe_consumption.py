"""Unsafe-consumption operator: TLS verification removal (MO-API10-01)."""

import ast

from mutpy.operators.base import (
    MutationOperator, MutationResign, ResidualSiteResign,
)


class TlsVerificationRemoval(MutationOperator):
    """MO-API10-01 — disable TLS certificate verification on an outbound call.

    OWASP API10:2023 (Unsafe Consumption of APIs). Code construct:
    MM-APICALL (API-call argument flip). Flips a ``verify=True`` keyword to
    ``verify=False`` on an outbound HTTP client call.
    """

    severity = 'High'
    cvss_base_score = 7.5

    def mutate_Call(self, node):
        for index, kw in enumerate(node.keywords):
            if kw.arg != 'verify':
                continue
            if not (isinstance(kw.value, ast.Constant) and kw.value.value is True):
                # Residual: the call sets verification from an expression, so
                # the source carries no literal to flip. A call that names no
                # verify keyword at all is a miss, handled below.
                raise ResidualSiteResign()
            new_keywords = list(node.keywords)
            new_keywords[index] = ast.keyword(arg='verify', value=ast.Constant(value=False))
            new_node = ast.Call(func=node.func, args=node.args, keywords=new_keywords)
            return ast.fix_missing_locations(ast.copy_location(new_node, node))
        raise MutationResign()

    @classmethod
    def name(cls):
        return 'MO-API10-01'
