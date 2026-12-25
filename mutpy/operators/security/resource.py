"""Resource-consumption operator: rate-limit weakening (MO-API4-01)."""

import ast
import re

from mutpy.operators.base import (
    MutationOperator, MutationResign, ResidualSiteResign,
)

_FIRST_INT = re.compile(r'\d+')


class RateLimitWeakening(MutationOperator):
    """MO-API4-01 — scale a rate-limit threshold up by ten.

    OWASP API4:2023 (Unrestricted Resource Consumption). Code construct:
    MM-CONSTSCALE (numeric-constant scaling). Multiplies the first integer of a
    ``limiter.limit("100 per hour")`` string by a factor of ten.
    """

    severity = 'High'
    cvss_base_score = 7.5
    _FACTOR = 10

    def mutate_Call(self, node):
        func = node.func
        if not isinstance(func, ast.Attribute) or func.attr != 'limit':
            raise MutationResign()
        # The three checks below are the residual guard: the site is a rate
        # limit declaration the matcher recognized, and each case is one in
        # which no integer threshold is written in the source to be scaled.
        if not node.args:
            raise ResidualSiteResign()
        arg = node.args[0]
        if not (isinstance(arg, ast.Constant) and isinstance(arg.value, str)):
            raise ResidualSiteResign()
        match = _FIRST_INT.search(arg.value)
        if not match:
            raise ResidualSiteResign()
        scaled = str(int(match.group()) * self._FACTOR)
        new_text = arg.value[:match.start()] + scaled + arg.value[match.end():]
        new_node = ast.Call(
            func=func,
            args=[ast.Constant(value=new_text)] + list(node.args[1:]),
            keywords=node.keywords,
        )
        return ast.fix_missing_locations(ast.copy_location(new_node, node))

    @classmethod
    def name(cls):
        return 'MO-API4-01'
