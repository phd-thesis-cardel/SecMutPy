"""Security-misconfiguration operators: debug flag (MO-API8-01) and CORS
wildcard (MO-API8-02)."""

import ast

from mutpy.operators.base import (
    MutationOperator, MutationResign, ResidualSiteResign,
)


class DebugModeEnable(MutationOperator):
    """MO-API8-01 — turn on debug/verbose error mode.

    OWASP API8:2023 (Security Misconfiguration). Code construct:
    MM-CONFIGFLIP (config-flag flip). Sets a falsy ``DEBUG`` configuration flag to
    ``True``, which exposes verbose error responses with stack traces.
    """

    severity = 'Medium'
    cvss_base_score = 5.3

    @staticmethod
    def _is_debug_target(target):
        if isinstance(target, ast.Name) and target.id == 'DEBUG':
            return True
        if isinstance(target, ast.Attribute) and target.attr.lower() == 'debug':
            return True
        if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) \
                and target.slice.value == 'DEBUG':
            return True
        return False

    def mutate_Assign(self, node):
        if len(node.targets) != 1 or not self._is_debug_target(node.targets[0]):
            raise MutationResign()
        value = node.value
        if isinstance(value, ast.Constant) and value.value is True:
            # Residual: the flag is already set, so the rewrite would return
            # its input.
            raise ResidualSiteResign()
        new_node = ast.Assign(targets=node.targets, value=ast.Constant(value=True))
        return ast.fix_missing_locations(ast.copy_location(new_node, node))

    @classmethod
    def name(cls):
        return 'MO-API8-01'


class CorsWildcard(MutationOperator):
    """MO-API8-02 — open the CORS origin allowlist to a wildcard.

    OWASP API8:2023. Code construct: MM-CONFIGFLIP (config/header
    rewrite). Replaces an
    ``origins=[...]`` allowlist (or an ``Access-Control-Allow-Origin``
    header assignment) with ``"*"``.
    """

    severity = 'High'
    cvss_base_score = 7.5

    @staticmethod
    def _is_wildcard(value):
        if isinstance(value, ast.Constant) and value.value == '*':
            return True
        if isinstance(value, (ast.List, ast.Tuple)) and len(value.elts) == 1 \
                and isinstance(value.elts[0], ast.Constant) and value.elts[0].value == '*':
            return True
        return False

    def mutate_Call(self, node):
        for index, kw in enumerate(node.keywords):
            if kw.arg == 'origins':
                if self._is_wildcard(kw.value):
                    # Residual: the allowlist is already a wildcard.
                    raise ResidualSiteResign()
                new_keywords = list(node.keywords)
                new_keywords[index] = ast.keyword(
                    arg='origins',
                    value=ast.List(elts=[ast.Constant(value='*')], ctx=ast.Load()),
                )
                new_node = ast.Call(func=node.func, args=node.args, keywords=new_keywords)
                return ast.fix_missing_locations(ast.copy_location(new_node, node))
        raise MutationResign()

    def mutate_Assign(self, node):
        if len(node.targets) != 1:
            raise MutationResign()
        target = node.targets[0]
        if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) \
                and target.slice.value == 'Access-Control-Allow-Origin':
            if self._is_wildcard(node.value):
                # Residual: the header already grants every origin.
                raise ResidualSiteResign()
            new_node = ast.Assign(targets=node.targets, value=ast.Constant(value='*'))
            return ast.fix_missing_locations(ast.copy_location(new_node, node))
        raise MutationResign()

    @classmethod
    def name(cls):
        return 'MO-API8-02'
