"""Property-level exposure operator: privileged field allowlist (MO-API3-01).

Companion to :class:`RawSerializer` (MO-API3-03); both target OWASP
API3:2023 (Broken Object Property Level Authorization)."""

import ast

from mutpy.operators.base import (
    MutationOperator, MutationResign, ResidualSiteResign,
)

from mutpy.operators.security import profiles

def _is_model_bound_meta(node):
    """True if ``node`` is a nested ``class Meta`` that binds ``model``."""
    if not (isinstance(node, ast.ClassDef) and node.name == 'Meta'
            and isinstance(getattr(node, 'parent', None), ast.ClassDef)):
        return False
    for stmt in node.body:
        if isinstance(stmt, ast.Assign):
            targets = stmt.targets
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            targets = [stmt.target]
        else:
            continue
        if any(isinstance(t, ast.Name) and t.id == 'model' for t in targets):
            return True
    # A ``Meta`` that inherits its options can inherit ``model`` as well.
    return bool(node.bases)


_FRAMEWORK_BASE_SUFFIXES = ('Admin', 'Inline', 'Form', 'View')


def _is_framework_field_list(node):
    """True if ``node`` is a class whose ``fields`` the framework validates.

    Django reads ``fields`` in the body of an admin class, an inline, a form
    or a generic view as the fields of a model form, and raises ``FieldError``
    for a name the model lacks.
    """
    if not isinstance(node, ast.ClassDef):
        return False
    for base in node.bases:
        name = base.attr if isinstance(base, ast.Attribute) else (
            base.id if isinstance(base, ast.Name) else '')
        if name.endswith(_FRAMEWORK_BASE_SUFFIXES):
            return True
    return False


class PrivilegedFieldExposure(MutationOperator):
    """MO-API3-01 — add privileged fields to a serialization allowlist.

    OWASP API3:2023 (BOPLA). Code construct: MM-SERIALIZER
    (serializer-allowlist expansion). Appends sensitive field names to a ``fields = (...)``
    allowlist so the serializer exposes them in the response.

    An allowlist inside a nested ``class Meta`` that also binds ``model`` is a
    residual site. The framework validates those names against the model, which
    the site does not show, so the mutant could fail to build instead of
    exposing a field. The same holds for a ``Meta`` that inherits from another
    one, and for ``fields`` in the body of a Django admin class, inline, form
    or generic view, which the framework reads as the fields of a model form.
    An empty list is residual too. Under a profile that sets
    ``allowlist_in_class_only`` (``drf``), so is a list outside a class body.
    """

    severity = 'High'
    cvss_base_score = 7.5

    _PRIVILEGED = ('is_admin', 'password_hash')
    _FIELD_TARGETS = frozenset({'fields'})

    def mutate_Assign(self, node):
        if len(node.targets) != 1:
            raise MutationResign()
        target = node.targets[0]
        name = target.id if isinstance(target, ast.Name) else (
            target.attr if isinstance(target, ast.Attribute) else None)
        if name not in self._FIELD_TARGETS:
            raise MutationResign()
        value = node.value
        if not isinstance(value, (ast.Tuple, ast.List)):
            raise MutationResign()
        existing = [e.value for e in value.elts
                    if isinstance(e, ast.Constant) and isinstance(e.value, str)]
        if len(existing) != len(value.elts):
            # Residual: an allowlist holding a computed element. The matcher
            # recognized the assignment; the guard declines because the
            # operator cannot read what the list will contain at run time.
            raise ResidualSiteResign()
        if not value.elts:
            # Residual: an empty list is filled later by the code around it
            # and names no field the rewrite could widen.
            raise ResidualSiteResign('empty list, filled elsewhere')
        if (profiles.current()['allowlist_in_class_only']
                and not isinstance(getattr(node, 'parent', None), ast.ClassDef)):
            raise ResidualSiteResign(
                'list outside a class body under a class-allowlist profile')
        if _is_model_bound_meta(getattr(node, 'parent', None)):
            raise ResidualSiteResign(
                'allowlist validated against a model the site does not show')
        if _is_framework_field_list(getattr(node, 'parent', None)):
            raise ResidualSiteResign(
                'field list of a form the framework builds from a model')
        additions = [f for f in self._PRIVILEGED if f not in existing]
        if not additions:
            # Residual: every privileged name is already exposed, so the
            # rewrite would return its input.
            raise ResidualSiteResign()
        new_value = type(value)(
            elts=list(value.elts) + [ast.Constant(value=f) for f in additions],
            ctx=value.ctx,
        )
        new_node = ast.Assign(targets=node.targets, value=new_value)
        return ast.fix_missing_locations(ast.copy_location(new_node, node))

    @classmethod
    def name(cls):
        return 'MO-API3-01'
