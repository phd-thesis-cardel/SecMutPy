"""Shared helpers for security mutation operators."""

import ast

from mutpy.operators.base import MutationOperator, MutationResign


def _decorator_final_name(decorator):
    """Return the final identifier of a decorator expression.

    Handles ``@name``, ``@module.name``, ``@name(args)`` and
    ``@module.name(args)`` shapes. Returns ``None`` when no plain
    identifier can be extracted (e.g. lambda decorators).
    """
    node = decorator.func if isinstance(decorator, ast.Call) else decorator
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return None


class _DecoratorRemovalOperator(MutationOperator):
    """Base class for operators that drop one matching decorator.

    Subclasses define :meth:`matches` against the final identifier of the
    decorator (``@login_required`` → ``"login_required"``).

    One mutant is emitted per matching decorator, not per handler. A handler
    carrying ``@admin_required`` and ``@role_required`` is two mutation sites
    for MO-API5-01, because dropping either one weakens the control
    on its own, and a suite that asserts against only the first would leave
    the second unexercised. The engine calls one visitor per mutant, so the
    occurrences are reached through numbered visitors, which is how MutPy
    expresses several mutations of one node.

    ``_MAX_OCCURRENCES`` bounds how many decorators of a single selector one
    handler may carry. Across the controlled bank and the two open-source
    subjects (3,664 files) the largest number observed is one, so the bound
    is not reached in practice; a handler that exceeded it would have its
    surplus decorators left unmutated, and the bound would need raising.
    """

    severity = 'High'
    # CVSS base score of the operator's catalog sheet. A generated instance
    # that has no sheet leaves it unset and stays out of the CVSS-weighted
    # score.
    cvss_base_score = None

    _MAX_OCCURRENCES = 4

    def matches(self, decorator_name):
        raise NotImplementedError

    def _matching_indices(self, node):
        indices = []
        for index, decorator in enumerate(getattr(node, 'decorator_list', None) or []):
            name = _decorator_final_name(decorator)
            if name and self.matches(name):
                indices.append(index)
        return indices

    def _mutate_decorated(self, node, occurrence=0):
        indices = self._matching_indices(node)
        if occurrence >= len(indices):
            raise MutationResign()
        return ast.copy_location(
            self._clone_without(node, indices[occurrence]), node)

    @staticmethod
    def _clone_without(node, index):
        cls = type(node)
        fields = {field: getattr(node, field) for field in node._fields}
        fields['decorator_list'] = [
            dec for i, dec in enumerate(node.decorator_list) if i != index
        ]
        return cls(**fields)


def _occurrence_visitor(occurrence, name):
    """Build the visitor that drops the ``occurrence``-th matching decorator.

    The visitor carries ``name`` as its ``__name__``. The engine discovers
    visitors by attribute name but identifies a mutation by the visitor's
    ``__name__``, and higher-order mode replays a chosen mutation by matching
    that pair. Leaving every generated visitor named ``visit`` made the
    occurrences indistinguishable, so replaying one of them replayed all of
    them and any composition containing a decorator operator aborted.
    """
    def visit(self, node):
        return self._mutate_decorated(node, occurrence)
    visit.__name__ = name
    visit.__qualname__ = name
    visit.__doc__ = 'Drop matching decorator number {0}.'.format(occurrence + 1)
    return visit


# MutPy discovers visitors by name: ``mutate_FunctionDef`` plus any
# ``mutate_FunctionDef_<suffix>``. Each one yields a separate mutant, so the
# occurrences are laid out as one visitor apiece.
for _node_type in ('FunctionDef', 'AsyncFunctionDef'):
    _first_name = 'mutate_' + _node_type
    setattr(_DecoratorRemovalOperator,
            _first_name, _occurrence_visitor(0, _first_name))
    for _k in range(1, _DecoratorRemovalOperator._MAX_OCCURRENCES):
        _name = 'mutate_{0}_{1}'.format(_node_type, _k + 1)
        setattr(_DecoratorRemovalOperator, _name, _occurrence_visitor(_k, _name))
del _node_type, _k, _first_name, _name


def decorator_removal_operator(operator_id, selector_names, severity='High',
                               cvss_base_score=None):
    """Instantiate a decorator-removal operator from a selector alone.

    This is the generative ``MM-DECORATOR`` meta-operator of the operator catalog:
    given an operator identifier and a *selector* (the set of decorator names that
    denote the security control to weaken), it produces a concrete
    :class:`_DecoratorRemovalOperator` with **no new transformation code** -- the
    AST rewrite (`_mutate_decorated`, `_clone_without`) is wholly inherited. A new
    operator on the decorator construct is therefore *data* (a selector), not a
    hand-written class. ``MO-API5-01`` and ``MO-API6-01`` are the catalog's
    hand-written instances of the same construct; this factory is the path the
    framework uses to mint a further instance for a control absent from the
    catalog, which is the extensibility demonstration of the meta-operator layer.
    """
    selectors = frozenset(selector_names)

    def matches(self, decorator_name):
        return decorator_name in selectors

    return type(
        operator_id.replace('-', '_'),
        (_DecoratorRemovalOperator,),
        {
            'severity': severity,
            'cvss_base_score': cvss_base_score,
            '_SELECTOR': selectors,
            'matches': matches,
            'name': classmethod(lambda cls: operator_id),
            '__doc__': 'Generated MM-DECORATOR instance for selector {0}.'.format(operator_id),
        },
    )
