"""Kernel families of the security mutation operators.

An operator is a kernel family paired with a selector. The family owns the
rewrite, and the selector says where it applies: a matcher that recognizes
the sites of one control and a residual guard that declines the sites the
rewrite cannot weaken. Every family below is a base class that holds the
visitor, so an operator declares its selector and inherits the rewrite, and
a factory mints an operator from a selector value alone.

==============  ====================================  ==============================
Family          Rewrite                               Base class
==============  ====================================  ==============================
MM-GUARD        delete a rejecting conditional        ``_GuardRemovalOperator``
MM-DECORATOR    drop a decorator                      ``_DecoratorRemovalOperator``
MM-DECORATOR    drop an injected dependency           ``_DependencyRemovalOperator``
MM-APICALL      insert a keyword                      ``_KeywordInsertionOperator``
MM-APICALL      set a keyword                         ``_KeywordFlipOperator``
MM-APICALL      lift an argument out of the call      ``_ArgumentLiftOperator``
MM-SERIALIZER   extend an allowlist literal           ``_AllowlistExtensionOperator``
MM-SERIALIZER   replace a projection                  ``_ProjectionReplacementOperator``
MM-CONSTSCALE   scale a numeric bound                 ``_ConstantScalingOperator``
MM-CONFIGFLIP   set a flag                            ``_FlagSetOperator``
MM-CONFIGFLIP   force a registration guard            ``_GuardForcingOperator``
MM-CONFIGFLIP   replace an allowlist by a wildcard    ``_WildcardOperator``
==============  ====================================  ==============================
"""

import ast
import copy
import re

from mutpy.operators.base import (
    MutationOperator, MutationResign, ResidualSiteResign,
)
from mutpy.operators.security import profiles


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


def _literal_node(value):
    """Build the AST of a Python literal, so that a selector states the weak
    value of a rewrite as data."""
    if isinstance(value, dict):
        return ast.Dict(keys=[_literal_node(key) for key in value],
                        values=[_literal_node(item) for item in value.values()])
    if isinstance(value, (list, tuple)):
        node_type = ast.List if isinstance(value, list) else ast.Tuple
        return node_type(elts=[_literal_node(item) for item in value], ctx=ast.Load())
    return ast.Constant(value=value)


def _is_literal(node, value):
    """True when ``node`` is the constant ``value`` and not merely equal to it:
    ``1`` is not ``True``."""
    return (isinstance(node, ast.Constant)
            and type(node.value) is type(value) and node.value == value)


def _mint(operator_id, base, family, attributes, severity, cvss_base_score):
    """Create the operator class ``operator_id`` on ``base`` from selector attributes."""
    namespace = dict(attributes)
    namespace.update({
        'severity': severity,
        'cvss_base_score': cvss_base_score,
        'name': classmethod(lambda cls: operator_id),
        '__doc__': 'Generated {0} instance for selector {1}.'.format(family, operator_id),
    })
    return type(operator_id.replace('-', '_'), (base,), namespace)


def _as_method(function):
    """Adapt a selector function of the node to the method the base class calls."""
    return lambda self, node: function(node)


# ---------------------------------------------------------------------------
# MM-DECORATOR, dependency deletion
# ---------------------------------------------------------------------------

def _injected_dependency(node):
    """Return the callable passed to ``Depends(...)`` in ``node``, or ``None``."""
    if not (isinstance(node, ast.Call) and _decorator_final_name(node) == 'Depends'):
        return None
    if node.args:
        return node.args[0]
    for kw in node.keywords:
        if kw.arg == 'dependency':
            return kw.value
    return None


def _annotated_dependency(annotation):
    """Return the callable injected through ``Annotated[T, Depends(...)]``."""
    if not (isinstance(annotation, ast.Subscript)
            and _decorator_final_name(annotation.value) == 'Annotated'
            and isinstance(annotation.slice, ast.Tuple)):
        return None
    for element in annotation.slice.elts[1:]:
        dependency = _injected_dependency(element)
        if dependency is not None:
            return dependency
    return None


class _DependencyRemovalOperator(MutationOperator):
    """MM-DECORATOR, dependency deletion: drop one injected dependency.

    A framework with dependency injection attaches a control to a handler
    without a decorator. The control is the callable passed to ``Depends``,
    and it reaches the handler in one of two places: as a parameter of the
    handler, through its default (``auth=Depends(checker)``) or through its
    annotation (``auth: Annotated[bool, Depends(checker)]``), or as an element
    of the ``dependencies=[...]`` list of a decorator of the handler. The
    rewrite deletes that parameter or that element.

    The selector is :meth:`matches_dependency` against the final identifier
    of the injected callable (``Depends(RoleChecker(["admin"]))`` gives
    ``"RoleChecker"``). A parameter whose name the handler body reads is a
    residual site: deleting it would leave that name unbound, and the mutant
    would fail on the first read without weakening the control.

    One mutant is emitted per matching dependency, through numbered visitors,
    as :class:`_DecoratorRemovalOperator` does for decorators.
    """

    severity = 'High'
    cvss_base_score = None

    _MAX_DEPENDENCIES = 4

    def matches_dependency(self, dependency_name):
        raise NotImplementedError

    def _selects(self, dependency):
        if dependency is None:
            return False
        name = _decorator_final_name(dependency)
        return bool(name) and self.matches_dependency(name)

    def _dependency_sites(self, node):
        """Matching dependencies of ``node`` in source order.

        Each site is ``(kind, position, parameter name)``: a parameter of the
        positional list, a keyword-only parameter, or an element of a
        ``dependencies`` list addressed by decorator, keyword and element.
        """
        sites = []
        arguments = node.args
        positional = list(arguments.posonlyargs) + list(arguments.args)
        defaults = ([None] * (len(positional) - len(arguments.defaults))
                    + list(arguments.defaults))
        for index, (arg, default) in enumerate(zip(positional, defaults)):
            if self._selects(_injected_dependency(default)) \
                    or self._selects(_annotated_dependency(arg.annotation)):
                sites.append(('positional', index, arg.arg))
        for index, (arg, default) in enumerate(
                zip(arguments.kwonlyargs, arguments.kw_defaults)):
            if self._selects(_injected_dependency(default)) \
                    or self._selects(_annotated_dependency(arg.annotation)):
                sites.append(('keyword', index, arg.arg))
        for d_index, decorator in enumerate(node.decorator_list):
            if not isinstance(decorator, ast.Call):
                continue
            for k_index, kw in enumerate(decorator.keywords):
                if kw.arg != 'dependencies' \
                        or not isinstance(kw.value, (ast.List, ast.Tuple)):
                    continue
                for e_index, element in enumerate(kw.value.elts):
                    if self._selects(_injected_dependency(element)):
                        sites.append(('route', (d_index, k_index, e_index), None))
        return sites

    @staticmethod
    def _reads(node, name):
        return any(isinstance(sub, ast.Name) and sub.id == name
                   for stmt in node.body for sub in ast.walk(stmt))

    def _mutate_injected(self, node, occurrence=0):
        sites = self._dependency_sites(node)
        if occurrence >= len(sites):
            raise MutationResign()
        kind, position, name = sites[occurrence]
        if kind != 'route' and self._reads(node, name):
            raise ResidualSiteResign('the handler reads the injected value')
        fields = {field: getattr(node, field) for field in node._fields}
        if kind == 'route':
            fields['decorator_list'] = self._without_element(
                node.decorator_list, *position)
        else:
            fields['args'] = self._without_parameter(node.args, kind, position)
        return ast.copy_location(type(node)(**fields), node)

    @staticmethod
    def _without_parameter(arguments, kind, index):
        fields = {field: getattr(arguments, field) for field in arguments._fields}
        if kind == 'keyword':
            fields['kwonlyargs'] = [
                a for i, a in enumerate(arguments.kwonlyargs) if i != index]
            fields['kw_defaults'] = [
                d for i, d in enumerate(arguments.kw_defaults) if i != index]
            return ast.arguments(**fields)
        boundary = len(arguments.posonlyargs)
        if index < boundary:
            fields['posonlyargs'] = [
                a for i, a in enumerate(arguments.posonlyargs) if i != index]
        else:
            fields['args'] = [
                a for i, a in enumerate(arguments.args) if i != index - boundary]
        # Defaults belong to the last positional parameters.
        first_default = boundary + len(arguments.args) - len(arguments.defaults)
        if index >= first_default:
            fields['defaults'] = [
                d for i, d in enumerate(arguments.defaults) if i != index - first_default]
        return ast.arguments(**fields)

    @staticmethod
    def _without_element(decorator_list, d_index, k_index, e_index):
        decorator = decorator_list[d_index]
        keyword = decorator.keywords[k_index]
        value = type(keyword.value)(
            elts=[e for i, e in enumerate(keyword.value.elts) if i != e_index],
            ctx=keyword.value.ctx)
        ast.copy_location(value, keyword.value)
        new_keyword = ast.keyword(arg=keyword.arg, value=value)
        ast.copy_location(new_keyword, keyword)
        keywords = list(decorator.keywords)
        keywords[k_index] = new_keyword
        new_decorator = ast.Call(
            func=decorator.func, args=decorator.args, keywords=keywords)
        ast.copy_location(new_decorator, decorator)
        decorators = list(decorator_list)
        decorators[d_index] = new_decorator
        return decorators


def _dependency_visitor(occurrence, name):
    """Build the visitor that drops the ``occurrence``-th matching dependency.

    The name is set for the same reason as in :func:`_occurrence_visitor`:
    higher-order mode replays a mutation by the visitor's ``__name__``.
    """
    def visit(self, node):
        return self._mutate_injected(node, occurrence)
    visit.__name__ = name
    visit.__qualname__ = name
    visit.__doc__ = 'Drop matching dependency number {0}.'.format(occurrence + 1)
    return visit


for _node_type in ('FunctionDef', 'AsyncFunctionDef'):
    for _k in range(_DependencyRemovalOperator._MAX_DEPENDENCIES):
        _name = 'mutate_{0}_dependency'.format(_node_type) + (
            '' if _k == 0 else '_{0}'.format(_k + 1))
        setattr(_DependencyRemovalOperator, _name, _dependency_visitor(_k, _name))
del _node_type, _k, _name


def dependency_removal_operator(operator_id, selector_names, severity='High',
                                cvss_base_score=None):
    """Mint an MM-DECORATOR operator that deletes an injected dependency whose
    callable is named in ``selector_names``."""
    selectors = frozenset(selector_names)
    return _mint(operator_id, _DependencyRemovalOperator, 'MM-DECORATOR',
                 {'_SELECTOR': selectors,
                  'matches_dependency': lambda self, name: name in selectors},
                 severity, cvss_base_score)


# ---------------------------------------------------------------------------
# MM-GUARD
# ---------------------------------------------------------------------------

class _GuardRemovalOperator(MutationOperator):
    """MM-GUARD: delete a conditional that rejects a request.

    The selector is :meth:`matches`, which recognizes the guard of one
    control. A conditional that carries an ``else`` branch is a residual
    site: deleting the statement would delete that branch with it.
    """

    severity = 'High'
    cvss_base_score = None

    def matches(self, node):
        raise NotImplementedError

    def mutate_If(self, node):
        # Matcher first, residual guard second, so that a conditional carrying
        # an ``else`` is only counted as a residual site when it is in fact a
        # guard of this control. Reversing the two would report every
        # ``if/else`` in the subject as a site the operator declined.
        if not self.matches(node):
            raise MutationResign()
        if node.orelse:
            raise ResidualSiteResign()
        return ast.copy_location(ast.Pass(), node)


def guard_removal_operator(operator_id, matcher, severity='High',
                           cvss_base_score=None):
    """Mint an MM-GUARD operator from ``matcher``, a predicate over ``ast.If``."""
    return _mint(operator_id, _GuardRemovalOperator, 'MM-GUARD',
                 {'matches': _as_method(matcher)}, severity, cvss_base_score)


# ---------------------------------------------------------------------------
# MM-APICALL
# ---------------------------------------------------------------------------

class _KeywordInsertionOperator(MutationOperator):
    """MM-APICALL, keyword insertion: pass ``_KEYWORD=_WEAK_VALUE`` to a call.

    The selector is :meth:`matches` over the call, the keyword and the weak
    value. A call that already passes the keyword is a residual site: the
    rewrite would overwrite a policy the caller supplied.
    """

    severity = 'High'
    cvss_base_score = None
    _KEYWORD = None
    _WEAK_VALUE = None

    def matches(self, node):
        raise NotImplementedError

    def mutate_Call(self, node):
        if not self.matches(node):
            raise MutationResign()
        if any(kw.arg == self._KEYWORD for kw in node.keywords):
            raise ResidualSiteResign()
        new_node = ast.Call(
            func=node.func,
            args=node.args,
            keywords=list(node.keywords) + [
                ast.keyword(arg=self._KEYWORD, value=_literal_node(self._WEAK_VALUE))],
        )
        return ast.fix_missing_locations(ast.copy_location(new_node, node))


def keyword_insertion_operator(operator_id, matcher, keyword, weak_value,
                               severity='High', cvss_base_score=None):
    """Mint an MM-APICALL operator that adds ``keyword=weak_value`` to the calls
    ``matcher`` recognizes."""
    return _mint(operator_id, _KeywordInsertionOperator, 'MM-APICALL',
                 {'matches': _as_method(matcher), '_KEYWORD': keyword,
                  '_WEAK_VALUE': weak_value}, severity, cvss_base_score)


class _KeywordFlipOperator(MutationOperator):
    """MM-APICALL, keyword setting: replace ``_KEYWORD=_SECURE_VALUE`` by the
    weak value.

    The selector is the keyword and its two values, and optionally
    :meth:`matches` over the call. A call that sets the keyword from anything
    but the secure literal is a residual site: the source carries no literal
    to replace. A call that does not name the keyword is a miss.
    """

    severity = 'High'
    cvss_base_score = None
    _KEYWORD = None
    _SECURE_VALUE = True
    _WEAK_VALUE = False

    def matches(self, node):
        return True

    def mutate_Call(self, node):
        if not self.matches(node):
            raise MutationResign()
        for index, kw in enumerate(node.keywords):
            if kw.arg != self._KEYWORD:
                continue
            if not _is_literal(kw.value, self._SECURE_VALUE):
                raise ResidualSiteResign()
            new_keywords = list(node.keywords)
            new_keywords[index] = ast.keyword(
                arg=self._KEYWORD, value=_literal_node(self._WEAK_VALUE))
            new_node = ast.Call(func=node.func, args=node.args, keywords=new_keywords)
            return ast.fix_missing_locations(ast.copy_location(new_node, node))
        raise MutationResign()


def keyword_flip_operator(operator_id, keyword, secure_value=True,
                          weak_value=False, matcher=None, severity='High',
                          cvss_base_score=None):
    """Mint an MM-APICALL operator that sets ``keyword`` from ``secure_value``
    to ``weak_value``, on every call or on those ``matcher`` recognizes."""
    attributes = {'_KEYWORD': keyword, '_SECURE_VALUE': secure_value,
                  '_WEAK_VALUE': weak_value}
    if matcher is not None:
        attributes['matches'] = _as_method(matcher)
    return _mint(operator_id, _KeywordFlipOperator, 'MM-APICALL', attributes,
                 severity, cvss_base_score)


class _ArgumentLiftOperator(MutationOperator):
    """MM-APICALL, call substitution: replace a call by its first argument.

    The selector is :meth:`matches` over the call. A call without positional
    arguments is a miss. A call whose first argument is unpacked
    (``f(*values)``) is a residual site: no single expression names the
    argument, and lifting ``*values`` out of the call would be a syntax error.
    """

    severity = 'High'
    cvss_base_score = None

    def matches(self, node):
        raise NotImplementedError

    def mutate_Call(self, node):
        if not self.matches(node):
            raise MutationResign()
        if not node.args:
            raise MutationResign()
        argument = node.args[0]
        if isinstance(argument, ast.Starred):
            raise ResidualSiteResign()
        return argument


def argument_lift_operator(operator_id, matcher, severity='High',
                           cvss_base_score=None):
    """Mint an MM-APICALL operator that replaces the calls ``matcher``
    recognizes by their first argument."""
    return _mint(operator_id, _ArgumentLiftOperator, 'MM-APICALL',
                 {'matches': _as_method(matcher)}, severity, cvss_base_score)


# ---------------------------------------------------------------------------
# MM-SERIALIZER
# ---------------------------------------------------------------------------

class _AllowlistExtensionOperator(MutationOperator):
    """MM-SERIALIZER, allowlist extension: append names to a field allowlist.

    The selector is the set of assignment targets that denote an allowlist
    (``_FIELD_TARGETS``), the names to append (``_PRIVILEGED``) and
    :meth:`residual`, which returns the reason a recognized allowlist is
    declined, or nothing. The family declines on its own a list with a
    computed element, an empty list and a list that already holds every name.
    """

    severity = 'High'
    cvss_base_score = None
    _FIELD_TARGETS = frozenset()
    _PRIVILEGED = ()

    def residual(self, node):
        return None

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
        reason = self.residual(node)
        if reason:
            raise ResidualSiteResign(reason)
        additions = [f for f in self._PRIVILEGED if f not in existing]
        if not additions:
            # Residual: every name is already exposed, so the rewrite would
            # return its input.
            raise ResidualSiteResign()
        new_value = type(value)(
            elts=list(value.elts) + [ast.Constant(value=f) for f in additions],
            ctx=value.ctx,
        )
        new_node = ast.Assign(targets=node.targets, value=new_value)
        return ast.fix_missing_locations(ast.copy_location(new_node, node))


def allowlist_extension_operator(operator_id, targets, additions, residual=None,
                                 severity='High', cvss_base_score=None):
    """Mint an MM-SERIALIZER operator that appends ``additions`` to the
    allowlists assigned to a name in ``targets``. ``residual`` takes the
    assignment and returns the reason to decline it, or nothing."""
    attributes = {'_FIELD_TARGETS': frozenset(targets),
                  '_PRIVILEGED': tuple(additions)}
    if residual is not None:
        attributes['residual'] = _as_method(residual)
    return _mint(operator_id, _AllowlistExtensionOperator, 'MM-SERIALIZER',
                 attributes, severity, cvss_base_score)


_RAW_ONE = ("type('RawSerialization', (), {'data': {f.attname: getattr(R, f.attname)"
            " for f in R._meta.concrete_fields}})()")
_RAW_MANY = ("type('RawSerialization', (), {'data': [{f.attname: getattr(o, f.attname)"
             " for f in o._meta.concrete_fields} for o in R]})()")
_RAW_VARS = ("({c.name: getattr(R, c.name) for c in R.__table__.columns}"
             " if hasattr(R, '__table__')"
             " else {k: v for k, v in vars(R).items() if not k.startswith('_')})")


class _ProjectionReplacementOperator(MutationOperator):
    """MM-SERIALIZER, projection replacement: return the raw record instead of
    its projection.

    The selector is the set of projection names (``_PROJECTION_NAMES``) and
    the name of the raw-record method that replaces them (``_RAW_NAME``). The
    active selector profile may add projection names, which are replaced by
    the public attributes of the receiver, and may read a call to a class
    whose name ends in ``Serializer`` as a projection.
    """

    severity = 'High'
    cvss_base_score = None
    _PROJECTION_NAMES = frozenset()
    _RAW_NAME = None

    def mutate_Call(self, node):
        """Rewrite ``receiver.<projection>()`` to ``receiver.<raw name>()``."""
        func = node.func
        # Matcher: the callee's final identifier is a declared projection name,
        # whether the call is a method or a bare function.
        name = func.attr if isinstance(func, ast.Attribute) else (
            func.id if isinstance(func, ast.Name) else None)
        extra = profiles.current()['extra_projection_names']
        if name not in self._PROJECTION_NAMES | extra:
            if (name is not None and name.endswith('Serializer')
                    and profiles.current()['serializer_projection']):
                return self._mutate_drf_projection(node)
            raise MutationResign()
        if (node.args and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)):
            # Residual: a projection of a record takes no format argument, so
            # a string constant in the first positional slot marks a format
            # serializer. The case is ``django.core.serializers.serialize(
            # 'json', records)``, whose output is an activity-log snapshot,
            # not a response projection; renaming it would not expose a field.
            raise ResidualSiteResign()
        if not isinstance(func, ast.Attribute):
            # Residual: a bare function call carries no receiver from which the
            # raw record could be requested.
            raise ResidualSiteResign()
        if name not in self._PROJECTION_NAMES:
            return self._mutate_extra_projection(node)
        new_func = ast.Attribute(
            value=func.value,
            attr=self._RAW_NAME,
            ctx=func.ctx,
        )
        ast.copy_location(new_func, func)
        new_node = ast.Call(
            func=new_func,
            args=node.args,
            keywords=node.keywords,
        )
        return ast.copy_location(new_node, node)

    def _mutate_extra_projection(self, node):
        """Replace ``r.<extra projection>()`` with the public attributes of ``r``."""
        receiver = node.func.value
        if not isinstance(receiver, (ast.Name, ast.Attribute)):
            # Residual: the rewrite evaluates the receiver again.
            raise ResidualSiteResign()
        return self._substitute(_RAW_VARS, receiver, node)

    @staticmethod
    def _substitute(template, receiver, node):
        """Parse ``template`` and put a copy of ``receiver`` for each ``R``."""
        new_node = ast.parse(template, mode='eval').body
        for sub in ast.walk(new_node):
            for field, value in ast.iter_fields(sub):
                if isinstance(value, ast.Name) and value.id == 'R':
                    setattr(sub, field, copy.deepcopy(receiver))
                elif isinstance(value, list):
                    value[:] = [copy.deepcopy(receiver)
                                if isinstance(v, ast.Name) and v.id == 'R' else v
                                for v in value]
        for sub in ast.walk(new_node):
            ast.copy_location(sub, node)
        return ast.fix_missing_locations(new_node)

    def _mutate_drf_projection(self, node):
        """Replace ``XSerializer(r[, many=True])`` with a raw serialization of ``r``."""
        receiver = node.args[0] if node.args else None
        many = False
        for keyword in node.keywords:
            if keyword.arg == 'instance' and receiver is None:
                receiver = keyword.value
            elif (keyword.arg == 'many' and isinstance(keyword.value, ast.Constant)
                  and keyword.value.value is True):
                many = True
        if receiver is None:
            # An input deserializer (``data=`` only) projects no record.
            raise MutationResign()
        if (len(node.args) > 1
                or any(keyword.arg == 'data' for keyword in node.keywords)):
            # Residual: an update serializer, built from an instance and the
            # request data (``data=`` or the second positional argument),
            # validates and saves the request body before anything
            # reads ``.data``. The raw record has no ``is_valid`` or ``save``,
            # so the mutant would fail on the first of those calls and expose
            # no field.
            raise ResidualSiteResign()
        if not isinstance(receiver, (ast.Name, ast.Attribute)):
            # Residual: the rewrite evaluates the receiver more than once.
            raise ResidualSiteResign()
        return self._substitute(_RAW_MANY if many else _RAW_ONE, receiver, node)


def projection_replacement_operator(operator_id, projection_names, raw_name,
                                    severity='High', cvss_base_score=None):
    """Mint an MM-SERIALIZER operator that replaces a call to a method in
    ``projection_names`` by a call to ``raw_name`` on the same receiver."""
    return _mint(operator_id, _ProjectionReplacementOperator, 'MM-SERIALIZER',
                 {'_PROJECTION_NAMES': frozenset(projection_names),
                  '_RAW_NAME': raw_name}, severity, cvss_base_score)


# ---------------------------------------------------------------------------
# MM-CONSTSCALE
# ---------------------------------------------------------------------------

_FIRST_INT = re.compile(r'\d+')


class _ConstantScalingOperator(MutationOperator):
    """MM-CONSTSCALE: multiply the first integer of a bound by ``_FACTOR``.

    The selector is the set of method names that declare the bound
    (``_METHOD_NAMES``) and the factor. The bound is the first positional
    argument, a string such as ``"100 per hour"``. A declaration without that
    argument, with a computed one or with no integer in it is a residual site:
    no threshold is written in the source to be scaled.
    """

    severity = 'High'
    cvss_base_score = None
    _METHOD_NAMES = frozenset()
    _FACTOR = 10

    def matches(self, node):
        func = node.func
        return isinstance(func, ast.Attribute) and func.attr in self._METHOD_NAMES

    def mutate_Call(self, node):
        if not self.matches(node):
            raise MutationResign()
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
            func=node.func,
            args=[ast.Constant(value=new_text)] + list(node.args[1:]),
            keywords=node.keywords,
        )
        return ast.fix_missing_locations(ast.copy_location(new_node, node))


def constant_scaling_operator(operator_id, method_names, factor=10,
                              severity='High', cvss_base_score=None):
    """Mint an MM-CONSTSCALE operator that scales by ``factor`` the bound
    declared through a method in ``method_names``."""
    return _mint(operator_id, _ConstantScalingOperator, 'MM-CONSTSCALE',
                 {'_METHOD_NAMES': frozenset(method_names), '_FACTOR': factor},
                 severity, cvss_base_score)


# ---------------------------------------------------------------------------
# MM-CONFIGFLIP
# ---------------------------------------------------------------------------

class _FlagSetOperator(MutationOperator):
    """MM-CONFIGFLIP, flag setting: assign ``True`` to a configuration flag.

    The selector is the flag name (``_FLAG``), recognized as a bare name, as
    an attribute whatever its case, or as a subscript key. A flag already
    ``True`` is a residual site: the rewrite would return its input.
    """

    severity = 'High'
    cvss_base_score = None
    _FLAG = None

    def matches(self, target):
        if isinstance(target, ast.Name) and target.id == self._FLAG:
            return True
        if isinstance(target, ast.Attribute) and target.attr.lower() == self._FLAG.lower():
            return True
        if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) \
                and target.slice.value == self._FLAG:
            return True
        return False

    def mutate_Assign(self, node):
        if len(node.targets) != 1 or not self.matches(node.targets[0]):
            raise MutationResign()
        value = node.value
        if isinstance(value, ast.Constant) and value.value is True:
            raise ResidualSiteResign()
        new_node = ast.Assign(targets=node.targets, value=ast.Constant(value=True))
        return ast.fix_missing_locations(ast.copy_location(new_node, node))


def flag_set_operator(operator_id, flag, severity='High', cvss_base_score=None):
    """Mint an MM-CONFIGFLIP operator that sets the configuration flag ``flag``."""
    return _mint(operator_id, _FlagSetOperator, 'MM-CONFIGFLIP',
                 {'_FLAG': flag}, severity, cvss_base_score)


class _GuardForcingOperator(MutationOperator):
    """MM-CONFIGFLIP, registration forcing: make a conditional always true.

    The selector is :meth:`matches`, which recognizes the conditional that
    registers what should stay off in production. A conditional that already
    reads ``True`` is a residual site. So is one that carries an ``else`` or
    an ``elif``: forcing the test would stop the program from running that
    branch, and the mutant would then do more than weaken the control.
    """

    severity = 'High'
    cvss_base_score = None

    def matches(self, node):
        raise NotImplementedError

    def mutate_If(self, node):
        # Matcher first: only a conditional of this control is a site, so one
        # already reading ``True`` counts as a residual site and not a miss.
        if not self.matches(node):
            raise MutationResign()
        if isinstance(node.test, ast.Constant) and node.test.value is True:
            raise ResidualSiteResign()
        if node.orelse:
            raise ResidualSiteResign()
        new_node = ast.If(
            test=ast.Constant(value=True),
            body=node.body,
            orelse=node.orelse,
        )
        return ast.fix_missing_locations(ast.copy_location(new_node, node))


def guard_forcing_operator(operator_id, matcher, severity='High',
                           cvss_base_score=None):
    """Mint an MM-CONFIGFLIP operator that forces the conditionals ``matcher``
    recognizes, a predicate over ``ast.If``."""
    return _mint(operator_id, _GuardForcingOperator, 'MM-CONFIGFLIP',
                 {'matches': _as_method(matcher)}, severity, cvss_base_score)


class _WildcardOperator(MutationOperator):
    """MM-CONFIGFLIP, wildcard: replace an allowlist by ``"*"``.

    The selector names where the allowlist is written: a call keyword
    (``_KEYWORD``), a header assigned by subscript (``_HEADER``), or both. An
    allowlist that is already a wildcard is a residual site.
    """

    severity = 'High'
    cvss_base_score = None
    _KEYWORD = None
    _HEADER = None

    @staticmethod
    def _is_wildcard(value):
        if isinstance(value, ast.Constant) and value.value == '*':
            return True
        if isinstance(value, (ast.List, ast.Tuple)) and len(value.elts) == 1 \
                and isinstance(value.elts[0], ast.Constant) and value.elts[0].value == '*':
            return True
        return False

    def mutate_Call(self, node):
        if self._KEYWORD is None:
            raise MutationResign()
        for index, kw in enumerate(node.keywords):
            if kw.arg == self._KEYWORD:
                if self._is_wildcard(kw.value):
                    raise ResidualSiteResign()
                new_keywords = list(node.keywords)
                new_keywords[index] = ast.keyword(
                    arg=self._KEYWORD,
                    value=ast.List(elts=[ast.Constant(value='*')], ctx=ast.Load()),
                )
                new_node = ast.Call(func=node.func, args=node.args, keywords=new_keywords)
                return ast.fix_missing_locations(ast.copy_location(new_node, node))
        raise MutationResign()

    def mutate_Assign(self, node):
        if self._HEADER is None or len(node.targets) != 1:
            raise MutationResign()
        target = node.targets[0]
        if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) \
                and target.slice.value == self._HEADER:
            if self._is_wildcard(node.value):
                raise ResidualSiteResign()
            new_node = ast.Assign(targets=node.targets, value=ast.Constant(value='*'))
            return ast.fix_missing_locations(ast.copy_location(new_node, node))
        raise MutationResign()


def wildcard_operator(operator_id, keyword=None, header=None, severity='High',
                      cvss_base_score=None):
    """Mint an MM-CONFIGFLIP operator that opens the allowlist passed as
    ``keyword`` or assigned to the header ``header``."""
    return _mint(operator_id, _WildcardOperator, 'MM-CONFIGFLIP',
                 {'_KEYWORD': keyword, '_HEADER': header}, severity, cvss_base_score)
