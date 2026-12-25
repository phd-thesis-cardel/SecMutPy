"""Raw response serializer operator (MO-API3-03)."""

import ast
import copy

from mutpy.operators.base import (
    MutationOperator, MutationResign, ResidualSiteResign,
)
from mutpy.operators.security import profiles

_RAW_ONE = ("type('RawSerialization', (), {'data': {f.attname: getattr(R, f.attname)"
            " for f in R._meta.concrete_fields}})()")
_RAW_MANY = ("type('RawSerialization', (), {'data': [{f.attname: getattr(o, f.attname)"
             " for f in o._meta.concrete_fields} for o in R]})()")
_RAW_VARS = ("({c.name: getattr(R, c.name) for c in R.__table__.columns}"
             " if hasattr(R, '__table__')"
             " else {k: v for k, v in vars(R).items() if not k.startswith('_')})")


class RawSerializer(MutationOperator):
    """MO-API3-03 — replace a projection method call with a raw-record call.

    - **OWASP Mapping.** API3:2023 (Broken Object Property Level
      Authorization).
    - **Vulnerability Simulated.** The endpoint returns the raw
      database record with all columns instead of a projected DTO,
      exposing sensitive internal fields.
    - **Precondition.** The endpoint handler applies a projection
      method (e.g., ``to_dto()``, ``serialize()``) on a model
      receiver before returning the response. Residual guard: the call
      must be a method call on a receiver, since a bare function call
      carries no receiver from which the raw record could be requested.
      A call whose first positional argument is a string constant is also a
      residual site under every profile, since a record projection takes no
      format argument; ``serializers.serialize('json', records)`` is a
      format serializer of ``django.core.serializers``.
      Under the ``drf`` selector profile the matcher also accepts the Django
      REST projection ``XSerializer(r)`` or ``XSerializer(r, many=True)``,
      whose receiver must be a name or an attribute.
      A serializer that also receives the request data, as ``data=`` or as
      its second positional argument, is an update serializer and a
      residual site: the handler validates and saves through it, which the
      raw record cannot do.
    - **Mutation Rule.** Replace the projection method on the call site
      with the unfiltered serialization method of the same receiver,
      preserving arguments: ``r.to_dto()`` becomes ``r.to_dict()``. The
      rewrite substitutes one method name for another rather than
      applying the identity; the mutant still serializes the record, and
      what changes is that it serializes every column. Under ``drf`` the
      serializer call becomes an object whose ``.data`` holds every concrete
      column of the same receiver, read through ``_meta.concrete_fields``.
      Under ``flask-ext`` the matcher also accepts the names in
      ``extra_projection_names`` (``to_json``), and a call matched only by
      that slot is replaced with a column dictionary of the receiver,
      ``({c.name: getattr(r, c.name) for c in r.__table__.columns} if
      hasattr(r, '__table__') else {k: v for k, v in vars(r).items() if not
      k.startswith('_')})``. Models written for these applications, flasky
      among them, define ``to_json`` without ``to_dict``, so renaming the
      method would raise ``AttributeError`` and the mutant would die on a
      server error rather than on the oracle. A mapped model is read through
      its table columns with ``getattr``, which reloads the attributes that
      Flask-SQLAlchemy expires on ``db.session.commit()``; ``vars(r)`` does
      not trigger that reload, so after a commit it returns an empty
      dictionary and the mutant would die on an empty body rather than on
      the exposed columns. ``__table__.columns`` holds the columns alone,
      without relationships or private state. A receiver without
      ``__table__`` keeps the public attribute dictionary, whose underscore
      filter drops private state. Either branch is the unfiltered
      serialization of the same receiver, so the ``MM-SERIALIZER`` kernel is
      unchanged. The receiver must be a name or an attribute, since the
      rewrite evaluates it more than once; any other receiver is a residual
      site.
    - **Code Construct.** MM-SERIALIZER, in its projection-replacement
      rewrite.
    - **Severity.** Medium (CVSS 6.5). Exposes internal fields;
      severity escalates if combined with BOLA.

    The operator is one of the six catalog entries that argue *intrinsic
    novelty* against prior code-level security mutation catalogs: the
    rewrite acts on the function applied inside an action body, not on a
    guard, a decorator or a configuration constant.
    """

    severity = 'Medium'
    cvss_base_score = 6.5

    _PROJECTION_NAMES = frozenset({
        'to_dto',
        'to_schema',
        'serialize',
        'as_dto',
        'as_dict_safe',
        'to_safe_dict',
        'to_response',
        'to_public',
        'to_public_dict',
    })

    _RAW_NAME = 'to_dict'

    def mutate_Call(self, node):
        """Rewrite ``receiver.<projection>()`` to ``receiver.to_dict()``."""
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

    @classmethod
    def name(cls):
        return 'MO-API3-03'
