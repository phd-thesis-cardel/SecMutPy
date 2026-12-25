"""Selector profiles: the framework idioms the authorization selectors read.

A profile fixes the closed lists behind the selectors of MO-API1-01
and MO-API5-01: which decorator names are role checks, which
expressions denote the authenticated principal, which tokens name an
ownership relation, which words name a role or a permission, and which
statements deny access. The operators do not change between profiles; only
the idioms they recognize do.

``flask`` is the default and holds the lists the catalog was evaluated
with, so a run that does not name a profile reproduces the bank verdicts.
The active profile is module state, read at match time.
"""

_FLASK = {
    # Callables that check a role when a framework injects them with
    # ``Depends(...)``. Empty where roles are attached by decorator.
    'role_dependencies': frozenset(),
    'role_decorators': frozenset({
        'admin_required', 'admin_only', 'admins_only', 'role_required',
        'roles_required', 'requires_role', 'requires_roles',
        'permission_required', 'permissions_required', 'has_role',
        'has_permission', 'has_access', 'has_access_api',
    }),
    'principal_exprs': (
        'current_user', 'current_identity', 'g.user', 'g.current_user',
        'request.user', 'session.user', 'auth.user', 'flask_login.current_user',
    ),
    # Matched on whole identifier words, never on substrings.
    'ownership_tokens': ('owner', 'owns', 'created_by', 'author', 'belongs_to'),
    # A bare name ending in one of these is what the principal must hold,
    # not a resource.
    'permission_words': frozenset({
        'permission', 'permissions', 'perm', 'perms', 'role', 'roles',
    }),
    # Where a ``fields`` list counts as a response allowlist. Flask code
    # projects a row through a local tuple; Django REST framework declares
    # the allowlist in a class body, and a local ``fields`` there is
    # something else (search lookups, column names).
    'allowlist_in_class_only': False,
    'deny_exceptions': frozenset({
        'Forbidden', 'Unauthorized', 'PermissionDenied', 'NotAuthorized',
    }),
    # ``fastapi.status`` / ``starlette.status`` constants that carry a denial.
    'deny_status_prefixes': ('HTTP_401', 'HTTP_403'),
    'abort_codes': frozenset({401, 403}),
    'return_denial': False,
    # Exceptions that deny by concealment (404) only under an ownership predicate.
    'conceal_exceptions': frozenset(),
    # MO-API3-03 also matches ``XSerializer(obj)``, the Django REST projection.
    'serializer_projection': False,
    # Callees whose ``return <helper>(...)`` denies access, bare or dotted.
    'deny_helpers': frozenset(),
    # Projection methods MO-API3-03 matches beyond its own list; the mutant
    # replaces the call with the public attributes of the receiver.
    'extra_projection_names': frozenset(),
}


def _extend(base, **changes):
    profile = dict(base)
    profile.update(changes)
    return profile


PROFILES = {
    'flask': _FLASK,
    # Flask-AppBuilder guards API endpoints with ``@protect()``.
    'fab': _extend(_FLASK, role_decorators=_FLASK['role_decorators'] | {'protect'}),
    # Django REST framework sets roles through ``permission_classes`` and
    # denies with ``return Response(..., status=HTTP_403_FORBIDDEN)``.
    'drf': _extend(_FLASK,
                   role_decorators=_FLASK['role_decorators'] | {'permission_classes'},
                   return_denial=True, serializer_projection=True,
                   allowlist_in_class_only=True,
                   conceal_exceptions=frozenset({'NotFound', 'Http404'})),
    # FastAPI places the role check in a ``Depends()`` injection: a parameter
    # of the handler or an element of the route's ``dependencies`` list.
    'fastapi': _extend(_FLASK, role_dependencies=frozenset({
        'RoleChecker', 'RolesChecker', 'RolesBasedAuthChecker',
        'PermissionChecker', 'PermissionsChecker',
        'require_role', 'require_roles', 'requires_role', 'requires_roles',
        'require_permission', 'require_permissions', 'require_admin',
        'role_required', 'admin_required', 'has_role', 'has_permission',
        'get_current_admin', 'get_current_active_admin',
        'get_current_superuser', 'get_current_active_superuser',
    })),
    # Flask applications such as miguelgrinberg/flasky deny with
    # ``return forbidden(...)`` and project with ``obj.to_json()``.
    'flask-ext': _extend(_FLASK,
                         deny_helpers=frozenset({'forbidden', 'unauthorized'}),
                         extra_projection_names=frozenset({'to_json'})),
}

_active = 'flask'


def names():
    """Profile names, sorted."""
    return sorted(PROFILES)


def activate(name):
    """Make ``name`` the active profile."""
    global _active
    if name not in PROFILES:
        raise ValueError('Unknown selector profile {!r}; choose one of: {}'
                         .format(name, ', '.join(names())))
    _active = name


def active():
    """Name of the active profile."""
    return _active


def current():
    """Slot dictionary of the active profile."""
    return PROFILES[_active]
