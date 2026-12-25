"""The sec-ioco security oracle.

Operationalizes the formal kill criterion of the thesis, the ``sec-ioco``
conformance relation of its formal-framework section. A mutant is killed when,
after a request the secure baseline also answers, it GRANTS or EXPOSES more than
the baseline.

The oracle turns an HTTP response pair into a security verdict, independently of
the unit-test pass/fail signal. It is the executable form of the kill condition
``x in Forb_s(sigma)`` and is meant to be applied wherever ``(status, body)``
observables are available: the test-based arm, an HTTP probe, or a recorded
campaign. It does not replace the engine's killed/survived classification; it
re-types that raw difference through the security observation ``gamma`` and the
permissiveness order ``<=_sec`` so that only over-grant and over-exposure count
as a kill.

Definitions follow the formal section:

- ``gamma`` maps a response to ``(decision, exposed-field-set)`` with the
  decision lattice ``D = {deny < grant}``;
- ``(d1, E1) <=_sec (d2, E2)`` holds iff ``(d1 = grant => d2 = grant)`` and
  ``E1`` is a subset of ``E2``;
- ``Forb_s(sigma)`` is the set of outputs that no baseline observable dominates;
- a mutant is of interest (killed) iff some output lands in ``Forb_s``.
"""

import json
from enum import Enum

# Decision lattice D = {deny < grant}; quiescence (no output) is bottom = deny.
DENY = 0
GRANT = 1

#: Default privileged field names. Override per subject via ``privileged_fields``.
DEFAULT_PRIVILEGED_FIELDS = frozenset({
    'password', 'password_hash', 'pwd', 'ssn', 'secret',
    'internal_api_key', 'api_key', 'token', 'is_admin', 'role',
    'internal_id', 'private_notes',
})


class Mode(Enum):
    """The (non-exhaustive) sub-taxonomy of a sec-ioco non-conformance witness."""

    CONFORMANT = 'conformant'    # mutant <=_sec baseline: not a kill
    OVER_GRANT = 'A'             # decision flips deny -> grant
    OVER_EXPOSE = 'B'            # exposed-field set grows on a grant
    DENY_WITH_EXPOSURE = 'C'     # a deny that nonetheless leaks a field


def decision(status):
    """The ``gamma`` decision coordinate of a status code (``None`` = quiescence).

    A two-case split on the status class, so the map is **total**: every response
    an implementation can emit has an image, not only the 401, 403 and 429 the
    access controls raise. That matters because the permissiveness order and the
    forbidden set both quantify over these images, and a crashing mutant answers
    with the 4xx and 5xx an enumerated definition would leave undefined.

    Reading every non-2xx as ``DENY`` is conservative and costs one case: a mutant
    answering 3xx where the baseline answered 2xx reads as *less* permissive and is
    never a kill on the decision coordinate, even if the redirect target discloses
    the resource. See the security-observation subsection of the formal framework.
    """
    if status is None:
        return DENY              # quiescence delta = bottom = (deny, {})
    if 200 <= status < 300:
        return GRANT
    return DENY


def _field_names(body):
    """The set of field names served in a response body (dict or JSON string)."""
    if body is None:
        return frozenset()
    if isinstance(body, str):
        try:
            body = json.loads(body)
        except (ValueError, TypeError):
            return frozenset()
    names = set()

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                names.add(key)
                walk(value)
        elif isinstance(node, (list, tuple)):
            for item in node:
                walk(item)

    walk(body)
    return frozenset(names)


def exposed(body, privileged_fields=DEFAULT_PRIVILEGED_FIELDS):
    """The ``gamma`` exposed-field coordinate: the privileged field names served."""
    return _field_names(body) & frozenset(privileged_fields)


def observe(status, body, privileged_fields=DEFAULT_PRIVILEGED_FIELDS):
    """``gamma`` : ``(status, body)`` to ``(decision, exposed-field-set)``."""
    return (decision(status), exposed(body, privileged_fields))


def leq_sec(lower, upper):
    """The permissiveness order: ``lower <=_sec upper`` ("at most as permissive")."""
    (d1, e1), (d2, e2) = lower, upper
    return (d1 != GRANT or d2 == GRANT) and e1 <= e2


def is_forbidden(mutant_obs, baseline_obs):
    """Whether ``mutant_obs`` lands in ``Forb_s``: not dominated by the baseline."""
    return not leq_sec(mutant_obs, baseline_obs)


def classify(baseline_obs, mutant_obs):
    """The sec-ioco verdict and, when a kill, its mode (A / B / C)."""
    if leq_sec(mutant_obs, baseline_obs):
        return Mode.CONFORMANT
    (d_base, _), (d_mut, _) = baseline_obs, mutant_obs
    if d_mut == GRANT and d_base == DENY:
        return Mode.OVER_GRANT
    if d_mut == GRANT:
        return Mode.OVER_EXPOSE
    return Mode.DENY_WITH_EXPOSURE


def verdict(baseline, mutant, privileged_fields=DEFAULT_PRIVILEGED_FIELDS):
    """Classify a ``(status, body)`` response pair end to end.

    ``baseline`` and ``mutant`` are ``(status, body)`` tuples; ``status`` is an
    int or ``None`` (quiescence), ``body`` is a dict, a JSON string, or ``None``.
    Returns a :class:`Mode`.
    """
    base_obs = observe(*baseline, privileged_fields=privileged_fields)
    mutant_obs = observe(*mutant, privileged_fields=privileged_fields)
    return classify(base_obs, mutant_obs)


def is_kill(baseline, mutant, privileged_fields=DEFAULT_PRIVILEGED_FIELDS):
    """Whether the mutant is a sec-ioco kill (it grants or exposes more)."""
    return verdict(baseline, mutant, privileged_fields) is not Mode.CONFORMANT
