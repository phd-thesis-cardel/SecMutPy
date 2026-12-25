"""Distinguishing witnesses for the first-order operators.

For each first-order operator the catalog gives an *expected oracle* (field 8):
a request together with the response the secure baseline returns and the one a
test that kills the mutant observes. Read as a ``(baseline, mutant)`` response
pair, that oracle is a distinguishing witness, a member of ``SecFB^s``, so the
existence of a witness shows the mutant is not security-equivalent by
construction (it is of interest, by the killability corollary of the
completeness theorem). The witnesses are derived from the OWASP
API Security Top 10 threat descriptions, the attack each class names, not from
the mutation rules, so they are an independent ground truth for the kill
criterion.

Nine operators have a witness in the untimed response fragment that
:mod:`mutpy.operators.security.kill_oracle` decides directly from
``(status, body)``. Four live in an extension and are recorded with their
fragment:

- ``MO-API4-01`` (rate limiting): a 2xx after more than K requests within a
  window is a timed over-grant, decided by sec-tioco, not the untimed observable.
- ``MO-API8-02`` (CORS): the over-grant is the ``Access-Control-Allow-Origin``
  header, which ``gamma`` folds into the decision; it is a header witness.
- ``MO-API2-02`` (password hashing): the witness is the stored hash, a unit
  oracle, not an HTTP response.
- ``MO-API10-01`` (outbound TLS): the witness is at the outbound interface and is
  not visible from a client request.
"""

from mutpy.operators.security.kill_oracle import Mode

# Fragment of the formal framework each witness lives in.
RESPONSE = 'response'   # untimed sec-ioco, decided from (status, body)
TIMED = 'timed'         # sec-tioco (a count or freshness bound within a window)
HEADER = 'header'       # the over-grant is carried in a response header
UNIT = 'unit'           # a unit oracle (e.g., the stored hash), not a response
OUTBOUND = 'outbound'   # the outbound interface, not visible from a client

# id, OWASP category, the attack request, the baseline and mutant (status, body)
# observables (for the response fragment), the expected sec-ioco mode, and the
# fragment. ``baseline``/``mutant`` are None where the witness is not an HTTP
# response pair. ``mode`` is None outside the response fragment: the kill modes
# are defined on the inbound response only.
FOM_WITNESSES = [
    {'id': 'MO-API1-01', 'owasp': 'API1',
     'request': "GET another user's resource",
     'baseline': (403, None), 'mutant': (200, {'order_id': 7, 'owner_id': 2}),
     'mode': Mode.OVER_GRANT, 'fragment': RESPONSE},
    {'id': 'MO-API2-01', 'owasp': 'API2',
     'request': 'request with a forged-signature token',
     'baseline': (401, None), 'mutant': (200, {'data': 'x'}),
     'mode': Mode.OVER_GRANT, 'fragment': RESPONSE},
    {'id': 'MO-API2-02', 'owasp': 'API2',
     'request': 'register, then inspect the stored hash',
     'baseline': None, 'mutant': None, 'mode': None, 'fragment': UNIT},
    {'id': 'MO-API3-01', 'owasp': 'API3',
     'request': 'GET own resource',
     'baseline': (200, {'id': 1, 'name': 'a'}),
     'mutant': (200, {'id': 1, 'name': 'a', 'is_admin': True}),
     'mode': Mode.OVER_EXPOSE, 'fragment': RESPONSE},
    {'id': 'MO-API3-03', 'owasp': 'API3',
     'request': 'GET own resource',
     'baseline': (200, {'id': 1, 'name': 'a', 'email': 'a@x'}),
     'mutant': (200, {'id': 1, 'name': 'a', 'email': 'a@x', 'password_hash': 'h'}),
     'mode': Mode.OVER_EXPOSE, 'fragment': RESPONSE},
    {'id': 'MO-API4-01', 'owasp': 'API4',
     'request': 'K+1 requests within the window',
     'baseline': (429, None), 'mutant': (200, {'ok': True}),
     'mode': None, 'fragment': TIMED},
    {'id': 'MO-API5-01', 'owasp': 'API5',
     'request': 'regular user calls the admin endpoint',
     'baseline': (403, None), 'mutant': (200, {'panel': 'admin'}),
     'mode': Mode.OVER_GRANT, 'fragment': RESPONSE},
    {'id': 'MO-API6-01', 'owasp': 'API6',
     'request': 'automated client without a CAPTCHA token',
     'baseline': (403, None), 'mutant': (200, {'booking': 1}),
     'mode': Mode.OVER_GRANT, 'fragment': RESPONSE},
    {'id': 'MO-API7-01', 'owasp': 'API7',
     'request': "request a 'file:///etc/passwd' URL",
     'baseline': (400, None), 'mutant': (200, {'fetched': 'root:x:0:0'}),
     'mode': Mode.OVER_GRANT, 'fragment': RESPONSE},
    {'id': 'MO-API8-01', 'owasp': 'API8',
     'request': 'trigger a server error',
     'baseline': (500, None), 'mutant': (500, {'internal_id': 5}),
     'mode': Mode.DENY_WITH_EXPOSURE, 'fragment': RESPONSE},
    {'id': 'MO-API8-02', 'owasp': 'API8',
     'request': "preflight with 'Origin: https://evil.com'",
     'baseline': None, 'mutant': None, 'mode': None, 'fragment': HEADER},
    {'id': 'MO-API9-02', 'owasp': 'API9',
     'request': "GET '/api/debug/env' in production",
     'baseline': (404, None), 'mutant': (200, {'env': 'prod', 'api_key': 'k'}),
     'mode': Mode.OVER_GRANT, 'fragment': RESPONSE},
    {'id': 'MO-API10-01', 'owasp': 'API10',
     'request': 'outbound call to an invalid-TLS upstream',
     'baseline': None, 'mutant': None, 'mode': None, 'fragment': OUTBOUND},
]

#: The witnesses the untimed security oracle decides directly from (status, body).
RESPONSE_WITNESSES = [w for w in FOM_WITNESSES if w['fragment'] == RESPONSE]
