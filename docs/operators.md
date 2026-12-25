# First-order operators (FOMs)

The catalog ships **13 first-order operators**, at least one per OWASP API
Security Top 10 (2023) category, so OWASP Coverage Breadth = 1.0. Each operator
is an AST visitor that injects exactly one vulnerability class; on a match it
emits one mutant, otherwise it resigns. The nine-field formal specification of
each belongs to the catalog specification; this page documents what the
**code** does.

Severity is CVSS-aligned and feeds the Weighted Mutation Score (see
[architecture.md](architecture.md) §4). Literature support for each design
decision (the AST rewrite, the OWASP mapping, the comparison against prior
catalogs) is collected in [literature-support.md](literature-support.md).

## Summary

| ID | Class | File | OWASP | Code construct | Visitor | Severity |
|----|-------|------|-------|----------------|---------|----------|
| `MO-API1-01` | `BrokenObjectLevelAuthorization` | `authorization.py` | API1 BOLA | predicate/guard removal | `mutate_If` | Critical |
| `MO-API2-01` | `JwtSignatureRemoval` | `authentication.py` | API2 Auth | API-call argument flip | `mutate_Call` | Critical |
| `MO-API2-02` | `WeakPasswordHashing` | `authentication.py` | API2 Auth | API-call substitution | `mutate_Call` | High |
| `MO-API3-01` | `PrivilegedFieldExposure` | `property_exposure.py` | API3 BOPLA | serializer-allowlist expansion | `mutate_Assign` | High |
| `MO-API3-03` | `RawSerializer` | `raw_serializer.py` | API3 BOPLA | serializer/projection rewrite | `mutate_Call` | Medium |
| `MO-API4-01` | `RateLimitWeakening` | `resource.py` | API4 Resource | numeric-constant scaling | `mutate_Call` | High |
| `MO-API5-01` | `BrokenFunctionLevelAuthorization` | `authorization.py` | API5 BFLA | decorator or dependency deletion | `mutate_Function*` | Critical |
| `MO-API6-01` | `BotDetectionRemoval` | `business_flow.py` | API6 Business flow | decorator deletion | `mutate_Function*` | High |
| `MO-API7-01` | `UrlSchemeValidationRemoval` | `ssrf.py` | API7 SSRF | predicate/guard removal | `mutate_If` | Critical |
| `MO-API8-01` | `DebugModeEnable` | `misconfig.py` | API8 Misconfig | config-flag flip | `mutate_Assign` | Medium |
| `MO-API8-02` | `CorsWildcard` | `misconfig.py` | API8 Misconfig | config/header rewrite | `mutate_Call`/`mutate_Assign` | High |
| `MO-API9-02` | `DebugEndpointExposure` | `inventory.py` | API9 Inventory | route-registration flip | `mutate_If` | Critical |
| `MO-API10-01` | `TlsVerificationRemoval` | `unsafe_consumption.py` | API10 Unsafe consumption | API-call argument flip | `mutate_Call` | High |

---

## MO-API1-01 — Broken Object Level Authorization (BOLA)

- **Class / file.** `BrokenObjectLevelAuthorization` · `authorization.py` · `mutate_If`.
- **Vulnerability.** The handler returns a resource without checking that the
  caller owns it.
- **Precondition.** An `if` statement with no `else`, whose body contains a
  denial: `abort(401)` / `abort(403)`, `raise Forbidden/Unauthorized/
  PermissionDenied/NotAuthorized(...)`, or `raise HTTPException(...)` (FastAPI
  or Starlette) whose `status_code` keyword or first positional argument is
  401 or 403, as an integer or as a `status.HTTP_401*` / `status.HTTP_403*`
  constant. A denial bound to a name and raised by the name
  (`credentials_exception = HTTPException(...)` ... `raise credentials_exception`)
  is not followed to its binding; the predicate reads the statement and stops
  there (decision of 2026-09-05). The predicate must also either name an
  ownership relation or relate the authenticated principal to a resource.
  Ownership tokens (`owner`, `owns`, `created_by`, `author`, `belongs_to`)
  match whole words of an identifier or string, so `owner_id` and `ownerId`
  match and `is_authorized` does not.
- **Rule.** Replace the whole `If` node with `pass` — the ownership guard is
  deleted.
- **Resigns when.** The `if` has an `else`; its body contains no recognized
  denial statement; or the predicate is a role or permission guard with no
  resource operand. Class and constant names (`Role.ADMIN`, `ALLOWED_ROLES`),
  the bare name of a called function and a bare name ending in `permission`,
  `perm` or `role`, singular or plural, are not resources. The operator
  declines `current_user.can(permission)` and mutates a guard on
  `request.user.has_perm('app.view', obj=doc)`.
- **Severity.** Critical.

## MO-API2-01 — JWT signature removal

- **Class / file.** `JwtSignatureRemoval` · `authentication.py` · `mutate_Call`.
- **Vulnerability.** A forged token is accepted because the signature is not verified.
- **Precondition.** A `*.decode(...)` call that is either `jwt.decode(...)` or
  carries an `algorithms=` keyword, and does **not** already pass an `options=`
  keyword.
- **Rule.** Append `options={"verify_signature": False}` to the call.
- **Resigns when.** The callee attribute is not `decode`; it is neither a `jwt`
  receiver nor has `algorithms=`; or an `options=` keyword is already present.
- **Severity.** Critical.

## MO-API2-02 — Weak password hashing

- **Class / file.** `WeakPasswordHashing` · `authentication.py` · `mutate_Call`.
- **Vulnerability.** A credential is stored without hashing.
- **Precondition.** A call to one of `generate_password_hash`, `hash_password`,
  `make_password`, `hashpw` (by bare name or attribute) with at least one
  positional argument.
- **Rule.** Replace the whole call with its **first argument** (the plaintext),
  i.e. the hashing step is bypassed.
- **Resigns when.** The callee name is not a known hasher, or the call has no
  positional arguments.
- **Severity.** High. *(In the lineage of the UWMD operator of Loise et al. (2017).)*

## MO-API3-01 — Privileged field exposure (mass assignment)

- **Class / file.** `PrivilegedFieldExposure` · `property_exposure.py` · `mutate_Assign`.
- **Vulnerability.** A serializer/schema allowlist is widened to leak privileged fields.
- **Precondition.** A single-target assignment to a name/attribute called
  `fields`, whose value is a tuple or list **of string constants only**.
- **Rule.** Append the privileged names `is_admin`, `password_hash` (those not
  already present) to the allowlist.
- **Resigns when.** Multiple targets; the target is not `fields`; the value is
  not a tuple/list; any element is not a string constant; both privileged
  fields are already present; the allowlist sits in a nested `class Meta`
  that binds `model` or inherits from another `Meta`; it sits in the body
  of a class whose base name ends in `Admin`, `Inline`, `Form` or `View`; the
  list is empty; or, under the `drf` profile, it sits outside a class body.
- **Severity.** High.

## MO-API3-03 — Raw response serializer

- **Class / file.** `RawSerializer` · `raw_serializer.py` · `mutate_Call`.
- **Vulnerability.** The endpoint returns the full raw record instead of a
  projected DTO, leaking internal fields.
- **Precondition.** A method call `receiver.<projection>()` where `<projection>`
  is one of: `to_dto`, `to_schema`, `serialize`, `as_dto`, `as_dict_safe`,
  `to_safe_dict`, `to_response`, `to_public`, `to_public_dict`.
- **Rule.** Rewrite the method name to `to_dict` (identity over the record):
  `π(r) ↦ id(r)`. Receiver, args and kwargs are preserved.
- **Resigns when.** The callee is not an attribute access, or its name is not in
  the projection set. Under `drf`, a serializer that also receives the request data, as `data=` or
  as its second positional argument, is a
  residual site, since the handler validates and saves through it.
- **Severity.** Medium (CVSS 6.5). One of the catalog entries that argue
  intrinsic novelty (it rewrites the function *inside an action body*, not the
  transition graph).

## MO-API4-01 — Rate-limit weakening

- **Class / file.** `RateLimitWeakening` · `resource.py` · `mutate_Call`.
- **Vulnerability.** A rate limit is loosened so resource-exhaustion abuse is undetected.
- **Precondition.** A `*.limit(...)` call whose first argument is a string
  constant containing an integer (e.g. `limiter.limit("100 per hour")`).
- **Rule.** Multiply the first integer in the string by 10 (`"100 per hour"` →
  `"1000 per hour"`), preserving the rest of the string and other args.
- **Resigns when.** The callee attribute is not `limit`; there is no first arg;
  the arg is not a string constant; or it contains no integer.
- **Severity.** High.

## MO-API5-01 — Broken Function Level Authorization (BFLA)

- **Class / file.** `BrokenFunctionLevelAuthorization` (a
  `_DecoratorRemovalOperator`) · `authorization.py` · `mutate_FunctionDef` /
  `mutate_AsyncFunctionDef`.
- **Vulnerability.** A privileged endpoint loses its role/permission gate.
- **Precondition.** The function has a decorator whose final identifier is one
  of: `admin_required`, `admin_only`, `role_required`, `roles_required`,
  `requires_role`, `requires_roles`, `permission_required`,
  `permissions_required`, `has_role`, `has_permission`. Under the `fastapi`
  selector profile the function may instead receive the role check by
  dependency injection: a parameter whose default or `Annotated` annotation
  is `Depends(c)`, or an element `Depends(c)` of the `dependencies=[...]` list
  of one of its decorators, where the final identifier of `c` is a role
  dependency of the profile (`RoleChecker`, `RolesBasedAuthChecker`,
  `require_admin`, `get_current_active_superuser` and the others the profile
  lists).
- **Rule.** Delete one matching decorator, or delete one injected role check:
  the parameter that carries it, with its default, or the element of the
  `dependencies` list. Each matching decorator and each injected role check
  is its own site and yields its own mutant.
- **Resigns when.** No decorator and no injected dependency matches. A
  parameter whose name the function body reads is a residual site: without
  the parameter that name is unbound, and the mutant would fail on the read
  and weaken nothing.
- **Severity.** Critical.

## MO-API6-01 — Bot/CAPTCHA detection removal

- **Class / file.** `BotDetectionRemoval` (a `_DecoratorRemovalOperator`) ·
  `business_flow.py` · `mutate_FunctionDef` / `mutate_AsyncFunctionDef`.
- **Vulnerability.** A sensitive business flow loses its anti-automation guard.
- **Precondition.** A decorator named one of: `require_captcha_verification`,
  `require_captcha`, `captcha_required`, `verify_captcha`, `recaptcha_required`,
  `bot_protection`, `anti_bot`.
- **Rule.** Delete the first matching decorator.
- **Resigns when.** No decorators, or none match.
- **Severity.** High.

## MO-API7-01 — URL scheme validation removal (SSRF)

- **Class / file.** `UrlSchemeValidationRemoval` · `ssrf.py` · `mutate_If`.
- **Vulnerability.** An outbound fetch accepts an arbitrary URL scheme (SSRF).
- **Precondition.** An `if` with no `else`, whose **test mentions a `scheme`**
  identifier/attribute and whose **body raises or aborts**; or whose test is
  `x.startswith(...)`, negated or not, whose body raises, aborts or returns a
  4xx status, and whose `x` is later the URL of an outbound call in the same
  function without being rebound.
- **Rule.** Replace the `If` node with `pass` — the URL validation guard is deleted.
- **Resigns when.** The `if` has an `else`, or it meets neither form of the
  precondition.
- **Severity.** Critical.

## MO-API8-01 — Debug mode enable

- **Class / file.** `DebugModeEnable` · `misconfig.py` · `mutate_Assign`.
- **Vulnerability.** Verbose error mode (stack traces) is turned on in production.
- **Precondition.** A single-target assignment whose target is a `DEBUG` name,
  a `*.debug` attribute, or a `[...]['DEBUG']` subscript, and whose current
  value is not already `True`.
- **Rule.** Set the value to `True`.
- **Resigns when.** Multiple targets; the target is not a recognized debug flag;
  or it is already `True`.
- **Severity.** Medium.

## MO-API8-02 — CORS wildcard

- **Class / file.** `CorsWildcard` · `misconfig.py` · `mutate_Call` and `mutate_Assign`.
- **Vulnerability.** The CORS origin allowlist is opened to `*`.
- **Precondition.** Either a call with an `origins=` keyword (e.g. `CORS(app,
  origins=[...])`), or an assignment to an
  `...['Access-Control-Allow-Origin']` header, in each case not already a wildcard.
- **Rule.** Replace the allowlist with `['*']` (call) or `'*'` (header).
- **Resigns when.** No `origins=` keyword / non-matching header target, or the
  value is already a wildcard.
- **Severity.** High.

## MO-API9-02 — Debug endpoint exposure

- **Class / file.** `DebugEndpointExposure` · `inventory.py` · `mutate_If`.
- **Vulnerability.** A development-only debug endpoint is registered in production.
- **Precondition.** An `if` whose test is not already the constant `True` and
  whose body **registers a debug route** (a call whose name contains `debug`
  together with `regist`/`route`).
- **Rule.** Replace the guard test with `True`, so the debug route is always registered.
- **Resigns when.** The test is already `True`, or the body does not register a
  debug route.
- **Severity.** Critical.

## MO-API10-01 — TLS verification removal

- **Class / file.** `TlsVerificationRemoval` · `unsafe_consumption.py` · `mutate_Call`.
- **Vulnerability.** An outbound API call disables certificate verification.
- **Precondition.** A call with a `verify=True` keyword.
- **Rule.** Flip it to `verify=False`.
- **Resigns when.** No `verify=True` keyword is present.
- **Severity.** High.

---

## Code constructs

The catalog deliberately reuses a small set of **code constructs** so that an
operator is readable as a generic source edit, independent of its OWASP category.
This is the substrate for the *meta-operator* `M_τ(σ)` (a parametrized
edit of construct `τ` instantiated by a control selector `σ`):

| Construct | Operators |
|-----------|-----------|
| predicate/guard removal | `MO-API1-01`, `MO-API7-01` |
| decorator deletion | `MO-API5-01`, `MO-API6-01` |
| API-call argument flip | `MO-API2-01`, `MO-API10-01` |
| API-call substitution | `MO-API2-02` |
| serializer rewrite/expansion | `MO-API3-01`, `MO-API3-03` |
| numeric-constant scaling | `MO-API4-01` |
| config-flag / route-registration flip | `MO-API8-01`, `MO-API9-02` |
| config/header rewrite | `MO-API8-02` |

### Kernel families in the engine

The engine groups those constructs into six kernel families that comprise
twelve rewrites. Each rewrite is one base class of
`mutpy/operators/security/base.py`. The base class holds the visitor, and an
operator states a selector: the matcher that recognizes the sites of one
control, the residual guard that declines the sites the rewrite cannot weaken,
and the values the rewrite writes. No catalog operator declares a
`mutate_<NodeType>` visitor of its own.

| Family | Rewrite | Factory | Catalog operators |
|--------|---------|---------|-------------------|
| `MM-GUARD` | delete a rejecting conditional | `guard_removal_operator` | `MO-API1-01`, `MO-API7-01` |
| `MM-DECORATOR` | drop a decorator | `decorator_removal_operator` | `MO-API5-01`, `MO-API6-01` |
| `MM-DECORATOR` | drop an injected dependency | `dependency_removal_operator` | `MO-API5-01` |
| `MM-APICALL` | insert a keyword | `keyword_insertion_operator` | `MO-API2-01` |
| `MM-APICALL` | set a keyword | `keyword_flip_operator` | `MO-API10-01` |
| `MM-APICALL` | lift an argument out of the call | `argument_lift_operator` | `MO-API2-02` |
| `MM-SERIALIZER` | extend an allowlist literal | `allowlist_extension_operator` | `MO-API3-01` |
| `MM-SERIALIZER` | replace a projection | `projection_replacement_operator` | `MO-API3-03` |
| `MM-CONSTSCALE` | scale a numeric bound | `constant_scaling_operator` | `MO-API4-01` |
| `MM-CONFIGFLIP` | set a flag | `flag_set_operator` | `MO-API8-01` |
| `MM-CONFIGFLIP` | force a registration guard | `guard_forcing_operator` | `MO-API9-02` |
| `MM-CONFIGFLIP` | replace an allowlist by a wildcard | `wildcard_operator` | `MO-API8-02` |

A factory mints an operator for a control the catalog does not cover from a
selector value, with no operator class and no rewrite written for it. The
operator below clears the `httponly` flag of a session cookie:

```python
from mutpy.operators.security.base import keyword_flip_operator

CookieHttpOnlyRemoval = keyword_flip_operator(
    'MO-LOCAL-01', 'httponly', secure_value=True, weak_value=False,
    severity='Medium')
```

A call that sets `httponly=True` yields a mutant, a call that sets it from an
expression is a residual site, and a call that does not name the keyword is a
miss. `MO-API2-03`, the authentication-gate operator of the extensibility
demonstration, is minted the same way by `decorator_removal_operator`.

---

## AST transformation per operator

Each operator is one local rewrite of the abstract syntax tree: the visitor
matches a node shape (the precondition) and returns the rewritten node; the rest
of the tree is untouched. In the Mermaid diagrams below, the **shaded node**
(cardinal red) is the single node that changes, and the labeled arrow names the
`mutate_<NodeType>` visitor. Operators that share a construct share a shape and
differ only in the matched subtree.

### Predicate/guard removal — `MO-API1-01`, `MO-API7-01`

`MO-API1-01` (BOLA):

```mermaid
graph LR
  subgraph Before
    a1[If] --> a2["test: owner ≠ user"]
    a1 --> a3["abort(403)"]
  end
  subgraph After
    a4[Pass]
  end
  Before -->|mutate_If| After
  class a3,a4 mut
  classDef mut fill:#f4d9d9,stroke:#8C1515,color:#000;
```

`MO-API7-01` (SSRF):

```mermaid
graph LR
  subgraph Before
    b1[If] --> b2["test: scheme ∉ allow"]
    b1 --> b3["raise / abort"]
  end
  subgraph After
    b4[Pass]
  end
  Before -->|mutate_If| After
  class b3,b4 mut
  classDef mut fill:#f4d9d9,stroke:#8C1515,color:#000;
```

### Middleware/decorator deletion — `MO-API5-01`, `MO-API6-01`

`MO-API5-01` (BFLA):

```mermaid
graph LR
  subgraph Before
    c1[FunctionDef] --> c2["@role_required"]
    c1 --> c3[body]
  end
  subgraph After
    c4[FunctionDef] --> c5[body]
  end
  Before -->|mutate_FunctionDef| After
  class c2 mut
  classDef mut fill:#f4d9d9,stroke:#8C1515,color:#000;
```

`MO-API6-01` (bot/CAPTCHA):

```mermaid
graph LR
  subgraph Before
    d1[FunctionDef] --> d2["@require_captcha"]
    d1 --> d3[body]
  end
  subgraph After
    d4[FunctionDef] --> d5[body]
  end
  Before -->|mutate_FunctionDef| After
  class d2 mut
  classDef mut fill:#f4d9d9,stroke:#8C1515,color:#000;
```

### API-call argument flip — `MO-API2-01`, `MO-API10-01`

`MO-API2-01` (JWT signature):

```mermaid
graph LR
  subgraph Before
    e1[Call jwt.decode] --> e2["kw: algorithms=[HS256]"]
  end
  subgraph After
    e3[Call jwt.decode] --> e4["kw: algorithms=[HS256]"]
    e3 --> e5["kw: options verify_signature=False"]
  end
  Before -->|mutate_Call| After
  class e5 mut
  classDef mut fill:#f4d9d9,stroke:#8C1515,color:#000;
```

`MO-API10-01` (TLS verification):

```mermaid
graph LR
  subgraph Before
    f1[Call requests.get] --> f2["kw: verify=True"]
  end
  subgraph After
    f3[Call requests.get] --> f4["kw: verify=False"]
  end
  Before -->|mutate_Call| After
  class f2,f4 mut
  classDef mut fill:#f4d9d9,stroke:#8C1515,color:#000;
```

### API-call substitution — `MO-API2-02`

`MO-API2-02` (password hashing) — the call is replaced by its first argument:

```mermaid
graph LR
  subgraph Before
    g1[Call generate_password_hash] --> g2["args: pw, method=…"]
  end
  subgraph After
    g3["Name: pw"]
  end
  Before -->|mutate_Call| After
  class g3 mut
  classDef mut fill:#f4d9d9,stroke:#8C1515,color:#000;
```

### Serializer/projection rewrite — `MO-API3-01`, `MO-API3-03`

`MO-API3-01` (allowlist expansion):

```mermaid
graph LR
  subgraph Before
    h1[Assign fields] --> h2["Tuple(id, email)"]
  end
  subgraph After
    h3[Assign fields] --> h4["Tuple(id, email, is_admin, password_hash)"]
  end
  Before -->|mutate_Assign| After
  class h4 mut
  classDef mut fill:#f4d9d9,stroke:#8C1515,color:#000;
```

`MO-API3-03` (projection rewrite):

```mermaid
graph LR
  subgraph Before
    i1[Call] --> i2["Attribute(user, to_dto)"]
  end
  subgraph After
    i3[Call] --> i4["Attribute(user, to_dict)"]
  end
  Before -->|mutate_Call| After
  class i2,i4 mut
  classDef mut fill:#f4d9d9,stroke:#8C1515,color:#000;
```

### Numeric-constant scaling — `MO-API4-01`

`MO-API4-01` (rate limit) — first integer scaled ×10:

```mermaid
graph LR
  subgraph Before
    j1[Call limiter.limit] --> j2["Constant: 100 per hour"]
  end
  subgraph After
    j3[Call limiter.limit] --> j4["Constant: 1000 per hour"]
  end
  Before -->|mutate_Call| After
  class j2,j4 mut
  classDef mut fill:#f4d9d9,stroke:#8C1515,color:#000;
```

### Config-flag / route-registration flip — `MO-API8-01`, `MO-API9-02`

`MO-API8-01` (debug mode):

```mermaid
graph LR
  subgraph Before
    k1[Assign DEBUG] --> k2["Constant: False"]
  end
  subgraph After
    k3[Assign DEBUG] --> k4["Constant: True"]
  end
  Before -->|mutate_Assign| After
  class k2,k4 mut
  classDef mut fill:#f4d9d9,stroke:#8C1515,color:#000;
```

`MO-API9-02` (debug endpoint):

```mermaid
graph LR
  subgraph Before
    l1[If] --> l2["test: app.debug"]
    l1 --> l3["body: register_debug()"]
  end
  subgraph After
    l4[If] --> l5["test: True"]
    l4 --> l6["body: register_debug()"]
  end
  Before -->|mutate_If| After
  class l2,l5 mut
  classDef mut fill:#f4d9d9,stroke:#8C1515,color:#000;
```

### Config/header rewrite — `MO-API8-02`

`MO-API8-02` (CORS wildcard):

```mermaid
graph LR
  subgraph Before
    m1[keyword origins] --> m2["List: https://app"]
  end
  subgraph After
    m3[keyword origins] --> m4["List: *"]
  end
  Before -->|mutate_Call| After
  class m2,m4 mut
  classDef mut fill:#f4d9d9,stroke:#8C1515,color:#000;
```
