"""Higher-order cross-cutting operators (HOMs) of the catalog.

The five cross-cutting operators are compositions of first-order operators
applied to disjoint sites (higher-order mutation; Jia & Harman, 2011). They
are not new single-node AST visitors: each is the set of its constituent FOM
operator classes, combined by MutPy's higher-order mode. This module records
the compositions so they can be generated and reported programmatically.

Thematic groups of the cross-cutting operators in the catalog:
G1 authorization stack, G2 resource/flow protection, G3 external interface,
G4 configuration/inventory.
"""

from mutpy.operators.security.authentication import (
    JwtSignatureRemoval,
    WeakPasswordHashing,
)
from mutpy.operators.security.authorization import (
    BrokenFunctionLevelAuthorization,
    BrokenObjectLevelAuthorization,
)
from mutpy.operators.security.business_flow import BotDetectionRemoval
from mutpy.operators.security.inventory import DebugEndpointExposure
from mutpy.operators.security.misconfig import CorsWildcard, DebugModeEnable
from mutpy.operators.security.property_exposure import PrivilegedFieldExposure
from mutpy.operators.security.raw_serializer import RawSerializer
from mutpy.operators.security.resource import RateLimitWeakening
from mutpy.operators.security.ssrf import UrlSchemeValidationRemoval
from mutpy.operators.security.unsafe_consumption import TlsVerificationRemoval

# Each HOM is the ordered set of FOM operator classes it composes.
HOM_COMPOSITIONS = {
    'XG1-01': (
        BrokenObjectLevelAuthorization,
        PrivilegedFieldExposure,
        BrokenFunctionLevelAuthorization,
    ),
    'XG1-02': (
        BrokenObjectLevelAuthorization,
        RawSerializer,
    ),
    'XG2-01': (
        RateLimitWeakening,
        BotDetectionRemoval,
    ),
    'XG3-01': (
        UrlSchemeValidationRemoval,
        TlsVerificationRemoval,
    ),
    'XG4-01': (
        DebugModeEnable,
        CorsWildcard,
        DebugEndpointExposure,
    ),
}

# OWASP categories and severity per HOM, for the metrics report.
HOM_METADATA = {
    'XG1-01': {'group': 'G1', 'severity': 'Critical', 'owasp': (1, 3, 5)},
    'XG1-02': {'group': 'G1', 'severity': 'Critical', 'owasp': (1, 3)},
    'XG2-01': {'group': 'G2', 'severity': 'High', 'owasp': (4, 6)},
    'XG3-01': {'group': 'G3', 'severity': 'Critical', 'owasp': (7, 10)},
    'XG4-01': {'group': 'G4', 'severity': 'Critical', 'owasp': (8, 8, 9)},
}

__all__ = ['HOM_COMPOSITIONS', 'HOM_METADATA']
