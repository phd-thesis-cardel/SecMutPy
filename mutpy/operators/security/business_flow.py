"""Business-flow operator: bot/CAPTCHA detection removal (MO-API6-01)."""

from mutpy.operators.security.base import _DecoratorRemovalOperator


class BotDetectionRemoval(_DecoratorRemovalOperator):
    """MO-API6-01 — remove a CAPTCHA/bot-detection decorator.

    OWASP API6:2023 (Unrestricted Access to Sensitive Business Flows).
    Code construct: MM-DECORATOR (middleware/decorator deletion).
    """

    severity = 'High'
    cvss_base_score = 7.5

    _BOT_DECORATORS = frozenset({
        'require_captcha_verification', 'require_captcha', 'captcha_required',
        'verify_captcha', 'recaptcha_required', 'bot_protection', 'anti_bot',
    })

    def matches(self, decorator_name):
        return decorator_name in self._BOT_DECORATORS

    @classmethod
    def name(cls):
        return 'MO-API6-01'
