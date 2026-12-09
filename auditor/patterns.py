"""Regex patterns for detecting API keys and secrets across 3 providers.

Key formats verified against vendor documentation, October 2026:

* **OpenAI** — ``sk-proj-``/``sk-svcacct-``/``sk-admin-`` keys carry a
  ``T3BlbkFJ`` marker mid-string and run ~155 characters, so the tail is
  bounded generously rather than at the old 80.
* **Anthropic** — ``sk-ant-api03-``/``sk-ant-oat01-``/``sk-ant-ort01-``
  (OAuth access/refresh tokens) plus admin/auth forms.
* **Google** — ``AIza`` API keys, ``AQ.`` Gemini keys, ``ya29.`` OAuth access
  tokens, and ``GOCSPX-`` OAuth client secrets.
"""

import re

# ---------------------------------------------------------------------------
# Provider key patterns (updated June 2026 — audit hardened; Sep 2026 — search-query coverage, noise list, GitHub/Azure bounds; Nov 2026 — Google GOCSPX- + Slack xoxe.xapp-; Nov 2026 — reduced to OpenAI/Anthropic/Google; Dec 2026 — verified vs gitleaks 8.30/trufflehog consensus: sk-service- keys, Anthropic ort01 refresh tokens, ya29 '+''/'=' charset. Segment bounds stay loose ({20,120} / {40,}) on purpose: they catch every issued generation — OpenAI 20/20, 58/58 and 74/74 marker segments — with scoring, not length, doing false-positive control.)
# ---------------------------------------------------------------------------
ANTHROPIC_KEY_PATTERN = (
    r"\bsk-ant-(?:api\d{2}|oat\d{2}|ort\d{2}|admin|auth\d{2}|[A-Za-z0-9_-]+)-[A-Za-z0-9_-]{40,}\b"
)
OPENAI_KEY_PATTERN = (
    # The legacy branch excludes sk-ant-* so Anthropic keys are not also
    # reported as OpenAI findings (they satisfy the bare sk- length window).
    r"\b(?:sk-(?:proj|svcacct|admin|svc|session|service)-[A-Za-z0-9_-]{20,120}T3BlbkFJ"
    r"[A-Za-z0-9_-]{20,120}|sk-(?!ant-)[A-Za-z0-9_-]{48,51})\b"
)
GOOGLE_AI_KEY_PATTERN = (
    r"\b(?:AIza[A-Za-z0-9_-]{35}|AQ\.[A-Za-z0-9_-]{35,}|ya29\.[A-Za-z0-9._\-/+=]{30,}"
    # OAuth 2.0 client secret: GOCSPX- + 28 URL-safe base64 characters.
    r"|GOCSPX-[A-Za-z0-9_-]{28})\b"
)
# ---------------------------------------------------------------------------
# Noise / placeholder detection
# ---------------------------------------------------------------------------
NOISE_SUBSTRINGS = frozenset(
    {
        "example",
        "dummy",
        "sample",
        "placeholder",
        "changeme",
        "your_key",
        "your-api-key",
        "your_api_key",
        "fake",
        "mock",
        "testtest",
        "sk-test",
        "test_key",
        "test-key",
        "testkey",
        "redacted",
        "revoked",
        "censored",
        "masked",
    }
)

# Redaction markers that are only noise when they *dominate* the value.
# These are checked separately: a bare "xxx" or "xxxxx" collides with real
# high-entropy keys by chance (measured: ~1 in 2000 random 20-char high-entropy
# keys contained "xxx"), whereas an all-x placeholder is unambiguous.
REDACTION_MARKER_PATTERNS = (
    re.compile(r"^x+$"),  # xxx, xxxxxxx - entirely redacted
    re.compile(r"^[*•●]+$"),  # ****, ****
    re.compile(r"(?:x{4,}|[*•●]{4,})", re.IGNORECASE),
)

# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------
DEFAULT_VALIDATION_TIMEOUT = 10
DEFAULT_MAX_CONCURRENCY = 10
DEFAULT_CHECKPOINT_INTERVAL = 25
DEFAULT_CONFIDENCE_THRESHOLD = 50.0

# ---------------------------------------------------------------------------
# Provider registry  (name_key -> (display_name, search_prefix, pattern))
# ---------------------------------------------------------------------------
PROVIDER_CONFIGS = {
    "anthropic": ("Anthropic", "sk-ant-", ANTHROPIC_KEY_PATTERN),
    "openai": ("OpenAI", "sk-", OPENAI_KEY_PATTERN),
    "google": ("Google", "AIza OR AQ. OR ya29 OR GOCSPX-", GOOGLE_AI_KEY_PATTERN),
}

# Provider names that support live validation.
# The scanner resolves validators through auditor.validator.VALIDATION_MAP and
# skips NON_VALIDATABLE_PROVIDERS, so this set is documentation of intent
# rather than a dispatch table. tests/test_patterns.py asserts the two
# registries agree, so drift fails the suite.
VALIDATABLE_PROVIDERS = frozenset(
    {
        "OpenAI",
        "Anthropic",
    }
)
