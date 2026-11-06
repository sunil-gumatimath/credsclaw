"""Pattern matching tests — all 3 provider regex patterns."""

import re

from auditor import (
    ANTHROPIC_KEY_PATTERN,
    GOOGLE_AI_KEY_PATTERN,
    NON_VALIDATABLE_PROVIDERS,
    OPENAI_KEY_PATTERN,
    PROVIDER_CONFIGS,
    VALIDATABLE_PROVIDERS,
    VALIDATION_MAP,
)


# ~~~ Registry consistency ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~────
def test_validatable_providers_match_validation_map():
    """VALIDATABLE_PROVIDERS and the validator registries must not drift.

    VALIDATABLE_PROVIDERS is documentation only (the scanner dispatches through
    VALIDATION_MAP and skips NON_VALIDATABLE_PROVIDERS), so nothing would fail
    at runtime if the two disagreed. Pin them together here.
    """
    registered = {display for display, _search, _pattern in PROVIDER_CONFIGS.values()}
    assert VALIDATION_MAP.keys() == registered, "VALIDATION_MAP does not cover every provider"
    assert registered == VALIDATABLE_PROVIDERS | NON_VALIDATABLE_PROVIDERS
    assert not (VALIDATABLE_PROVIDERS & NON_VALIDATABLE_PROVIDERS)


# ~~~ Anthropic ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
def test_valid_anthropic_key():
    key = "sk-ant-api03-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZabcdefgh"
    matches = re.findall(ANTHROPIC_KEY_PATTERN, key)
    assert len(matches) == 1


def test_invalid_anthropic_key():
    for key in ["sk-ant-short", "sk-ant", "random-string"]:
        assert len(re.findall(ANTHROPIC_KEY_PATTERN, key)) == 0


# ~~~ OpenAI ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
def test_valid_openai_formats():
    classic = "sk-" + "a" * 48
    classic_with_hyphen = "sk-" + "a" * 24 + "-" + "a" * 23
    proj = "sk-proj-" + "a" * 30 + "T3BlbkFJ" + "b" * 30
    svcacct = "sk-svcacct-" + "a" * 30 + "T3BlbkFJ" + "b" * 30
    admin = "sk-admin-" + "a" * 30 + "T3BlbkFJ" + "b" * 30
    svc = "sk-svc-" + "a" * 30 + "T3BlbkFJ" + "b" * 30
    session = "sk-session-" + "a" * 30 + "T3BlbkFJ" + "b" * 30
    assert len(re.findall(OPENAI_KEY_PATTERN, classic)) == 1
    assert len(re.findall(OPENAI_KEY_PATTERN, classic_with_hyphen)) == 1
    assert len(re.findall(OPENAI_KEY_PATTERN, proj)) == 1
    assert len(re.findall(OPENAI_KEY_PATTERN, svcacct)) == 1
    assert len(re.findall(OPENAI_KEY_PATTERN, admin)) == 1
    assert len(re.findall(OPENAI_KEY_PATTERN, svc)) == 1
    assert len(re.findall(OPENAI_KEY_PATTERN, session)) == 1


def test_invalid_openai_key():
    for key in ["sk-short", "not-a-key"]:
        assert len(re.findall(OPENAI_KEY_PATTERN, key)) == 0


# ~~~ Google ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
def test_valid_google_key():
    assert len(re.findall(GOOGLE_AI_KEY_PATTERN, "AIza" + "a" * 35)) == 1


def test_valid_google_oauth_client_secret():
    """GOCSPX- + 28 URL-safe base64 chars is a Google OAuth client secret."""
    assert len(re.findall(GOOGLE_AI_KEY_PATTERN, "GOCSPX-" + "a" * 28)) == 1
    assert len(re.findall(GOOGLE_AI_KEY_PATTERN, "GOCSPX-short")) == 0
