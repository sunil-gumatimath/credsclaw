"""Comprehensive unit tests for auditor.validator and batch validation."""

import argparse
from unittest.mock import AsyncMock, MagicMock

import aiohttp
import pytest

import auditor.scanner as scanner_module
from auditor.rate_limiter import RateLimiter
from auditor.scanner import APIAuditor
from auditor.tracker import ProgressTracker
from auditor.validator import (
    _assert_allowed_url,
    _run_validation,
    _validate_bearer,
    create_validator_session,
    validate_anthropic_key,
    validate_google_key,
    validate_openai_key,
)


def _build_args(**overrides):
    base = {
        "max_concurrency": 2,
        "allow_patterns": [],
        "deny_patterns": [],
        "since_checkpoint": False,
        "sort": "indexed",
        "min_stars": None,
        "language": None,
        "updated_after": None,
        "max_pages": 1,
        "dry_run": True,
        "validate": False,
        "store_raw_keys": False,
        "checkpoint_interval": 5,
        "timeout": 5,
        "confidence_threshold": 50.0,
        "extensions": "",
        "no_ssl_verify": False,
    }
    base.update(overrides)
    return argparse.Namespace(**base)


def _auditor(tmp_path):
    args = _build_args()
    tracker = ProgressTracker(checkpoint_file=str(tmp_path / "progress.json"))
    return APIAuditor("t", RateLimiter(), tracker, args)


# ~~~ SSRF allowlist ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~


def test_allowed_hosts_pass():
    for url in [
        "https://api.openai.com/v1/models",
        "https://api.anthropic.com/v1/models",
    ]:
        _assert_allowed_url(url)


def test_unlisted_host_is_rejected():
    with pytest.raises(ValueError, match="not allowed"):
        _assert_allowed_url("https://evil.example.com/steal")


def test_plain_http_is_rejected_even_for_allowed_hosts():
    with pytest.raises(ValueError, match="https"):
        _assert_allowed_url("http://api.openai.com/v1/models")


# ~~~ Session & helper functions ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~


@pytest.mark.asyncio
async def test_create_validator_session():
    s1 = create_validator_session(no_ssl_verify=False, timeout=5)
    assert isinstance(s1, aiohttp.ClientSession)
    await s1.close()

    s2 = create_validator_session(no_ssl_verify=True, timeout=5)
    assert isinstance(s2, aiohttp.ClientSession)
    await s2.close()


@pytest.mark.asyncio
async def test_run_validation_error_handling():
    # SSRF error caught and returns None
    res = await _run_validation(
        "https://forbidden.com",
        AsyncMock(),
        timeout=5,
        no_ssl_verify=False,
        session=None,
        provider="test",
    )
    assert res is None

    # aiohttp ClientError caught and returns None
    async def raise_client_error(s):
        raise aiohttp.ClientError("network failure")

    res2 = await _run_validation(
        "https://api.openai.com/v1/models",
        raise_client_error,
        timeout=5,
        no_ssl_verify=False,
        session=None,
        provider="OpenAI",
    )
    assert res2 is None


@pytest.mark.asyncio
async def test_validate_bearer_scenarios():
    # Oversized response (>1MB) returns None
    mock_resp = MagicMock()
    mock_resp.status = 200
    mock_resp.content_length = 2_000_000
    mock_resp.headers = {}

    session = MagicMock()
    session.request.return_value.__aenter__ = AsyncMock(return_value=mock_resp)
    session.request.return_value.__aexit__ = AsyncMock(return_value=None)

    res = await _validate_bearer("https://api.openai.com/v1/models", "sk-test", 5, False, session)
    assert res is None

    # 401 returns False
    mock_resp.content_length = 100
    mock_resp.status = 401
    res401 = await _validate_bearer(
        "https://api.openai.com/v1/models", "sk-test", 5, False, session
    )
    assert res401 is False

    # 429 returns None
    mock_resp.status = 429
    res429 = await _validate_bearer(
        "https://api.openai.com/v1/models", "sk-test", 5, False, session
    )
    assert res429 is None


@pytest.mark.asyncio
async def test_validate_bearer_disables_redirects():
    """Redirects must not let a request escape ALLOWED_VALIDATION_HOSTS."""
    mock_resp = MagicMock()
    mock_resp.status = 200
    mock_resp.content_length = 100
    mock_resp.headers = {}

    session = MagicMock()
    session.request.return_value.__aenter__ = AsyncMock(return_value=mock_resp)
    session.request.return_value.__aexit__ = AsyncMock(return_value=None)

    await _validate_bearer("https://api.openai.com/v1/models", "sk-test", 5, False, session)

    assert session.request.call_args.kwargs["allow_redirects"] is False


# ~~~ Provider validator functions ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~


@pytest.mark.asyncio
async def test_validate_openai_key():
    mock_resp = MagicMock()
    mock_resp.status = 200
    mock_resp.content_length = 100
    mock_resp.headers = {}

    session = MagicMock()
    session.request.return_value.__aenter__ = AsyncMock(return_value=mock_resp)
    session.request.return_value.__aexit__ = AsyncMock(return_value=None)

    assert await validate_openai_key("sk-valid", session=session) is True


@pytest.mark.asyncio
async def test_validate_anthropic_key():
    mock_resp = MagicMock()
    mock_resp.status = 200
    mock_resp.content_length = 100
    mock_resp.headers = {}

    session = MagicMock()
    session.request.return_value.__aenter__ = AsyncMock(return_value=mock_resp)
    session.request.return_value.__aexit__ = AsyncMock(return_value=None)

    assert await validate_anthropic_key("ant-valid", session=session) is True


@pytest.mark.asyncio
async def test_validate_stubs():
    assert await validate_google_key("test") is None


# ~~~ batch_validate_keys ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~


class _FakeSession:
    async def __aenter__(self):
        return object()

    async def __aexit__(self, exc_type, exc, tb):
        return False


def _patch_session(monkeypatch):
    monkeypatch.setattr(
        scanner_module,
        "create_validator_session",
        lambda *a, **k: _FakeSession(),
    )


def _entry(key_hash, provider="OpenAI"):
    return {
        "provider": provider,
        "key_hash": key_hash,
        "key_masked": "sk-…",
        "valid": None,
    }


@pytest.mark.asyncio
async def test_verdict_is_fanned_out_to_all_locations(tmp_path, monkeypatch):
    """The same secret seen in 3 places is validated once; all entries get the verdict."""
    _patch_session(monkeypatch)
    calls = []

    async def fake_validator(key, timeout=10, no_ssl_verify=False, session=None):
        calls.append(key)
        return True

    monkeypatch.setitem(scanner_module.VALIDATION_MAP, "OpenAI", fake_validator)
    auditor = _auditor(tmp_path)

    entries = [_entry("hashA"), _entry("hashA"), _entry("hashB")]
    keys = [(entries[0], "rawA"), (entries[1], "rawA"), (entries[2], "rawB")]

    await auditor.batch_validate_keys(keys, "OpenAI")

    assert sorted(calls) == ["rawA", "rawB"]
    assert calls.count("rawA") == 1
    assert all(e["valid"] is True for e in entries)
    assert auditor.stats_by_provider["OpenAI"]["validated_true"] == 3


@pytest.mark.asyncio
async def test_verdict_false_is_also_fanned_out(tmp_path, monkeypatch):
    _patch_session(monkeypatch)

    async def fake_validator(key, timeout=10, no_ssl_verify=False, session=None):
        return False

    monkeypatch.setitem(scanner_module.VALIDATION_MAP, "OpenAI", fake_validator)
    auditor = _auditor(tmp_path)

    entries = [_entry("hashA"), _entry("hashA")]
    await auditor.batch_validate_keys([(entries[0], "rawA"), (entries[1], "rawA")], "OpenAI")

    assert all(e["valid"] is False for e in entries)
    assert auditor.stats_by_provider["OpenAI"]["validated_false"] == 2


@pytest.mark.asyncio
async def test_verdict_updates_canonical_entry_for_duplicate_sighting(tmp_path, monkeypatch):
    """A merged (discarded) duplicate must still get its verdict on the real entry.

    Regression: on a resumed scan the sighting dict is discarded by add_key,
    so setting ``valid`` on it left the canonical finding without a verdict.
    """
    _patch_session(monkeypatch)

    async def fake_validator(key, timeout=10, no_ssl_verify=False, session=None):
        return True

    monkeypatch.setitem(scanner_module.VALIDATION_MAP, "OpenAI", fake_validator)

    tracker = ProgressTracker(checkpoint_file=str(tmp_path / "progress.json"))
    canonical = _entry("hashA")
    tracker.add_key(canonical)
    duplicate = _entry("hashA")
    assert duplicate is not canonical

    auditor = APIAuditor("t", RateLimiter(), tracker, _build_args())
    await auditor.batch_validate_keys([(duplicate, "rawA")], "OpenAI")

    assert tracker.found_keys[0]["valid"] is True
    assert canonical["valid"] is True
    assert duplicate["valid"] is True


@pytest.mark.asyncio
async def test_non_validatable_provider_issues_no_request(tmp_path, monkeypatch):
    _patch_session(monkeypatch)
    calls = []

    async def fake_validator(key, timeout=10, no_ssl_verify=False, session=None):
        calls.append(key)
        return True

    monkeypatch.setitem(scanner_module.VALIDATION_MAP, "Google", fake_validator)
    auditor = _auditor(tmp_path)

    entries = [_entry("hashA", provider="Google")]
    await auditor.batch_validate_keys([(entries[0], "AIzaEXAMPLE")], "Google")

    assert calls == []
    assert entries[0]["valid"] is None
    assert "Google" not in auditor.stats_by_provider
