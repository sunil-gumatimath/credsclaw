"""Standalone validation functions for discovered API keys.

Each function takes a (key, timeout) and returns True/False/None.
Supports an optional ``session`` parameter to reuse a single aiohttp.ClientSession
across multiple validation calls for efficiency.
"""

import logging
import ssl as _ssl
from collections.abc import Awaitable, Callable

import aiohttp

from auditor.patterns import DEFAULT_VALIDATION_TIMEOUT

logger = logging.getLogger(__name__)

# Allowlist of hosts we ever contact for validation (V-MED-02 / SSRF guard).
ALLOWED_VALIDATION_HOSTS = frozenset(
    {
        "api.openai.com",
        "api.anthropic.com",
    }
)


def _assert_allowed_url(url: str) -> None:
    """Guard against SSRF — only allow hard-coded validation hosts."""
    from urllib.parse import urlparse

    host = urlparse(url).hostname or ""
    if host not in ALLOWED_VALIDATION_HOSTS:
        raise ValueError(f"Validation host not allowed: {host}")
    if not url.startswith("https://"):
        raise ValueError(f"Validation URL must be https: {url}")


async def _run_validation(
    url: str,
    do: Callable[[aiohttp.ClientSession], Awaitable[bool | None]],
    timeout: int,
    no_ssl_verify: bool,
    session: aiohttp.ClientSession | None,
    provider: str,
) -> bool | None:
    """Run *do* with a reused or one-shot session, swallowing network errors.

    The SSRF allowlist check and the error net are identical for every
    provider, so both live here.
    """
    try:
        _assert_allowed_url(url)
        if session is not None:
            return await do(session)
        async with create_validator_session(no_ssl_verify, timeout) as s:
            return await do(s)
    except ValueError as exc:
        logger.debug("%s validation rejected: %s", provider, exc)
        return None
    except (aiohttp.ClientError, TimeoutError) as exc:
        logger.debug("%s validation failed: %s", provider, exc)
        return None
    except Exception as exc:  # pragma: no cover - defensive
        logger.debug("%s validation unexpected error: %s", provider, exc)
        return None


async def _validate_bearer(
    url: str,
    key: str,
    timeout: int,
    no_ssl_verify: bool,
    session: aiohttp.ClientSession | None,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    interpret: Callable[[int, dict[str, str]], bool | None] | None = None,
) -> bool | None:
    """Shared bearer-token validation against a host-approved URL.

    Handles the SSRF allowlist check, the oversized-response guard, session
    reuse vs. one-shot creation, and the network-error net that every provider
    needs. *interpret* receives ``(status, headers)`` and returns True / False /
    None ("unknown"); the default implements the common
    200=True, 401/403=False, 429=unknown mapping.
    """
    if interpret is None:

        def interpret(status: int, _headers: dict[str, str]) -> bool | None:
            if status == 200:
                return True
            if status in (401, 403):
                return False
            return None  # 429 and anything unexpected stay "unknown"

    request_headers = dict(headers) if headers else {}
    request_headers.setdefault("Authorization", f"Bearer {key}")

    async def _do(s: aiohttp.ClientSession) -> bool | None:
        async with s.request(
            method, url, headers=request_headers, allow_redirects=False
        ) as response:
            if response.content_length is not None and response.content_length > 1_000_000:
                return None
            return interpret(response.status, dict(response.headers))

    return await _run_validation(url, _do, timeout, no_ssl_verify, session, url)


def create_validator_session(
    no_ssl_verify: bool = False, timeout: int = DEFAULT_VALIDATION_TIMEOUT
) -> aiohttp.ClientSession:
    """Create a ClientSession with optional SSL verification bypass."""
    if no_ssl_verify:
        logger.warning("SSL certificate verification is disabled — connections are insecure")
    connector_kwargs: dict = {}
    if no_ssl_verify:
        ctx = _ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = _ssl.CERT_NONE
        connector_kwargs["ssl"] = ctx
    t = aiohttp.ClientTimeout(sock_connect=5, sock_read=timeout)
    return aiohttp.ClientSession(connector=aiohttp.TCPConnector(**connector_kwargs), timeout=t)


async def validate_openai_key(
    key: str,
    timeout: int = DEFAULT_VALIDATION_TIMEOUT,
    no_ssl_verify: bool = False,
    session: aiohttp.ClientSession | None = None,
) -> bool | None:
    return await _validate_bearer(
        "https://api.openai.com/v1/models", key, timeout, no_ssl_verify, session
    )


async def validate_anthropic_key(
    key: str,
    timeout: int = DEFAULT_VALIDATION_TIMEOUT,
    no_ssl_verify: bool = False,
    session: aiohttp.ClientSession | None = None,
) -> bool | None:
    return await _validate_bearer(
        "https://api.anthropic.com/v1/models",
        key,
        timeout,
        no_ssl_verify,
        session,
        headers={"x-api-key": key, "anthropic-version": "2023-06-01"},
    )


async def validate_google_key(
    key: str,
    timeout: int = DEFAULT_VALIDATION_TIMEOUT,
    no_ssl_verify: bool = False,
    session: aiohttp.ClientSession | None = None,
) -> bool | None:
    # No reliable lightweight validation endpoint for Google AI keys.
    # Preserved as a stub for future implementation.
    logger.debug("Google validation not implemented — skipping")
    return None


# ---------------------------------------------------------------------------
# Validation registry  (provider_display_name -> callable)
# ---------------------------------------------------------------------------

# Providers whose validator can never return a verdict. batch_validate_keys
# skips these up front instead of opening a session and issuing a request that
# can only ever come back None.
NON_VALIDATABLE_PROVIDERS = frozenset({"Google"})

VALIDATION_MAP = {
    "OpenAI": validate_openai_key,
    "Anthropic": validate_anthropic_key,
    "Google": validate_google_key,
}
