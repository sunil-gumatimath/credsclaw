"""YAML config-file loading and merging with argparse."""

import argparse
import logging
from pathlib import Path

import yaml

logger = logging.getLogger(__name__)

DEFAULT_CONFIG_FILE = "auditor.yaml"

CONFIG_ARG_MAP: dict[str, str] = {
    "repo": "repo",
    "dir": "dir",
    "mode": "mode",
    "providers": "providers",
    "validate": "validate",
    "output_format": "output_format",
    "output_file": "output_file",
    "extensions": "extensions",
    "max_concurrency": "max_concurrency",
    "confidence_threshold": "confidence_threshold",
    "checkpoint_interval": "checkpoint_interval",
    "checkpoint_file": "checkpoint_file",
    "max_pages": "max_pages",
    "min_stars": "min_stars",
    "language": "language",
    "updated_after": "updated_after",
    "allow_patterns": "allow_patterns",
    "deny_patterns": "deny_patterns",
    "store_raw_keys": "store_raw_keys",
    "encrypt_output": "encrypt_output",
    "timeout": "timeout",
    "recent_repos_days": "recent_repos_days",
    "sort": "sort",
    "dry_run": "dry_run",
    "resume": "resume",
    "since_checkpoint": "since_checkpoint",
    "no_ssl_verify": "no_ssl_verify",
}

PLURAL_LIST_KEYS: frozenset = frozenset(
    {
        "providers",
        "allow_patterns",
        "deny_patterns",
        "extensions",
    }
)

# Keys whose argparse action is ``store_true``. These must end up as real
# booleans: without coercion a YAML value of ``no`` / ``false`` / ``0`` would
# land in the namespace as a *truthy string* and silently invert the flag.
BOOLEAN_CONFIG_KEYS: frozenset = frozenset(
    {
        "validate",
        "dry_run",
        "resume",
        "since_checkpoint",
        "no_ssl_verify",
        "store_raw_keys",
        "encrypt_output",
    }
)

_TRUTHY = {"1", "true", "yes", "on", "y", "t"}
_FALSY = {"0", "false", "no", "off", "n", "f", ""}


def coerce_bool(value: object) -> bool | None:
    """Coerce a YAML scalar to a bool, or return None when ambiguous."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in _TRUTHY:
            return True
        if low in _FALSY:
            return False
    return None


def load_config(filepath: str) -> dict:
    """Load configuration from a YAML file; {} when the file is absent/empty.

    A present-but-invalid file raises ValueError instead of silently falling
    back to defaults: defaults could mean scanning all of GitHub when the
    user configured a single local directory.
    """
    path = Path(filepath)
    if not path.exists():
        return {}
    try:
        with open(path, encoding="utf-8") as f:
            config = yaml.safe_load(f)
    except (yaml.YAMLError, OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"Failed to load config {filepath}: {exc}") from exc
    if config is None:
        return {}
    if not isinstance(config, dict):
        raise ValueError(f"Config file has no valid top-level mapping: {filepath}")
    logger.info("Loaded config from %s", filepath)
    return config


def apply_config_to_parser(config: dict, parser: argparse.ArgumentParser) -> None:
    """Merge YAML config values into argparse as defaults.

    CLI flags take precedence because argparse applies the user's
    explicit values *after* the defaults set here.
    """
    # Unknown keys are almost always typos (e.g. ``provider:``); fail loudly
    # rather than silently scanning with defaults.
    unknown = [k for k in config if k not in CONFIG_ARG_MAP]
    if unknown:
        raise ValueError(f"Unknown config key(s): {sorted(unknown, key=str)}")

    for config_key, arg_dest in CONFIG_ARG_MAP.items():
        if config_key not in config:
            continue
        value = config[config_key]

        # Normalise list-in-YAML keys to comma-separated strings
        # so they match the argparse ``type=str`` storage.
        if config_key in PLURAL_LIST_KEYS and isinstance(value, list):
            value = ",".join(str(v) for v in value)

        # Type coercion for numeric fields
        if config_key in (
            "max_concurrency",
            "checkpoint_interval",
            "max_pages",
            "min_stars",
            "recent_repos_days",
            "timeout",
        ):
            try:
                value = int(value)  # type: ignore[assignment]
            except (ValueError, TypeError):
                logger.error("Invalid integer for %s: %r", config_key, value)
                continue
        if config_key == "confidence_threshold":
            try:
                value = float(value)  # type: ignore[assignment]
            except (ValueError, TypeError):
                logger.error("Invalid float for %s: %r", config_key, value)
                continue

        # store_true flags need a genuine bool, otherwise YAML's ``no`` /
        # ``false`` becomes a truthy string and inverts the flag's meaning.
        if config_key in BOOLEAN_CONFIG_KEYS:
            as_bool = coerce_bool(value)
            if as_bool is None:
                logger.error(
                    "Invalid boolean for %s: %r (expected true/false, yes/no, 1/0)",
                    config_key,
                    value,
                )
                continue
            value = as_bool

        parser.set_defaults(**{arg_dest: value})
