"""Tests for all exporter formats (JSON, CSV, TXT, HTML, SARIF), encryption, and summaries."""

import json
import logging
import os
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from auditor import (
    ProgressTracker,
    export_html_results,
    fingerprint_key,
    mask_key,
)
from auditor.exporter import (
    _secure_write,
    export_results,
    export_sarif_results,
    maybe_encrypt_bytes,
    print_summary,
)


def _make_progress_with_keys(store_raw_keys=False, include_raw=False):
    """Helper: create a ProgressTracker with sample findings."""
    tracker = ProgressTracker(checkpoint_file="", store_raw_keys=store_raw_keys)
    for i, (provider, sev, conf) in enumerate(
        [
            ("OpenAI", "CRITICAL", 92.5),
            ("Anthropic", "HIGH", 74.0),
            ("Google", "MEDIUM", 55.3),
        ]
    ):
        key = f"sk-test-key-{i}-" + "a" * 30
        key_hash = fingerprint_key(key)
        item = {
            "provider": provider,
            "key_hash": key_hash,
            "key_masked": mask_key(key),
            "repo": f"owner/repo{i}",
            "path": f".env.{i}",
            "url": f"https://github.com/owner/repo{i}/blob/.env.{i}",
            "timestamp": "2026-01-01T00:00:00",
            "confidence": conf,
            "severity": sev,
            "valid": True if i == 0 else (False if i == 1 else None),
            "line": 10 + i,
            "column": 5 + i,
        }
        if include_raw:
            item["key"] = key
        tracker.add_key(item)
    return tracker


# ~~~ Encryption tests ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~


def test_maybe_encrypt_bytes_valid_and_invalid():
    from cryptography.fernet import Fernet

    key = Fernet.generate_key().decode()
    encrypted = maybe_encrypt_bytes(b"hello world", key)
    assert encrypted != b"hello world"
    decrypted = Fernet(key.encode()).decrypt(encrypted)
    assert decrypted == b"hello world"

    with pytest.raises(ValueError, match="Invalid encryption key"):
        maybe_encrypt_bytes(b"data", "not-a-valid-fernet-key")


def test_maybe_encrypt_bytes_import_error(monkeypatch):
    import builtins

    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if "cryptography" in name:
            raise ImportError("No cryptography")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    with pytest.raises(RuntimeError, match="cryptography package is required"):
        maybe_encrypt_bytes(b"data", "key")


# ~~~ _secure_write tests ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~


def test_secure_write(tmp_path):
    target = tmp_path / "sub" / "out.txt"
    _secure_write(target, b"test payload")
    assert target.exists()
    assert target.read_bytes() == b"test payload"


def test_secure_write_resolve_exception(tmp_path, monkeypatch):
    target = tmp_path / "resolve_err.txt"
    monkeypatch.setattr(Path, "resolve", MagicMock(side_effect=Exception("resolve failure")))
    _secure_write(target, b"ok")
    assert target.exists()


def test_secure_write_path_outside_cwd(tmp_path, monkeypatch, caplog):
    monkeypatch.chdir(tmp_path)
    outside = (
        Path("C:/Windows/Temp/outside_test.txt")
        if os.name == "nt"
        else Path("/tmp/outside_test.txt")
    )
    with caplog.at_level(logging.WARNING):
        _secure_write(outside, b"ok")


# ~~~ export_results tests ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~


def test_export_results_empty(tmp_path):
    """A clean scan must still write a valid (empty) report, or automation
    reads a missing/stale file from a previous run."""
    tracker = ProgressTracker(checkpoint_file="")
    out_file = tmp_path / "out.json"
    export_results(tracker, "json", str(out_file))
    assert out_file.exists()
    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert data["total_keys"] == 0
    assert data["keys"] == []


def test_export_results_json(tmp_path):
    tracker = _make_progress_with_keys()
    out_file = str(tmp_path / "findings.json")
    export_results(tracker, "json", out_file)
    assert os.path.exists(out_file)
    data = json.loads(Path(out_file).read_text(encoding="utf-8"))
    assert data["total_keys"] == 3
    assert len(data["keys"]) == 3
    assert data["keys"][0]["provider"] == "OpenAI"


def test_export_results_csv_with_formula_sanitization(tmp_path):
    tracker = ProgressTracker(checkpoint_file="")
    tracker.add_key(
        {
            "provider": "=CMD|' /C calc'!A0",
            "severity": "+HIGH",
            "confidence": 80.0,
            "repo": "@evil/repo",
            "path": "-path/to/file",
            "url": "\tsome_tab_url",
            "key_masked": "\rsome_cr_key",
            "key_hash": "hash123",
            "valid": True,
            "timestamp": "2026-01-01T00:00:00",
        }
    )
    out_file = str(tmp_path / "findings.csv")
    export_results(tracker, "csv", out_file)
    content = Path(out_file).read_text(encoding="utf-8")
    assert "'=CMD" in content
    assert "'+HIGH" in content
    assert "'@evil/repo" in content
    assert "'-path/to/file" in content


def test_export_results_txt(tmp_path):
    tracker = _make_progress_with_keys(include_raw=True)
    out_file = str(tmp_path / "findings.txt")
    export_results(tracker, "txt", out_file)
    content = Path(out_file).read_text(encoding="utf-8")
    assert "OpenAI: owner/repo0" in content
    assert "  Key: sk-test-key-0-" in content
    assert "  Key masked: " in content
    assert "  Key hash: " in content
    assert "  Valid: True" in content


def test_export_results_unsupported_format(tmp_path):
    tracker = _make_progress_with_keys()
    with pytest.raises(ValueError, match="Unsupported output format"):
        export_results(tracker, "yaml", str(tmp_path / "out.yaml"))


def test_export_results_encryption(tmp_path):
    from cryptography.fernet import Fernet

    key = Fernet.generate_key().decode()
    tracker = _make_progress_with_keys()
    out_file = str(tmp_path / "findings.enc")

    # Missing key error
    with pytest.raises(ValueError, match="no encryption key provided"):
        export_results(tracker, "json", out_file, encrypt_output=True, encryption_key="")

    # Encrypted success
    export_results(tracker, "json", out_file, encrypt_output=True, encryption_key=key)
    encrypted_bytes = Path(out_file).read_bytes()
    decrypted = Fernet(key.encode()).decrypt(encrypted_bytes)
    data = json.loads(decrypted.decode("utf-8"))
    assert data["total_keys"] == 3


# ~~~ export_html_results tests ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~


def test_export_html_results_no_keys(tmp_path):
    tracker = ProgressTracker(checkpoint_file="")
    out_file = tmp_path / "report.html"
    export_html_results(tracker, str(out_file))
    assert out_file.exists()
    assert "0 finding(s)" in out_file.read_text(encoding="utf-8")


def test_export_html_warns_on_raw_keys(tmp_path, caplog):
    """HTML embeds raw keys (when stored) just like JSON does, so it must
    carry the same warning `export_results` issues."""
    tracker = _make_progress_with_keys(include_raw=True)
    out_file = str(tmp_path / "report.html")
    with caplog.at_level(logging.WARNING):
        export_html_results(tracker, out_file)
    assert "Raw secrets are stored" in caplog.text


def test_export_html_results_creates_file(tmp_path):
    tracker = _make_progress_with_keys()
    out_file = str(tmp_path / "report.html")
    export_html_results(tracker, out_file)
    assert os.path.exists(out_file)
    content = Path(out_file).read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in content
    assert "CredsClaw Report" in content
    assert "OpenAI" in content
    assert "CRITICAL" in content
    assert "92.5" in content
    assert "Anthropic" in content
    assert "Google" in content
    assert "sev-bar" in content
    assert "Severity Breakdown" in content
    assert "sortTable" in content
    assert "applyFilter" in content


def test_export_html_encryption(tmp_path):
    from cryptography.fernet import Fernet

    key = Fernet.generate_key().decode()
    tracker = _make_progress_with_keys()
    out_file = str(tmp_path / "report.enc")

    with pytest.raises(ValueError, match="no encryption key provided"):
        export_html_results(tracker, out_file, encrypt_output=True, encryption_key="")

    export_html_results(tracker, out_file, encrypt_output=True, encryption_key=key)
    decrypted = Fernet(key.encode()).decrypt(Path(out_file).read_bytes())
    assert b"<!DOCTYPE html>" in decrypted


# ~~~ export_sarif_results tests ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~


def test_export_sarif_results_empty(tmp_path):
    tracker = ProgressTracker(checkpoint_file="")
    out_file = tmp_path / "report.sarif"
    export_sarif_results(tracker, str(out_file))
    assert out_file.exists()
    sarif = json.loads(out_file.read_text(encoding="utf-8"))
    assert sarif["runs"][0]["results"] == []


def test_export_sarif_results_populated(tmp_path):
    tracker = _make_progress_with_keys()
    out_file = str(tmp_path / "report.sarif")
    export_sarif_results(tracker, out_file)
    assert os.path.exists(out_file)
    sarif = json.loads(Path(out_file).read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "CredsClaw"
    assert len(run["results"]) == 3
    assert len(run["tool"]["driver"]["rules"]) == 3
    assert run["results"][0]["ruleId"] == "credsclaw-openai"
    assert run["results"][0]["level"] == "error"
    assert run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 10


def test_export_sarif_none_line_and_column_default_to_1(tmp_path):
    """A finding without positions (git history) must still produce a valid region."""
    tracker = ProgressTracker(checkpoint_file="")
    tracker.add_key(
        {
            "provider": "OpenAI",
            "key_hash": "hash-no-position",
            "key_masked": "sk-…",
            "path": "commit/abc123",
            "timestamp": "2026-01-01T00:00:00",
            "confidence": 80.0,
            "severity": "HIGH",
            "valid": None,
            "line": None,
            "column": None,
        }
    )
    out_file = tmp_path / "report.sarif"
    export_sarif_results(tracker, str(out_file))
    region = json.loads(out_file.read_text(encoding="utf-8"))["runs"][0]["results"][0]["locations"][
        0
    ]["physicalLocation"]["region"]
    assert region["startLine"] == 1
    assert region["startColumn"] == 1


def test_export_sarif_results_encryption(tmp_path):
    from cryptography.fernet import Fernet

    key = Fernet.generate_key().decode()
    tracker = _make_progress_with_keys()
    out_file = str(tmp_path / "report.sarif.enc")

    with pytest.raises(ValueError, match="no encryption key provided"):
        export_sarif_results(tracker, out_file, encrypt_output=True, encryption_key="")

    export_sarif_results(tracker, out_file, encrypt_output=True, encryption_key=key)
    decrypted = Fernet(key.encode()).decrypt(Path(out_file).read_bytes())
    sarif = json.loads(decrypted.decode("utf-8"))
    assert sarif["version"] == "2.1.0"


# ~~~ print_summary tests ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~


def test_print_summary(caplog):
    auditor = MagicMock()
    auditor.skipped_items = [f"item{i}" for i in range(7)]
    auditor.stats_by_provider = {
        "OpenAI": {"found": 2, "validated_true": 1, "validated_false": 1},
        "Anthropic": {"found": 1, "validated_true": 1, "validated_false": 0},
    }
    auditor.stats_by_repo = {"acme/repo1": 2, "acme/repo2": 1}
    auditor.progress = _make_progress_with_keys()

    with caplog.at_level(logging.INFO):
        print_summary(auditor)

    assert "7 item(s) could not be read and were skipped" in caplog.text
    assert "Summary by provider" in caplog.text
    assert "OpenAI" in caplog.text
    assert "Severity breakdown" in caplog.text
    assert "CRITICAL" in caplog.text
    assert "Top repos by findings" in caplog.text


def test_print_summary_no_stats(caplog):
    auditor = MagicMock()
    auditor.skipped_items = []
    auditor.stats_by_provider = {}
    with caplog.at_level(logging.INFO):
        print_summary(auditor)
    assert "No provider stats to summarize." in caplog.text
