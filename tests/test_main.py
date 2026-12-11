import inspect
import logging
from unittest.mock import patch

import pytest

from auditor.__main__ import main, run


@pytest.mark.asyncio
async def test_main_exits_nonzero_on_exception():
    with (
        patch("sys.argv", ["auditor", "--mode", "code", "--providers", "openai"]),
        patch("auditor.__main__.get_github_token", side_effect=ValueError("Token required")),
        patch("sys.exit") as mock_exit,
    ):
        await main()
        mock_exit.assert_called_once_with(1)


@pytest.mark.asyncio
async def test_main_exits_1_on_missing_local_dir(tmp_path, monkeypatch):
    """A scan that never ran (bad --dir) must fail, not exit 0 like a clean scan."""
    monkeypatch.chdir(tmp_path)
    with (
        patch(
            "sys.argv",
            [
                "auditor",
                "--mode",
                "local",
                "--dir",
                str(tmp_path / "missing"),
                "--providers",
                "all",
            ],
        ),
        pytest.raises(SystemExit) as excinfo,
    ):
        await main()
    assert excinfo.value.code == 1


@pytest.mark.asyncio
async def test_missing_dir_exits_2_without_deleting_checkpoint(tmp_path, monkeypatch):
    """A missing --dir must fail during parsing, before the checkpoint is touched."""
    monkeypatch.chdir(tmp_path)
    checkpoint = tmp_path / "output" / "progress.json"
    checkpoint.parent.mkdir()
    checkpoint.write_text("{}", encoding="utf-8")
    with (
        patch("sys.argv", ["auditor", "--mode", "local", "--providers", "openai"]),
        pytest.raises(SystemExit) as excinfo,
    ):
        await main()
    assert excinfo.value.code == 2
    assert checkpoint.read_text(encoding="utf-8") == "{}"
    assert not (tmp_path / "output" / "audit.log").exists()


@pytest.mark.asyncio
async def test_parallel_providers_logged_after_expanding_all(tmp_path, monkeypatch, caplog):
    """'all' is expanded before deciding whether providers run in parallel."""
    monkeypatch.chdir(tmp_path)
    caplog.set_level(logging.INFO)
    with patch(
        "sys.argv",
        [
            "auditor",
            "--mode",
            "local",
            "--dir",
            str(tmp_path),
            "--providers",
            "all",
            "--dry-run",
        ],
    ):
        await main()
    assert "Parallel providers: yes" in caplog.text


@pytest.mark.asyncio
async def test_dry_run_preserves_checkpoint(tmp_path, monkeypatch):
    """--dry-run is read-only: it must not delete an existing checkpoint."""
    monkeypatch.chdir(tmp_path)
    checkpoint = tmp_path / "output" / "progress.json"
    checkpoint.parent.mkdir()
    checkpoint.write_text("{}", encoding="utf-8")
    with patch(
        "sys.argv",
        [
            "auditor",
            "--mode",
            "local",
            "--dir",
            str(tmp_path),
            "--providers",
            "openai",
            "--dry-run",
        ],
    ):
        await main()
    assert checkpoint.read_text(encoding="utf-8") == "{}"


@pytest.mark.asyncio
async def test_main_exits_2_on_bad_config(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    bad = tmp_path / "bad.yaml"
    bad.write_text(": : invalid : :", encoding="utf-8")
    with (
        patch(
            "sys.argv", ["auditor", "--config", str(bad), "--mode", "local", "--dir", str(tmp_path)]
        ),
        pytest.raises(SystemExit) as excinfo,
    ):
        await main()
    assert excinfo.value.code == 2


def test_console_entry_point_is_synchronous():
    """``[project.scripts]`` must target a sync callable.

    setuptools invokes ``sys.exit(target())``; pointing it at the coroutine
    function ``main`` produced ``<coroutine object main ...>`` and exit code 1
    without ever running a scan. ``run`` is the real console-script target.
    """
    assert not inspect.iscoroutinefunction(run)
    assert inspect.iscoroutinefunction(main)


def test_console_entry_point_executes_scan(tmp_path, monkeypatch):
    """``run()`` must actually drive a scan end to end."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")
    with patch(
        "sys.argv",
        ["credsclaw", "--mode", "local", "--dir", str(tmp_path), "--providers", "openai"],
    ):
        run()
    assert (tmp_path / "output" / "audit.log").exists()
