"""Isolated tests for display rendering and CLI commands."""

from __future__ import annotations

import subprocess
import sys
from io import StringIO
from unittest.mock import patch

import pytest
from rich.console import Console
from typer.testing import CliRunner

from portctl import __version__
from portctl.cli import _cli_entry, _parse_port_target, app
from portctl.display import render_inspect, render_kill_result, render_table
from portctl.scanner import ProcessInfo, ScanResult

runner = CliRunner()


def test_display_escapes_rich_markup_safely() -> None:
    # Empty table has valid Rich markup even with force_terminal=True
    buf_empty = StringIO()
    c_empty = Console(file=buf_empty, force_terminal=True)
    render_table(c_empty, [])
    assert "portctl --all" in buf_empty.getvalue()

    # [unknown] and [access denied] are preserved, not stripped as Rich tags
    buf_tbl = StringIO()
    c_tbl = Console(file=buf_tbl, force_terminal=False)
    procs = [
        ProcessInfo(port=3000, pid=0, process_name="[unknown]", bind_address="127.0.0.1", bind_scope="local"),
        ProcessInfo(
            port=3001, pid=42, process_name="[access denied]", project_name="[proj]",
            bind_address="0.0.0.0", bind_scope="public",
        ),
    ]
    render_table(c_tbl, procs)
    out = buf_tbl.getvalue()
    assert "[unknown]" in out
    assert "[access denied]" in out
    assert "[proj]" in out

    # Brackets and closing tags like [/] in cmdline/cwd/branch do not raise MarkupError
    buf_insp = StringIO()
    c_insp = Console(file=buf_insp, force_terminal=False)
    tricky = ProcessInfo(
        port=8000,
        pid=123,
        process_name="python[/]",
        cmdline=["python", "-c", "x='[/]'; print([1, 2])"],
        cwd="/tmp/[work]/[/]",
        project_name="[work]",
        framework="FastAPI",
        bind_address="127.0.0.1",
        bind_scope="local",
    )
    render_inspect(c_insp, tricky, "feat/[test][/]", [(123, "python[/]")])
    insp_out = buf_insp.getvalue()
    assert "python[/]" in insp_out
    assert "feat/[test][/]" in insp_out

    buf_kill = StringIO()
    c_kill = Console(file=buf_kill, force_terminal=False)
    render_kill_result(c_kill, "failed", "Port 8000 - [/] error")
    assert "[/] error" in buf_kill.getvalue()


def test_parse_port_target() -> None:
    assert _parse_port_target("3000") == ("single", 3000, 3000)
    assert _parse_port_target("8000-8010") == ("range", 8000, 8010)
    assert _parse_port_target("0") is None
    assert _parse_port_target("0-10") is None
    assert _parse_port_target("65536") is None
    assert _parse_port_target("8010-8000") is None
    assert _parse_port_target("abc") is None


def test_cli_list_limit_and_port_validation() -> None:
    fake_proc = ProcessInfo(
        port=3000, pid=1234, process_name="node", normalized_name="node",
        cmdline=["node", "index.js"], framework="Express",
        bind_address="127.0.0.1", bind_scope="local",
    )
    with patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[fake_proc])):
        res_ok = runner.invoke(app, ["--limit", "1"])
        assert res_ok.exit_code == 0
        assert ":3000" in res_ok.output

        res_bad_limit = runner.invoke(app, ["--limit", "0"])
        assert res_bad_limit.exit_code == 1
        assert "positive integer" in res_bad_limit.output

    # Invalid ports rejected before scanning or side effects
    for bad_args in (
        ["kill", "0"],
        ["kill", "70000"],
        ["free", "0"],
        ["cmd", "70000"],
        ["open", "0"],
        ["copy", "70000"],
    ):
        res = runner.invoke(app, bad_args)
        assert res.exit_code == 1
        assert "Invalid port" in res.output


def test_cli_cmd_outputs_unmangled_command() -> None:
    fake_proc = ProcessInfo(
        port=8000, pid=555, process_name="python",
        cmdline=["python", "-c", "print([1, 2])"],
        bind_address="127.0.0.1", bind_scope="local",
    )
    with patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[fake_proc])):
        res = runner.invoke(app, ["cmd", "8000"])
        assert res.exit_code == 0
        assert "[1, 2]" in res.output


def test_cli_kill_and_clean_exit_codes_and_hints() -> None:
    protected = ProcessInfo(
        port=22, pid=10, process_name="sshd", normalized_name="sshd",
        bind_address="0.0.0.0", bind_scope="public", status_label="orphaned",
    )
    with (
        patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[protected], pids_missing=True)),
        patch("portctl.cli.kill_process", return_value=("skipped", "Port 22 - sshd is a protected process, skipping")),
    ):
        res_kill = runner.invoke(app, ["kill", "22"])
        assert res_kill.exit_code == 1
        assert "protected process" in res_kill.output

        res_clean = runner.invoke(app, ["clean", "--dry-run"])
        assert res_clean.exit_code == 1


def test_cli_free_runs_trailing_command_and_handles_missing_binary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with (
        patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[])),
        patch(
            "portctl.cli.subprocess.run",
            return_value=subprocess.CompletedProcess(["echo", "ok"], 0),
        ) as mock_run,
    ):
        monkeypatch.setattr(sys, "argv", ["portctl", "free", "3000", "--", "echo", "ok"])
        with pytest.raises(SystemExit) as exc:
            _cli_entry()
        assert exc.value.code == 0
        mock_run.assert_called_once_with(["echo", "ok"])

    with (
        patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[])),
        patch("portctl.cli.subprocess.run", side_effect=FileNotFoundError("not found")),
    ):
        monkeypatch.setattr(sys, "argv", ["portctl", "free", "3000", "--", "no_such_bin"])
        with pytest.raises(SystemExit) as exc:
            _cli_entry()
        assert exc.value.code == 1


def test_cli_open_and_copy_mocked() -> None:
    with patch("portctl.cli.webbrowser.open") as mock_open:
        res = runner.invoke(app, ["open", "3000"])
        assert res.exit_code == 0
        mock_open.assert_called_once_with("http://localhost:3000")

    with patch("portctl.cli.copy_to_clipboard", return_value=True) as mock_copy:
        res = runner.invoke(app, ["copy", "3000"])
        assert res.exit_code == 0
        mock_copy.assert_called_once_with("http://localhost:3000")


def test_cli_port_and_range_inspection(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    p1 = ProcessInfo(
        port=8000, pid=111, process_name="python", framework="FastAPI",
        bind_address="127.0.0.1", bind_scope="local",
    )
    p2 = ProcessInfo(
        port=8000, pid=111, process_name="python", framework="FastAPI",
        bind_address="::1", bind_scope="local",
    )
    with (
        patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[p1, p2])),
        patch("portctl.cli.get_git_branch", return_value="main"),
        patch("portctl.cli.get_process_tree", return_value=[(111, "python")]),
    ):
        monkeypatch.setattr(sys, "argv", ["portctl", "8000"])
        _cli_entry()
        out = capsys.readouterr().out
        assert "127.0.0.1" in out
        assert "::1" in out

        monkeypatch.setattr(sys, "argv", ["portctl", "8000-8001"])
        _cli_entry()
        range_out = capsys.readouterr().out
        assert ":8000" in range_out
        assert ":8001" in range_out
        assert "free" in range_out


def test_cli_update_distinguishes_upgraded_vs_up_to_date() -> None:
    pip_upgraded = subprocess.CompletedProcess(
        args=[],
        returncode=0,
        stdout="Requirement already satisfied: psutil>=5.9\nSuccessfully installed portctl-9.9.9\n",
        stderr="",
    )
    ver_check = subprocess.CompletedProcess(args=[], returncode=0, stdout="9.9.9\n", stderr="")
    with patch("portctl.cli.subprocess.run", side_effect=[pip_upgraded, ver_check]):
        res = runner.invoke(app, ["update"])
        assert res.exit_code == 0
        assert f"Updated: {__version__} -> 9.9.9" in res.output

    pip_noop = subprocess.CompletedProcess(
        args=[], returncode=0, stdout="Requirement already satisfied: portctl\n", stderr=""
    )
    with patch("portctl.cli.subprocess.run", return_value=pip_noop):
        res = runner.invoke(app, ["update"])
        assert res.exit_code == 0
        assert f"Already up to date ({__version__})." in res.output
