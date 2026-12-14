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
from portctl.cli import (
    EXIT_ERROR,
    EXIT_NOT_FOUND,
    EXIT_OK,
    EXIT_PERMISSION_DENIED,
    EXIT_REFUSED,
    _cli_entry,
    _parse_port_target,
    app,
)
from portctl.display import render_inspect, render_kill_result, render_table, sanitize_terminal_text
from portctl.scanner import ProcessInfo, ScanAccessDenied, ScanResult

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
        assert res_kill.exit_code == EXIT_REFUSED
        assert "protected process" in res_kill.output

        res_clean = runner.invoke(app, ["clean", "--dry-run"])
        assert res_clean.exit_code == EXIT_REFUSED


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


def test_parse_port_target_rejects_unicode_underscores_and_malformed() -> None:
    bad_inputs = (
        "0", "-1", "65536", "8010-8000", "0-10", "1-65536",
        "3_000", "+3000", "٣٠٠٠", "３０００", "8000-", "1-2-3", "",
    )
    for bad in bad_inputs:
        assert _parse_port_target(bad) is None


def test_display_sanitizes_ansi_osc_and_control_chars_and_disambiguates_dual_stack() -> None:
    dirty = "\x1b[31mnode\x1b[0m\x1b]52;c;ZGF0YQ==\x07\rspoof\nline"
    cleaned = sanitize_terminal_text(dirty)
    assert "\x1b" not in cleaned
    assert "\r" not in cleaned
    assert "\n" not in cleaned
    assert "node" in cleaned
    assert "spoof" in cleaned

    # Dual-stack same port/scope gets (v4)/(v6) labels; show_all omits redundant --all hint
    buf = StringIO()
    c = Console(file=buf, force_terminal=False, width=140)
    procs = [
        ProcessInfo(
            port=5432, pid=100, process_name="postgres\x1b[31m",
            bind_address="127.0.0.1", bind_scope="local",
        ),
        ProcessInfo(
            port=5432, pid=100, process_name="postgres",
            bind_address="::1", bind_scope="local",
        ),
    ]
    render_table(c, procs, show_all=True)
    out = buf.getvalue()
    assert "local (v4)" in out
    assert "local (v6)" in out
    assert "\x1b" not in out
    assert "--all" not in out

    # Negative / overflow create_time in render_inspect never crashes (Windows pre-epoch guard)
    buf_i = StringIO()
    ci = Console(file=buf_i, force_terminal=False)
    weird_time = ProcessInfo(
        port=8000, pid=200, process_name="node", create_time=-9999999999999.0,
        bind_address="127.0.0.1", bind_scope="local", user="alice",
    )
    render_inspect(ci, weird_time, None, [])
    assert "alice" in buf_i.getvalue()


def test_piped_table_never_truncates_values() -> None:
    buf = StringIO()
    c = Console(file=buf, force_terminal=False)
    procs = [
        ProcessInfo(
            port=54321,
            pid=987654,
            process_name="T3 Code (Beta)",
            project_name="very-long-workspace-project",
            framework="Docker (PostgreSQL)",
            uptime_seconds=90000,
            memory_bytes=524 * 1024 * 1024,
            bind_address="127.0.0.1",
            bind_scope="local",
            status_label="healthy",
        ),
    ]
    render_table(c, procs)
    out = buf.getvalue()
    assert ":54321" in out
    assert "987654" in out
    assert "T3 Code (Beta)" in out
    assert "very-long-workspace-project" in out
    assert "Docker (PostgreSQL)" in out
    assert "healthy" in out
    assert "…" not in out


def test_cli_cmd_sanitizes_ansi_on_tty_and_preserves_when_piped() -> None:
    malicious = ProcessInfo(
        port=8000,
        pid=555,
        process_name="python",
        cmdline=["python", "-c", "\x1b]52;c;ZGF0YQ==\x07\x1b[31mhi\x1b[0m"],
        bind_address="127.0.0.1",
        bind_scope="local",
    )
    with patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[malicious])):
        with (
            patch("portctl.cli._is_interactive_stdout", return_value=True),
            patch("portctl.cli.copy_to_clipboard", return_value=True) as mock_copy,
        ):
            res_tty = runner.invoke(app, ["cmd", "8000", "--copy"])
            assert res_tty.exit_code == EXIT_OK
            assert "\x1b" not in res_tty.output
            assert "\x07" not in res_tty.output
            assert "hi" in res_tty.output
            # Clipboard still receives the exact raw command text
            assert "\x1b]52;c;ZGF0YQ==\x07" in mock_copy.call_args.args[0]

        with patch("portctl.cli._is_interactive_stdout", return_value=False):
            res_pipe = runner.invoke(app, ["cmd", "8000"])
            assert res_pipe.exit_code == EXIT_OK
            assert "\x1b]52;c;ZGF0YQ==\x07" in res_pipe.output
            assert "\x1b[31mhi\x1b[0m" in res_pipe.output


def test_cli_kill_exit_codes_and_pid_deduplication() -> None:
    # Free port -> EXIT_NOT_FOUND (3)
    with patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[])):
        assert runner.invoke(app, ["kill", "9999"]).exit_code == EXIT_NOT_FOUND

    # ScanAccessDenied -> EXIT_PERMISSION_DENIED (4)
    with patch("portctl.cli.scan_ports", side_effect=ScanAccessDenied()):
        assert runner.invoke(app, ["kill", "3000"]).exit_code == EXIT_PERMISSION_DENIED
        assert runner.invoke(app, ["--all"]).exit_code == EXIT_PERMISSION_DENIED
        assert runner.invoke(app, ["clean"]).exit_code == EXIT_PERMISSION_DENIED

    p_dev = ProcessInfo(
        port=3000, pid=500, process_name="node", normalized_name="node",
        bind_address="127.0.0.1", bind_scope="local", create_time=1000.0,
    )
    with (
        patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[p_dev])),
        patch("portctl.cli.kill_process", return_value=("permission_denied", "Port 3000 - denied")),
    ):
        assert runner.invoke(app, ["kill", "3000"]).exit_code == EXIT_PERMISSION_DENIED

    with (
        patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[p_dev])),
        patch("portctl.cli.kill_process", return_value=("failed", "Port 3000 - timeout")),
    ):
        assert runner.invoke(app, ["kill", "3000"]).exit_code == EXIT_ERROR

    # Dual-stack same PID + duplicate port args only signal PID ONCE and forward defaults explicitly
    p_v4 = ProcessInfo(
        port=3000, pid=501, process_name="node", normalized_name="node",
        bind_address="127.0.0.1", bind_scope="local", create_time=1000.0,
    )
    p_v6 = ProcessInfo(
        port=3000, pid=501, process_name="node", normalized_name="node",
        bind_address="::1", bind_scope="local", create_time=1000.0,
    )
    with (
        patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[p_v4, p_v6])),
        patch("portctl.cli.kill_process", return_value=("killed", "Killed node")) as mock_kill,
    ):
        res = runner.invoke(app, ["kill", "3000", "3000"])
        assert res.exit_code == EXIT_OK
        mock_kill.assert_called_once_with(p_v4, force=False, dry_run=False, timeout=3.0, escalate=False)

    # Custom --timeout and --escalate forwarded
    with (
        patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[p_dev])),
        patch("portctl.cli.kill_process", return_value=("killed", "Escalated")) as mock_kill,
    ):
        res_esc = runner.invoke(app, ["kill", "3000", "--timeout", "1.5", "--escalate"])
        assert res_esc.exit_code == EXIT_OK
        mock_kill.assert_called_once_with(p_dev, force=False, dry_run=False, timeout=1.5, escalate=True)

    # Invalid --timeout rejected
    assert runner.invoke(app, ["kill", "3000", "--timeout", "0"]).exit_code == EXIT_ERROR
    assert runner.invoke(app, ["kill", "3000", "--timeout", "-1"]).exit_code == EXIT_ERROR
    assert runner.invoke(app, ["clean", "--timeout", "0"]).exit_code == EXIT_ERROR


def test_cli_kill_confirmation_interactive_and_non_interactive() -> None:
    p_dev = ProcessInfo(
        port=3000, pid=500, process_name="node", normalized_name="node",
        bind_address="127.0.0.1", bind_scope="local", create_time=1000.0,
    )
    docker_p = ProcessInfo(
        port=5432, pid=600, process_name="com.docker.backend", normalized_name="com.docker.backend",
        bind_address="127.0.0.1", bind_scope="local", create_time=1000.0,
    )

    with (
        patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[docker_p])),
        patch("portctl.cli._is_interactive_stdin", return_value=False),
        patch("portctl.cli.kill_process", return_value=("killed", "Killed")) as mock_kill,
    ):
        assert runner.invoke(app, ["kill", "5432"]).exit_code == EXIT_REFUSED
        mock_kill.assert_not_called()

        assert runner.invoke(app, ["kill", "5432", "--yes"]).exit_code == EXIT_OK
        mock_kill.assert_called_once()

    with (
        patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[p_dev])),
        patch("portctl.cli._is_interactive_stdin", return_value=True),
        patch("portctl.cli.kill_process", return_value=("killed", "Killed")) as mock_kill,
    ):
        assert runner.invoke(app, ["kill", "3000", "--confirm"], input="n\n").exit_code == EXIT_REFUSED
        mock_kill.assert_not_called()

        assert runner.invoke(app, ["kill", "3000", "--confirm"], input="y\n").exit_code == EXIT_OK
        mock_kill.assert_called_once()


def test_cli_clean_confirmation_and_deduplication() -> None:
    orphan_v4 = ProcessInfo(
        port=8000, pid=700, process_name="node", normalized_name="node",
        bind_address="127.0.0.1", bind_scope="local", status_label="orphaned", create_time=1000.0,
    )
    orphan_v6 = ProcessInfo(
        port=8000, pid=700, process_name="node", normalized_name="node",
        bind_address="::1", bind_scope="local", status_label="orphaned", create_time=1000.0,
    )
    with (
        patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[orphan_v4, orphan_v6])),
        patch("portctl.cli._is_interactive_stdin", return_value=False),
        patch("portctl.cli.kill_process", return_value=("killed", "Killed")) as mock_kill,
    ):
        assert runner.invoke(app, ["clean"]).exit_code == EXIT_REFUSED
        mock_kill.assert_not_called()

        assert runner.invoke(app, ["clean", "--yes"]).exit_code == EXIT_OK
        mock_kill.assert_called_once_with(orphan_v4, force=False, dry_run=False, timeout=3.0, escalate=False)


def test_cli_free_trailing_command_isolation_and_recycled_pid(monkeypatch: pytest.MonkeyPatch) -> None:
    p_dev = ProcessInfo(
        port=3000, pid=500, process_name="node", normalized_name="node",
        bind_address="127.0.0.1", bind_scope="local", create_time=1000.0,
    )

    # `--` is only stripped for `free`, NOT for `kill`
    monkeypatch.setattr(sys, "argv", ["portctl", "kill", "--", "-1"])
    with pytest.raises(SystemExit) as exc:
        _cli_entry()
    assert exc.value.code == EXIT_ERROR

    # Trailing args after `free -- echo once` do not leak into next `free` call
    with (
        patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[])),
        patch("portctl.cli.subprocess.run", return_value=subprocess.CompletedProcess(["echo"], 0)) as mock_run,
    ):
        monkeypatch.setattr(sys, "argv", ["portctl", "free", "3000", "--", "echo", "once"])
        with pytest.raises(SystemExit) as exc1:
            _cli_entry()
        assert exc1.value.code == EXIT_OK
        assert mock_run.call_count == 1

        res_next = runner.invoke(app, ["free", "3000"])
        assert res_next.exit_code == EXIT_OK
        assert mock_run.call_count == 1

    # free treats recycled PID (already_gone with recycled message) as non-freed and skips command
    with (
        patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[p_dev])),
        patch(
            "portctl.cli.kill_process",
            return_value=("already_gone", "node (PID 500) on port 3000 - PID was recycled, skipping"),
        ),
        patch("portctl.cli.subprocess.run") as mock_run,
    ):
        monkeypatch.setattr(sys, "argv", ["portctl", "free", "3000", "--", "echo", "nope"])
        with pytest.raises(SystemExit) as exc2:
            _cli_entry()
        assert exc2.value.code == EXIT_ERROR
        mock_run.assert_not_called()

    with (
        patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[p_dev])),
        patch("portctl.cli.kill_process", return_value=("dry_run", "Would kill node")) as mock_kill,
        patch("portctl.cli.subprocess.run") as mock_run,
    ):
        monkeypatch.setattr(sys, "argv", ["portctl", "free", "3000", "--dry-run", "--", "echo", "nope"])
        with pytest.raises(SystemExit) as exc3:
            _cli_entry()
        assert exc3.value.code == EXIT_OK
        mock_kill.assert_called_once()
        mock_run.assert_not_called()


def test_dry_run_matches_real_run_refusal_and_permission_exit_codes(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    docker_p = ProcessInfo(
        port=5432, pid=600, process_name="com.docker.backend", normalized_name="com.docker.backend",
        bind_address="127.0.0.1", bind_scope="local", create_time=1000.0,
    )
    p_dev = ProcessInfo(
        port=3000, pid=500, process_name="node", normalized_name="node",
        bind_address="127.0.0.1", bind_scope="local", create_time=1000.0,
    )
    orphan = ProcessInfo(
        port=8000, pid=700, process_name="node", normalized_name="node",
        bind_address="127.0.0.1", bind_scope="local", status_label="orphaned", create_time=1000.0,
    )
    zombie = ProcessInfo(
        port=8001, pid=701, process_name="node", normalized_name="node",
        bind_address="127.0.0.1", bind_scope="local", status_label="zombie", create_time=1000.0,
    )

    # 1. Container proxy dry-run non-interactive without --yes -> exit 5 (same as real run)
    with (
        patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[docker_p])),
        patch("portctl.cli._is_interactive_stdin", return_value=False),
    ):
        res_ref = runner.invoke(app, ["kill", "5432", "--dry-run"])
        assert res_ref.exit_code == EXIT_REFUSED
        assert "would require confirmation" in res_ref.output
        assert "--yes" in res_ref.output
        assert "Would kill" not in res_ref.output

        # With --yes -> exit 0 and "Would kill"
        res_ok = runner.invoke(app, ["kill", "5432", "--dry-run", "--yes"])
        assert res_ok.exit_code == EXIT_OK
        assert "Would kill" in res_ok.output

        # free --dry-run on container proxy without --yes -> exit 5 and skips command
        monkeypatch.setattr(sys, "argv", ["portctl", "free", "5432", "--dry-run", "--", "echo", "hi"])
        with pytest.raises(SystemExit) as free_exc:
            _cli_entry()
        assert free_exc.value.code == EXIT_REFUSED
        cap = capsys.readouterr()
        assert "Would run:" not in cap.out
        assert "Would skip command" in cap.err

    # 2. --confirm --dry-run non-interactive without --yes -> exit 5
    with (
        patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[p_dev])),
        patch("portctl.cli._is_interactive_stdin", return_value=False),
    ):
        res_conf = runner.invoke(app, ["kill", "3000", "--confirm", "--dry-run"])
        assert res_conf.exit_code == EXIT_REFUSED
        assert "would require confirmation" in res_conf.output

    # 3. Zombie dry-run -> exit 5; root-owned process as non-root POSIX dry-run -> exit 4
    with patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[zombie])):
        assert runner.invoke(app, ["kill", "8001", "--dry-run"]).exit_code == EXIT_REFUSED

    monkeypatch.setattr("portctl.killer.sys.platform", "linux")
    monkeypatch.setattr("portctl.cli.sys.platform", "linux")
    root_nginx = ProcessInfo(
        port=80, pid=900, process_name="nginx", user="root", uid=0,
        bind_address="0.0.0.0", bind_scope="public", create_time=1000.0,
    )
    with (
        patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[root_nginx])),
        patch("portctl.killer.os.geteuid", return_value=501, create=True),
        patch("portctl.cli.os.geteuid", return_value=501, create=True),
    ):
        res_perm = runner.invoke(app, ["kill", "80", "--dry-run"])
        assert res_perm.exit_code == EXIT_PERMISSION_DENIED
        assert "Would kill" not in res_perm.output

    # 4. clean --dry-run non-interactive without --yes -> exit 5; with --yes -> exit 0; interactive -> exit 0
    with (
        patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[orphan])),
        patch("portctl.cli._is_interactive_stdin", return_value=False),
    ):
        res_clean_ref = runner.invoke(app, ["clean", "--dry-run"])
        assert res_clean_ref.exit_code == EXIT_REFUSED
        assert "--yes" in res_clean_ref.output

        res_clean_yes = runner.invoke(app, ["clean", "--dry-run", "--yes"])
        assert res_clean_yes.exit_code == EXIT_OK
        assert "Would kill" in res_clean_yes.output

    with (
        patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[orphan])),
        patch("portctl.cli._is_interactive_stdin", return_value=True),
    ):
        res_clean_tty = runner.invoke(app, ["clean", "--dry-run"])
        assert res_clean_tty.exit_code == EXIT_OK
        assert "Would prompt for confirmation" in res_clean_tty.output


def test_cli_cmd_open_copy_edge_cases() -> None:
    # cmd: free port -> EXIT_NOT_FOUND; access denied -> EXIT_PERMISSION_DENIED; dual-stack deduplicated
    with patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[])):
        assert runner.invoke(app, ["cmd", "9999"]).exit_code == EXIT_NOT_FOUND

    denied_p = ProcessInfo(port=80, pid=42, process_name="[access denied]", cmdline=None)
    with patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[denied_p])):
        assert runner.invoke(app, ["cmd", "80"]).exit_code == EXIT_PERMISSION_DENIED

    p1 = ProcessInfo(port=8000, pid=55, process_name="python", cmdline=["python", "app.py"], bind_address="127.0.0.1")
    p2 = ProcessInfo(port=8000, pid=55, process_name="python", cmdline=["python", "app.py"], bind_address="::1")
    with patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[p1, p2])):
        res = runner.invoke(app, ["cmd", "8000"])
        assert res.exit_code == EXIT_OK
        assert res.output.strip().splitlines() == ["python app.py"]

    # open/copy failures return non-zero
    with patch("portctl.cli.webbrowser.open", return_value=False):
        assert runner.invoke(app, ["open", "3000"]).exit_code == EXIT_ERROR

    with patch("portctl.cli.copy_to_clipboard", return_value=False):
        assert runner.invoke(app, ["copy", "3000"]).exit_code == EXIT_ERROR


def test_uninspectable_port_check_range_kill_free_and_cmd(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    incomplete = ScanResult(processes=[], pids_missing=True, sockets_incomplete=True)

    def fake_probe(port: int) -> bool:
        return port == 8021

    with (
        patch("portctl.cli.scan_ports", return_value=incomplete),
        patch("portctl.cli.probe_port_in_use", side_effect=fake_probe),
    ):
        # Single-port check on uninspectable in-use port exits 4, never says available
        monkeypatch.setattr(sys, "argv", ["portctl", "8021"])
        with pytest.raises(SystemExit) as exc:
            _cli_entry()
        assert exc.value.code == EXIT_PERMISSION_DENIED
        out = capsys.readouterr().out
        assert "cannot inspect" in out
        assert "available" not in out

        # Single-port check on genuinely free port still exits 0 and says available
        monkeypatch.setattr(sys, "argv", ["portctl", "8020"])
        _cli_entry()
        assert "Port 8020 is available" in capsys.readouterr().out

        # Range scan flags uninspectable port and exits 4
        monkeypatch.setattr(sys, "argv", ["portctl", "8020-8022"])
        with pytest.raises(SystemExit) as range_exc:
            _cli_entry()
        assert range_exc.value.code == EXIT_PERMISSION_DENIED
        range_out = capsys.readouterr().out
        assert ":8020 free" in range_out
        assert ":8021 in use by a process portctl cannot inspect" in range_out
        assert ":8022 free" in range_out

        # kill exits 4 (not 3)
        res_kill = runner.invoke(app, ["kill", "8021"])
        assert res_kill.exit_code == EXIT_PERMISSION_DENIED
        assert "cannot inspect" in res_kill.output

        # cmd exits 4 (not 3)
        res_cmd = runner.invoke(app, ["cmd", "8021"])
        assert res_cmd.exit_code == EXIT_PERMISSION_DENIED
        assert "cannot inspect" in res_cmd.output

        # free exits 4 and MUST NOT run trailing command
        with patch("portctl.cli.subprocess.run") as mock_run:
            monkeypatch.setattr(sys, "argv", ["portctl", "free", "8021", "--", "echo", "started"])
            with pytest.raises(SystemExit) as free_exc:
                _cli_entry()
            assert free_exc.value.code == EXIT_PERMISSION_DENIED
            mock_run.assert_not_called()

        # free --dry-run exits 4 and does not claim it would run the command
        monkeypatch.setattr(sys, "argv", ["portctl", "free", "8021", "--dry-run", "--", "echo", "started"])
        with pytest.raises(SystemExit) as dry_exc:
            _cli_entry()
        assert dry_exc.value.code == EXIT_PERMISSION_DENIED
        dry_captured = capsys.readouterr()
        assert "Would run:" not in dry_captured.out
        assert "Would skip command" in dry_captured.err


def test_linux_pid0_unknown_owner_exits_4_and_stops_free(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("portctl.killer.sys.platform", "linux")
    unknown = ProcessInfo(port=80, pid=0, process_name="[unknown]", bind_address="0.0.0.0", bind_scope="public")
    with patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[unknown], pids_missing=True)):
        res_kill = runner.invoke(app, ["kill", "80"])
        assert res_kill.exit_code == EXIT_PERMISSION_DENIED
        assert "cannot inspect" in res_kill.output

        with patch("portctl.cli.subprocess.run") as mock_run:
            monkeypatch.setattr(sys, "argv", ["portctl", "free", "80", "--", "echo", "started"])
            with pytest.raises(SystemExit) as exc:
                _cli_entry()
            assert exc.value.code == EXIT_PERMISSION_DENIED
            mock_run.assert_not_called()


def test_shared_socket_parent_child_kill_exits_0_when_child_already_gone() -> None:
    parent = ProcessInfo(port=8000, pid=71406, ppid=100, process_name="python", create_time=1000.0)
    child = ProcessInfo(port=8000, pid=71416, ppid=71406, process_name="python", create_time=1000.1)
    # Even if scan returns child before parent (e.g. wrapped PIDs), parent must be signalled first
    with (
        patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[child, parent])),
        patch(
            "portctl.cli.kill_process",
            side_effect=[
                ("killed", "Killed python (PID 71406) on port 8000"),
                ("already_gone", "python (PID 71416) on port 8000 - already exited"),
            ],
        ) as mock_kill,
    ):
        res = runner.invoke(app, ["kill", "8000"])
        assert res.exit_code == EXIT_OK
        assert [c.args[0].pid for c in mock_kill.call_args_list] == [71406, 71416]
        assert "Killed python (PID 71406)" in res.output
        assert "already exited" in res.output


def test_help_epilog_documents_exit_codes_and_non_interactive_refusal() -> None:
    env_variants: tuple[dict[str, str], ...] = (
        {"CI": "true", "GITHUB_ACTIONS": "true", "TERM": "xterm", "COLUMNS": "80"},
        {"NO_COLOR": "1", "TERM": "dumb", "COLUMNS": "80"},
    )
    for env in env_variants:
        for args in (["--help"], ["kill", "--help"], ["free", "--help"], ["clean", "--help"]):
            res = runner.invoke(app, args, env=env)
            assert res.exit_code == EXIT_OK
            plain = " ".join(sanitize_terminal_text(res.output).split())
            assert "Exit codes:" in plain
            assert "--yes" in plain
            assert "exit code 5" in plain


def test_pid0_owner_check_and_range_exit_4(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    # Linux /proc shows a root-owned listener without its PID: the check and range
    # views must report it as uninspectable (exit 4), not as a healthy "PID 0" process.
    unknown = ProcessInfo(port=22, pid=0, process_name="[unknown]", bind_address="0.0.0.0", bind_scope="public")
    with patch("portctl.cli.scan_ports", return_value=ScanResult(processes=[unknown], pids_missing=True)):
        monkeypatch.setattr(sys, "argv", ["portctl", "22"])
        with pytest.raises(SystemExit) as exc:
            _cli_entry()
        assert exc.value.code == EXIT_PERMISSION_DENIED
        out = capsys.readouterr().out
        assert "cannot inspect" in out
        assert "PID 0" not in out
        assert "portctl kill 22" not in out

        monkeypatch.setattr(sys, "argv", ["portctl", "20-23"])
        with pytest.raises(SystemExit) as range_exc:
            _cli_entry()
        assert range_exc.value.code == EXIT_PERMISSION_DENIED
        range_out = capsys.readouterr().out
        assert ":22 in use by a process portctl cannot inspect" in range_out
        assert "PID 0" not in range_out
        assert ":21 free" in range_out


def test_large_range_is_probed_not_left_unverified(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    incomplete = ScanResult(processes=[], pids_missing=True, sockets_incomplete=True)
    with (
        patch("portctl.cli.scan_ports", return_value=incomplete),
        patch("portctl.cli.probe_port_in_use", side_effect=lambda port: port == 8021),
    ):
        monkeypatch.setattr(sys, "argv", ["portctl", "3000-9000"])
        with pytest.raises(SystemExit) as exc:
            _cli_entry()
        assert exc.value.code == EXIT_PERMISSION_DENIED
        out = capsys.readouterr().out
        assert "unverified" not in out
        assert ":3000 free" in out
        assert ":8021 in use by a process portctl cannot inspect" in out
