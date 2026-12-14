"""Tests for formatting, framework detection, and classification."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from portctl.classifier import is_dev_process
from portctl.frameworks import (
    _detect_from_project,
    detect_framework,
    find_project_root,
    is_docker_process,
)
from portctl.scanner import ProcessInfo
from portctl.utils import (
    copy_to_clipboard,
    format_command,
    format_memory,
    format_uptime,
    normalize_process_name,
)


def test_utils_formatting() -> None:
    assert normalize_process_name("Python.EXE") == "python"
    assert normalize_process_name("node") == "node"

    assert format_uptime(0) == "-"
    assert format_uptime(-5) == "-"
    assert format_uptime(45) == "45s"
    assert format_uptime(125) == "2m"
    assert format_uptime(3660) == "1h 1m"
    assert format_uptime(7200) == "2h"
    assert format_uptime(90000) == "1d 1h"
    assert format_uptime(86400) == "1d"

    assert format_memory(0) == "-"
    assert format_memory(512) == "512 B"
    assert format_memory(2048) == "2.0 KB"
    assert format_memory(5 * 1024 * 1024) == "5.0 MB"
    assert format_memory(2 * 1024 * 1024 * 1024) == "2.0 GB"

    assert format_command(None) is None
    assert format_command([]) is None
    assert "server.py" in (format_command(["python", "server.py"]) or "")


def test_copy_to_clipboard_mocked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("portctl.utils.sys.platform", "darwin")
    with patch("portctl.utils.subprocess.run") as mock_run:
        assert copy_to_clipboard("hello") is True
        mock_run.assert_called_once()

    monkeypatch.setattr("portctl.utils.sys.platform", "linux")
    with patch(
        "portctl.utils.subprocess.run",
        side_effect=[FileNotFoundError, FileNotFoundError, subprocess.CompletedProcess([], 0)],
    ) as mock_run:
        assert copy_to_clipboard("hello") is True
        assert mock_run.call_count == 3
        assert mock_run.call_args_list[2].args[0] == ["wl-copy"]

    with patch("portctl.utils.subprocess.run", side_effect=OSError("no clipboard")):
        assert copy_to_clipboard("hello") is False


def test_framework_and_project_detection(tmp_path: Path) -> None:
    find_project_root.cache_clear()
    _detect_from_project.cache_clear()

    # Nested project with package.json
    node_proj = tmp_path / "web-app"
    nested = node_proj / "src" / "pages"
    nested.mkdir(parents=True)
    (node_proj / "package.json").write_text(
        json.dumps({"dependencies": {"next": "15.0.0"}}),
        encoding="utf-8",
    )

    root = find_project_root(str(nested))
    assert root == node_proj.resolve()
    assert detect_framework(["node", "server.js"], "node", root) == "Next.js"

    # Python project with mixed-case dependency in pyproject.toml
    py_proj = tmp_path / "api-svc"
    py_proj.mkdir()
    (py_proj / "pyproject.toml").write_text(
        '[project]\ndependencies = ["FastAPI>=0.115"]\n',
        encoding="utf-8",
    )
    assert detect_framework(["python", "main.py"], "python3", py_proj) == "FastAPI"

    # Docker with well-known port
    assert is_docker_process("com.docker.backend")
    assert detect_framework(None, "docker-proxy", None, port=5432) == "Docker (PostgreSQL)"
    assert detect_framework(None, "docker-proxy", None, port=12345) == "Docker"

    # Command keyword detection
    assert detect_framework(["python", "-m", "uvicorn", "app:app"], "python", None) == "FastAPI"

    # Process fallback
    assert detect_framework(None, "go", None) == "Go"

    # Unreadable/broken cwd path does not crash
    with patch("portctl.frameworks.Path.resolve", side_effect=OSError("deleted cwd")):
        find_project_root.cache_clear()
        assert find_project_root("/nonexistent/deleted") is None


def test_classifier_signals(tmp_path: Path) -> None:
    system_proc = ProcessInfo(
        port=22, pid=100, process_name="sshd", normalized_name="sshd",
    )
    assert is_dev_process(system_proc) is False

    runtime_proc = ProcessInfo(
        port=3000, pid=200, process_name="node", normalized_name="node",
    )
    assert is_dev_process(runtime_proc) is True

    proj_proc = ProcessInfo(
        port=8080, pid=201, process_name="mybin", normalized_name="mybin",
        project_root=tmp_path,
    )
    assert is_dev_process(proj_proc) is True

    docker_proc = ProcessInfo(
        port=5432, pid=202, process_name="docker-proxy", normalized_name="docker-proxy",
    )
    assert is_dev_process(docker_proc) is True
