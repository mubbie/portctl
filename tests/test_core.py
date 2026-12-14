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


def test_framework_detection_edge_cases_and_malformed_configs(tmp_path: Path) -> None:
    find_project_root.cache_clear()
    _detect_from_project.cache_clear()

    # Path segments like my-app-ng or next-gen must not false-positive as Angular / Next.js
    assert detect_framework(["python", "/Users/dev/my-app-ng/server.py"], "python3.13", None) == "Python"
    assert detect_framework(["node", "/Users/dev/next-gen/index.js"], "node", None) == "Node.js"
    assert detect_framework(["sh", "-c", "uvicorn app:app --port 8000"], "sh", None) == "FastAPI"
    assert detect_framework(["node", "C:\\app\\node_modules\\.bin\\vite.cmd"], "node.exe", None) == "Vite"

    # Versioned runtimes and container proxies
    assert detect_framework(None, "python3.13", None) == "Python"
    assert detect_framework(None, "ruby3.3", None) == "Ruby"
    assert detect_framework(None, "php8.3", None) == "PHP"
    assert detect_framework(None, "nodejs", None) == "Node.js"
    assert detect_framework(None, "beam.smp", None) == "Erlang"
    for proxy in ("orbstack", "gvproxy", "limactl", "rootlessport", "vpnkit"):
        assert is_docker_process(proxy)

    # Non-dict JSON in package.json must not crash with AttributeError
    bad_json_proj = tmp_path / "bad-json"
    bad_json_proj.mkdir()
    (bad_json_proj / "package.json").write_text("[1, 2, 3]", encoding="utf-8")
    assert detect_framework(["node", "app.js"], "node", bad_json_proj) == "Node.js"

    # Non-UTF-8 bytes in package.json and pyproject.toml must not raise UnicodeDecodeError
    bad_utf8_proj = tmp_path / "bad-utf8"
    bad_utf8_proj.mkdir()
    (bad_utf8_proj / "package.json").write_bytes(b"\xff\xfe\x80\x81")
    (bad_utf8_proj / "pyproject.toml").write_bytes(b"\xff\xfe[project]\ndependencies = [\"flask\"]\n")
    _detect_from_project.cache_clear()
    assert detect_framework(["python", "app.py"], "python", bad_utf8_proj) in ("Flask", "Python")

    # Commented-out framework or description text in pyproject.toml should not misclassify (3.10 & 3.11+)
    comment_proj = tmp_path / "comment-only"
    comment_proj.mkdir()
    (comment_proj / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndescription = "not using flask"\n# django\ndependencies = ["requests"]\n',
        encoding="utf-8",
    )
    _detect_from_project.cache_clear()
    assert detect_framework(["python", "app.py"], "python", comment_proj) == "Python"
    with patch("portctl.frameworks.tomllib", None):
        _detect_from_project.cache_clear()
        assert detect_framework(["python", "app.py"], "python", comment_proj) == "Python"

    poetry_proj = tmp_path / "poetry-app"
    poetry_proj.mkdir()
    (poetry_proj / "pyproject.toml").write_text(
        '[tool.poetry.dependencies]\npython = "^3.10"\nfastapi = "^0.115"\n',
        encoding="utf-8",
    )
    with patch("portctl.frameworks.tomllib", None):
        _detect_from_project.cache_clear()
        assert detect_framework(["python", "app.py"], "python", poetry_proj) == "FastAPI"

    # Non-finite uptime returns "-"
    assert format_uptime(float("nan")) == "-"
    assert format_uptime(float("inf")) == "-"
    assert format_uptime(float("-inf")) == "-"

    # Home directory itself is never treated as a dev project root
    fake_home = tmp_path / "fakehome"
    fake_home.mkdir()
    (fake_home / ".git").mkdir()
    find_project_root.cache_clear()
    with patch("portctl.frameworks.Path.home", return_value=fake_home):
        assert find_project_root(str(fake_home)) is None


def test_classifier_versioned_runtimes() -> None:
    py313 = ProcessInfo(port=8000, pid=301, process_name="python3.13", normalized_name="python3.13")
    assert is_dev_process(py313) is True
    orb = ProcessInfo(port=5432, pid=302, process_name="OrbStack", normalized_name="orbstack")
    assert is_dev_process(orb) is True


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
