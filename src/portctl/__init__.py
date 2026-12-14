"""portctl — manage your ports.

A cross-platform CLI for viewing, inspecting, and killing processes on TCP ports.
Uses psutil for cross-platform support (macOS, Linux, Windows).
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    __version__: str


def __getattr__(name: str) -> str:
    if name == "__version__":
        from importlib.metadata import PackageNotFoundError, version

        try:
            resolved = version("portctl")
        except PackageNotFoundError:
            resolved = "0.0.0+unknown"
        globals()["__version__"] = resolved
        return resolved
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
