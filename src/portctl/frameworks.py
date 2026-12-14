"""Framework and project detection rules."""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional

from portctl.utils import normalize_process_name

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]

# --- Project root detection ---

PROJECT_MARKERS = [
    "package.json",
    "pyproject.toml",
    "Cargo.toml",
    "go.mod",
    "Gemfile",
    "pom.xml",
    "build.gradle",
    "mix.exs",
    "composer.json",
    ".git",
]

MAX_WALK_DEPTH = 15
MAX_CONFIG_FILE_BYTES = 1_048_576  # 1 MiB safety cap


@lru_cache(maxsize=256)
def find_project_root(cwd: Optional[str]) -> Optional[Path]:
    """Walk up from cwd looking for a project marker. Cached by cwd string."""
    if not cwd:
        return None
    try:
        path = Path(cwd).resolve()
    except (OSError, RuntimeError):
        return None
    try:
        home: Optional[Path] = Path.home().resolve()
    except (OSError, RuntimeError):
        home = None
    for _ in range(MAX_WALK_DEPTH):
        if home is not None and path == home:
            break
        for marker in PROJECT_MARKERS:
            try:
                if (path / marker).exists():
                    return path
            except OSError:
                continue
        parent = path.parent
        if parent == path:
            break
        path = parent
    return None


def project_name_from_root(root: Optional[Path]) -> Optional[str]:
    if root is None:
        return None
    return root.name


# --- Docker / container proxy detection (single source of truth) ---

DOCKER_NAMES: set[str] = {
    "docker",
    "docker-sandbox",
    "docker-proxy",
    "com.docker.backend",
    "com.docker.vpnkit",
    "vpnkit",
    "vpnkit-bridge",
    "orbstack",
    "orbstack helper",
    "gvproxy",
    "limactl",
    "podman",
    "rootlessport",
}
DOCKER_PREFIX = "com.docker"


def is_docker_process(process_name: Optional[str]) -> bool:
    if not process_name:
        return False
    name = normalize_process_name(process_name)
    return name in DOCKER_NAMES or name.startswith(DOCKER_PREFIX)


# Well-known port -> service name (for Docker-proxied ports)
WELL_KNOWN_PORTS: dict[int, str] = {
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
    9200: "Elasticsearch",
    9092: "Kafka",
    5672: "RabbitMQ",
    15672: "RabbitMQ",
    8500: "Consul",
    2181: "ZooKeeper",
    11211: "Memcached",
    80: "nginx",
    443: "nginx",
    8080: "nginx",
}


# --- Framework detection ---

# Layer 1: command/script token basenames -> framework name
COMMAND_FRAMEWORKS: dict[str, str] = {
    "next": "Next.js",
    "next-server": "Next.js",
    "vite": "Vite",
    "vite-node": "Vite",
    "nuxt": "Nuxt",
    "nuxi": "Nuxt",
    "angular": "Angular",
    "ng": "Angular",
    "webpack": "Webpack",
    "webpack-dev-server": "Webpack",
    "remix": "Remix",
    "astro": "Astro",
    "gatsby": "Gatsby",
    "flask": "Flask",
    "django": "Django",
    "django-admin": "Django",
    "manage.py": "Django",
    "uvicorn": "FastAPI",
    "gunicorn": "Gunicorn",
    "rails": "Rails",
    "cargo": "Rust",
    "rustc": "Rust",
}

_STRIP_SCRIPT_SUFFIXES = (".exe", ".cmd", ".bat", ".ps1", ".js", ".mjs", ".cjs")

# Layer 3: process name -> framework (also the source of truth for known runtimes)
PROCESS_FRAMEWORKS: dict[str, str] = {
    "node": "Node.js",
    "nodejs": "Node.js",
    "python": "Python",
    "python3": "Python",
    "pypy": "Python",
    "pypy3": "Python",
    "ruby": "Ruby",
    "java": "Java",
    "go": "Go",
    "deno": "Deno",
    "bun": "Bun",
    "php": "PHP",
    "dotnet": ".NET",
    "elixir": "Elixir",
    "erlang": "Erlang",
    "beam.smp": "Erlang",
}

_VERSIONED_RUNTIME_RE = re.compile(r"^(python|ruby|php)\d+(?:\.\d+)*$")

# Derived: set of known runtime names (used by classifier)
KNOWN_RUNTIMES: set[str] = set(PROCESS_FRAMEWORKS.keys())


def resolve_runtime_framework(normalized_name: Optional[str]) -> Optional[str]:
    """Resolve a normalized process name (including versioned names like python3.13) to its runtime."""
    if not normalized_name:
        return None
    direct = PROCESS_FRAMEWORKS.get(normalized_name)
    if direct:
        return direct
    match = _VERSIONED_RUNTIME_RE.match(normalized_name)
    if match:
        return PROCESS_FRAMEWORKS.get(match.group(1))
    return None


def is_known_runtime(normalized_name: Optional[str]) -> bool:
    """Return True if normalized_name matches a known developer runtime."""
    return resolve_runtime_framework(normalized_name) is not None


# Layer 2: config files that indicate a framework
CONFIG_FILE_FRAMEWORKS: dict[str, str] = {
    "next.config.js": "Next.js",
    "next.config.mjs": "Next.js",
    "next.config.ts": "Next.js",
    "vite.config.js": "Vite",
    "vite.config.ts": "Vite",
    "vite.config.mjs": "Vite",
    "angular.json": "Angular",
    "nuxt.config.js": "Nuxt",
    "nuxt.config.ts": "Nuxt",
    "remix.config.js": "Remix",
    "astro.config.mjs": "Astro",
    "gatsby-config.js": "Gatsby",
    "svelte.config.js": "Svelte",
    "manage.py": "Django",
}

# package.json dependency -> framework (checked in order, first match wins)
PACKAGE_JSON_FRAMEWORKS: list[tuple[str, str]] = [
    ("next", "Next.js"),
    ("nuxt", "Nuxt"),
    ("@angular/core", "Angular"),
    ("svelte", "Svelte"),
    ("remix", "Remix"),
    ("astro", "Astro"),
    ("gatsby", "Gatsby"),
    ("vite", "Vite"),
    ("vue", "Vue"),
    ("react", "React"),
    ("express", "Express"),
    ("fastify", "Fastify"),
    ("koa", "Koa"),
    ("hapi", "Hapi"),
]


# pyproject.toml dependency keywords -> framework (case-insensitive word match)
PYPROJECT_FRAMEWORKS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(rf"\b{re.escape(kw)}\b", re.IGNORECASE), fw)
    for kw, fw in [
        ("fastapi", "FastAPI"),
        ("django", "Django"),
        ("flask", "Flask"),
        ("starlette", "Starlette"),
        ("tornado", "Tornado"),
        ("sanic", "Sanic"),
        ("aiohttp", "aiohttp"),
    ]
]


def _read_bounded_text(path: Path, max_bytes: int = MAX_CONFIG_FILE_BYTES) -> Optional[str]:
    """Read at most *max_bytes* UTF-8 text from *path*, returning None on OSError."""
    try:
        with path.open("rb") as f:
            raw = f.read(max_bytes)
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return None


def _extract_pyproject_dep_strings(data: dict[str, Any]) -> list[str]:
    """Extract dependency requirement strings/names from parsed pyproject.toml."""
    deps: list[str] = []

    project = data.get("project")
    if isinstance(project, dict):
        proj_deps = project.get("dependencies")
        if isinstance(proj_deps, list):
            deps.extend(d for d in proj_deps if isinstance(d, str))
        opt_deps = project.get("optional-dependencies")
        if isinstance(opt_deps, dict):
            for group_deps in opt_deps.values():
                if isinstance(group_deps, list):
                    deps.extend(d for d in group_deps if isinstance(d, str))

    dep_groups = data.get("dependency-groups")
    if isinstance(dep_groups, dict):
        for group_deps in dep_groups.values():
            if isinstance(group_deps, list):
                deps.extend(d for d in group_deps if isinstance(d, str))

    tool = data.get("tool")
    if isinstance(tool, dict):
        poetry = tool.get("poetry")
        if isinstance(poetry, dict):
            p_deps = poetry.get("dependencies")
            if isinstance(p_deps, dict):
                deps.extend(k for k in p_deps.keys() if isinstance(k, str))
            p_groups = poetry.get("group")
            if isinstance(p_groups, dict):
                for grp in p_groups.values():
                    if isinstance(grp, dict) and isinstance(grp.get("dependencies"), dict):
                        deps.extend(k for k in grp["dependencies"].keys() if isinstance(k, str))

    return deps


def _extract_pyproject_dep_text_fallback(content: str) -> str:
    """Best-effort dependency section extractor for Python 3.10 (no tomllib) or malformed TOML."""
    lines: list[str] = []
    in_dep_array = False
    in_dep_table = False
    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("["):
            in_dep_array = False
            lower = line.lower()
            in_dep_table = "dependencies" in lower or "dependency-groups" in lower
            continue
        if in_dep_table:
            lines.append(line)
            continue
        if in_dep_array:
            lines.append(line)
            if "]" in line:
                in_dep_array = False
            continue
        if re.match(r"^[a-zA-Z0-9_.-]*dependencies\s*=", line, re.IGNORECASE):
            lines.append(line)
            if "[" in line and "]" not in line:
                in_dep_array = True
    return "\n".join(lines)


@lru_cache(maxsize=128)
def _detect_from_project(project_root_str: str) -> Optional[str]:
    """Detect framework from project files. Cached by project root path."""
    project_root = Path(project_root_str)

    for config_file, framework in CONFIG_FILE_FRAMEWORKS.items():
        try:
            if (project_root / config_file).exists():
                return framework
        except OSError:
            continue

    pkg_json = project_root / "package.json"
    try:
        has_pkg_json = pkg_json.is_file()
    except OSError:
        has_pkg_json = False
    if has_pkg_json:
        pkg_text = _read_bounded_text(pkg_json)
        if pkg_text is not None:
            try:
                data = json.loads(pkg_text)
                if isinstance(data, dict):
                    all_deps: dict[str, Any] = {}
                    deps = data.get("dependencies", {})
                    dev_deps = data.get("devDependencies", {})
                    if isinstance(deps, dict):
                        all_deps.update(deps)
                    if isinstance(dev_deps, dict):
                        all_deps.update(dev_deps)
                    for dep_name, framework in PACKAGE_JSON_FRAMEWORKS:
                        if dep_name in all_deps:
                            return framework
            except (json.JSONDecodeError, ValueError):
                pass

    # Python projects: check pyproject.toml dependencies for known frameworks
    pyproject = project_root / "pyproject.toml"
    try:
        has_pyproject = pyproject.is_file()
    except OSError:
        has_pyproject = False
    if has_pyproject:
        content = _read_bounded_text(pyproject)
        if content is not None:
            parsed: Optional[dict[str, Any]] = None
            if tomllib is not None:
                try:
                    loaded = tomllib.loads(content)
                    if isinstance(loaded, dict):
                        parsed = loaded
                except ValueError:
                    parsed = None
            if parsed is not None:
                dep_blob = "\n".join(_extract_pyproject_dep_strings(parsed))
                for pattern, framework in PYPROJECT_FRAMEWORKS:
                    if pattern.search(dep_blob):
                        return framework
            else:
                # Fallback for Python 3.10 or malformed TOML: inspect dependency lines/tables only
                dep_text = _extract_pyproject_dep_text_fallback(content)
                for pattern, framework in PYPROJECT_FRAMEWORKS:
                    if pattern.search(dep_text):
                        return framework

    return None


def _match_command_token(token: str) -> Optional[str]:
    """Match a single CLI token's basename/stem against COMMAND_FRAMEWORKS."""
    if not token or token.startswith("-"):
        return None
    # Split on both POSIX and Windows path separators
    base = token.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if not base:
        return None
    if base in COMMAND_FRAMEWORKS:
        return COMMAND_FRAMEWORKS[base]
    for suffix in _STRIP_SCRIPT_SUFFIXES:
        if base.endswith(suffix):
            stem = base[: -len(suffix)]
            if stem in COMMAND_FRAMEWORKS:
                return COMMAND_FRAMEWORKS[stem]
    return None


def _detect_from_cmdline(cmdline: list[str]) -> Optional[str]:
    """Detect framework from command tokens without matching arbitrary directory segments."""
    for idx, arg in enumerate(cmdline):
        if not arg:
            continue
        matched = _match_command_token(arg)
        if matched:
            return matched
        # Inspect inline shell commands like `sh -c "next dev"` or `bash -lc "uvicorn app:app"`
        if idx > 0 and cmdline[idx - 1] in ("-c", "-lc") and (" " in arg or "\t" in arg):
            for part in arg.split():
                sub_match = _match_command_token(part)
                if sub_match:
                    return sub_match
    return None


def detect_framework(
    cmdline: Optional[list[str]],
    process_name: Optional[str],
    project_root: Optional[Path],
    port: Optional[int] = None,
) -> Optional[str]:
    """Detect framework using layers in priority order."""
    # Docker / container proxy detection
    if is_docker_process(process_name):
        if port and port in WELL_KNOWN_PORTS:
            return f"Docker ({WELL_KNOWN_PORTS[port]})"
        return "Docker"

    # Layer 1: command line executable/script tokens
    if cmdline:
        cmd_match = _detect_from_cmdline(cmdline)
        if cmd_match:
            return cmd_match

    # Layer 2: project files (cached per project root)
    if project_root:
        result = _detect_from_project(str(project_root))
        if result:
            return result

    # Layer 3: process name fallback (supports versioned names like python3.13)
    if process_name:
        name = normalize_process_name(process_name)
        result = resolve_runtime_framework(name)
        if result:
            return result

    return None
