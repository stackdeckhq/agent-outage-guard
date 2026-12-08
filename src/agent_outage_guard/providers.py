"""Provider registry, safe shell parsing, and component-aware command matching."""

from __future__ import annotations

import json
import ntpath
import os
import re
import shlex
import stat
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from agent_outage_guard.feeds import ADAPTERS

SUPPORTED_FORMATS = ("statuspage_v2", *ADAPTERS)


def is_valid_https_url(url: str) -> bool:
    """Return True only for well-formed https:// URLs with a hostname."""
    try:
        parsed = urlparse(url)
    except Exception:
        return False
    return parsed.scheme == "https" and bool(parsed.netloc)


def derive_summary_url(status_url: str, feed_format: str) -> str:
    """Derive the default JSON feed URL for a status page and feed format."""
    base = status_url.rstrip("/")
    if feed_format == "statuspage_v2":
        return f"{base}/api/v2/summary.json"
    if feed_format == "incident_io":
        return f"{base}/api/v1/summary"
    suffixes = {
        "instatus": "/summary.json",
        "better_stack": "/index.json",
        "gcp_health": "/incidents.json",
    }
    if feed_format in suffixes:
        return base + suffixes[feed_format]
    if feed_format == "aws_health":
        parsed = urlparse(base)
        return f"{parsed.scheme}://{parsed.netloc}/public/currentevents"
    if feed_format == "status_io":
        page_id = base.rsplit("/pages/", 1)[-1]
        if re.fullmatch(r"[a-f0-9]{24}", page_id):
            return f"https://api.status.io/1.0/status/{page_id}"
        raise ValueError("Status.io requires a page ID or an explicit summary URL")
    raise ValueError(f"Unsupported feed format: {feed_format}")


@dataclass(frozen=True)
class Provider:
    """Status-feed-backed external developer service provider."""

    id: str
    name: str
    status_url: str
    summary_url: str
    commands: tuple[str, ...]
    format: str = "statuspage_v2"
    hosts: tuple[str, ...] = ()
    default_components: tuple[str, ...] = ()
    subcommands: dict[str, tuple[str, ...]] = field(default_factory=dict)
    require_subcommand_match: bool = False
    ignore_component_patterns: tuple[str, ...] = ()
    mcp_servers: tuple[str, ...] = ()
    host_components: dict[str, tuple[str, ...]] = field(default_factory=dict)
    compiled_ignore_patterns: tuple[re.Pattern[str], ...] = field(
        default=(), repr=False, compare=False
    )

    def __post_init__(self) -> None:
        compiled: list[re.Pattern[str]] = []
        for pattern in self.ignore_component_patterns:
            try:
                compiled.append(re.compile(pattern))
            except re.error:
                continue
        object.__setattr__(self, "compiled_ignore_patterns", tuple(compiled))


@dataclass(frozen=True)
class CommandMatch:
    """A provider matched from a shell command with exact component hints."""

    provider: Provider
    component_hints: tuple[str, ...]
    require_error_evidence: bool = False
    require_error_host: bool = False
    region: str | None = None
    reject_foreign_error_host: bool = False


@dataclass(frozen=True)
class CommandAnalysis:
    """Full parsed result for a shell command line."""

    matches: tuple[CommandMatch, ...]
    is_ambiguous_chain: bool = False
    host_fallback: bool = False


def _provider_from_dict(raw: dict[str, object]) -> Provider | None:
    provider_id = raw.get("id")
    name = raw.get("name")
    status_url = raw.get("status_url")
    commands = raw.get("commands")
    if not (
        isinstance(provider_id, str)
        and provider_id.strip()
        and isinstance(name, str)
        and name.strip()
        and isinstance(status_url, str)
        and is_valid_https_url(status_url.strip())
        and isinstance(commands, list)
        and commands
        and all(isinstance(c, str) and c.strip() for c in commands)
    ):
        return None

    clean_status_url = status_url.strip()
    raw_format = raw.get("format", "statuspage_v2")
    if not isinstance(raw_format, str) or raw_format.strip() not in SUPPORTED_FORMATS:
        return None
    feed_format = raw_format.strip()

    raw_summary_url = raw.get("summary_url")
    if raw_summary_url is None or (
        isinstance(raw_summary_url, str) and not raw_summary_url.strip()
    ):
        try:
            clean_summary_url = derive_summary_url(clean_status_url, feed_format)
        except ValueError:
            return None
    elif isinstance(raw_summary_url, str) and is_valid_https_url(raw_summary_url.strip()):
        clean_summary_url = raw_summary_url.strip()
    else:
        return None

    hosts_raw = raw.get("hosts", [])
    hosts = (
        tuple(h.strip().lower() for h in hosts_raw if isinstance(h, str) and h.strip())
        if isinstance(hosts_raw, list)
        else ()
    )

    default_components_raw = raw.get("default_components", [])
    default_components = (
        tuple(c.strip() for c in default_components_raw if isinstance(c, str) and c.strip())
        if isinstance(default_components_raw, list)
        else ()
    )

    ignore_raw = raw.get("ignore_component_patterns", [])
    ignore_patterns = (
        tuple(p for p in ignore_raw if isinstance(p, str)) if isinstance(ignore_raw, list) else ()
    )
    mcp_servers_raw = raw.get("mcp_servers", [])
    mcp_servers = (
        tuple(
            server.strip()
            for server in mcp_servers_raw
            if isinstance(server, str) and server.strip()
        )
        if isinstance(mcp_servers_raw, list)
        else ()
    )

    return Provider(
        id=provider_id.strip(),
        name=name.strip(),
        status_url=clean_status_url,
        summary_url=clean_summary_url,
        commands=tuple(c.strip() for c in commands),
        format=feed_format,
        hosts=hosts,
        default_components=default_components,
        subcommands=_component_map(raw.get("subcommands")),
        require_subcommand_match=bool(raw.get("require_subcommand_match", False)),
        ignore_component_patterns=ignore_patterns,
        mcp_servers=mcp_servers,
        host_components={
            name.lower(): components
            for name, components in _component_map(raw.get("host_components")).items()
        },
    )


def _component_map(raw: object) -> dict[str, tuple[str, ...]]:
    if not isinstance(raw, dict):
        return {}
    return {
        key: tuple(value.strip() for value in values if isinstance(value, str) and value.strip())
        for key, values in raw.items()
        if isinstance(key, str) and isinstance(values, list)
    }


def _load_providers_from_json(data: object) -> tuple[Provider, ...]:
    if not isinstance(data, dict):
        return ()
    entries = data.get("providers", [])
    if not isinstance(entries, list):
        return ()
    loaded: list[Provider] = []
    for item in entries:
        if isinstance(item, dict):
            provider = _provider_from_dict(item)
            if provider is not None:
                loaded.append(provider)
    return tuple(loaded)


@lru_cache(maxsize=1)
def load_bundled_providers() -> tuple[Provider, ...]:
    """Load the built-in provider registry from bundled providers.json."""
    text = (
        resources.files("agent_outage_guard").joinpath("providers.json").read_text(encoding="utf-8")
    )
    return _load_providers_from_json(json.loads(text))


if TYPE_CHECKING:
    DEFAULT_PROVIDERS: tuple[Provider, ...]


def __getattr__(name: str) -> object:
    if name == "DEFAULT_PROVIDERS":
        try:
            return load_bundled_providers()
        except (OSError, ValueError):
            return ()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_REDIR_ONLY_RE = re.compile(r"^\d*[<>]+$")
_REDIR_WITH_TARGET_RE = re.compile(r"^\d*(?:>>|<<|>|<|&>|>&).+")
_OPERATOR_CHARS = frozenset(";|&()\n")
_SHELL_BINS = {"sh", "bash", "zsh", "dash"}
_RUNNER_BINS = {"npx", "pnpx", "bunx"}
_PACKAGE_MANAGERS = {"pnpm", "yarn", "npm", "bun"}
_NPM_REGISTRY_ENV = ("npm_config_registry", "NPM_CONFIG_REGISTRY")
_PYPI_INDEX_ENV = ("PIP_INDEX_URL", "UV_INDEX_URL", "UV_DEFAULT_INDEX")
_AWS_REGION_ENV = ("AWS_REGION", "AWS_DEFAULT_REGION")
_GCP_REGION_ENV = ("CLOUDSDK_COMPUTE_REGION", "CLOUDSDK_RUN_REGION")
_GCP_ZONE_ENV = ("CLOUDSDK_COMPUTE_ZONE",)
_ROUTING_ENV = {
    "GH_HOST",
    "GITLAB_HOST",
    *_NPM_REGISTRY_ENV,
    *_PYPI_INDEX_ENV,
    *_AWS_REGION_ENV,
    *_GCP_REGION_ENV,
    *_GCP_ZONE_ENV,
}
_PROJECT_FILE_LIMIT = 64 * 1024
_HOST_ROUTED_ACTIONS = {
    "terraform": {
        "init",
        "plan",
        "apply",
        "refresh",
        "destroy",
        "import",
        "state",
        "providers",
        "test",
    },
    "kubectl": {
        "api-resources",
        "api-versions",
        "apply",
        "create",
        "delete",
        "describe",
        "exec",
        "get",
        "logs",
        "patch",
        "rollout",
        "scale",
        "set",
        "top",
        "version",
        "wait",
    },
    "brew": {"bundle", "fetch", "install", "outdated", "reinstall", "tap", "update", "upgrade"},
    "go": {"build", "get", "install", "mod", "run", "test"},
}
_URL_CLIENTS = {"curl", "wget"}
_DNS_IN_TEXT = re.compile(
    r"(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*(?![\w@-]|\.[\w-])",
    re.IGNORECASE | re.ASCII,
)
_URI_IN_TEXT = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s<>'\"]+", re.IGNORECASE | re.ASCII)
_PYTHON_BINS = {"python", "python3"}
_HELP_VERSION_FLAGS = {"-h", "--help", "--version", "-V"}
_NON_AMBIGUOUS_HELPERS = {
    "cd",
    "export",
    "unset",
    "set",
    "mkdir",
    "pwd",
    "echo",
    "printf",
    "true",
    "cat",
    "head",
    "tail",
    "tee",
    "grep",
    "rg",
    "wc",
    "sed",
    "awk",
    "tr",
    "cut",
    "sort",
    "uniq",
    "column",
}

_VALUE_FLAGS: dict[str, set[str]] = {
    "env": {"-u", "-C", "-S"},
    "sudo": {"-u", "-g", "-C", "-h", "-p", "-r", "-t", "-T"},
    "timeout": {"-k", "-s", "--kill-after", "--signal"},
    "xargs": {"-I", "-L", "-n", "-P", "-d", "-E", "-s"},
    "git": {
        "-C",
        "-c",
        "--git-dir",
        "--work-tree",
        "--namespace",
        "--config-env",
        "--super-prefix",
    },
    "pnpm": {"-C", "--dir", "--filter", "-F", "--config"},
    "npm": {"--prefix", "-C", "--workspace", "-w", "--userconfig"},
    "yarn": {"--cwd", "--config"},
    "bun": {"--cwd", "--config"},
    "npx": {"-p", "--package", "-c", "--call"},
    "pnpx": {"-p", "--package", "-c", "--call"},
    "bunx": {"-p", "--package"},
    "uv": {
        "--directory",
        "--project",
        "--python",
        "--config-file",
        "--index-url",
        "--default-index",
        "-i",
    },
    "uvx": {
        "--from",
        "--with",
        "--with-editable",
        "--with-requirements",
        "--python",
        "-p",
        "--index-url",
        "--default-index",
        "-i",
    },
    "poetry": {"-C", "--directory"},
    "pip": {"--python", "--proxy", "--cert", "--client-cert", "--timeout", "--index-url", "-i"},
    "pip3": {"--python", "--proxy", "--cert", "--client-cert", "--timeout", "--index-url", "-i"},
    "gh": {"-R", "--repo", "--hostname"},
    "glab": {"-R", "--repo", "--hostname"},
    "make": {"-C", "--directory", "-f", "--file", "--makefile"},
    "wrangler": {"-c", "--config", "-e", "--env"},
    "supabase": {"--workdir", "--profile"},
    "docker": {"-H", "--host", "--context", "--config", "--platform"},
    "docker_login": {"-u", "--username", "-p", "--password"},
    "cargo": {"--manifest-path", "--target-dir", "-Z"},
    "aws": {
        "--endpoint-url",
        "--profile",
        "--region",
        "--location",
        "--output",
        "--cli-connect-timeout",
        "--cli-read-timeout",
    },
    "gcloud": {
        "--configuration",
        "--project",
        "--account",
        "--format",
        "--region",
        "--location",
        "--zone",
    },
    "kubectl": {
        "--server",
        "-s",
        "--context",
        "--kubeconfig",
        "--namespace",
        "-n",
        "--cluster",
        "--user",
    },
}


def default_config_path() -> Path:
    env_path = os.environ.get("AGENT_OUTAGE_GUARD_CONFIG")
    if env_path:
        return Path(env_path).expanduser()
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA")
        base = Path(appdata) if appdata else Path.home() / "AppData" / "Roaming"
        return base / "agent-outage-guard" / "providers.json"
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg).expanduser() if xdg else Path.home() / ".config"
    return base / "agent-outage-guard" / "providers.json"


def _apply_provider_extension(provider: Provider, raw: dict[str, object]) -> Provider:
    def _merge_tuple(
        existing: tuple[str, ...], key: str, *, lower: bool = False
    ) -> tuple[str, ...]:
        extra = raw.get(key)
        if not isinstance(extra, list):
            return existing
        items = list(existing)
        for value in extra:
            if isinstance(value, str) and value.strip():
                cleaned = value.strip().lower() if lower else value.strip()
                if cleaned not in items:
                    items.append(cleaned)
        return tuple(items)

    return Provider(
        id=provider.id,
        name=provider.name,
        status_url=provider.status_url,
        summary_url=provider.summary_url,
        commands=_merge_tuple(provider.commands, "commands"),
        format=provider.format,
        hosts=_merge_tuple(provider.hosts, "hosts", lower=True),
        default_components=_merge_tuple(provider.default_components, "default_components"),
        subcommands=provider.subcommands,
        require_subcommand_match=provider.require_subcommand_match,
        ignore_component_patterns=_merge_tuple(
            provider.ignore_component_patterns, "ignore_component_patterns"
        ),
        mcp_servers=_merge_tuple(provider.mcp_servers, "mcp_servers"),
        host_components=provider.host_components,
    )


def load_providers(config_path: Path | None = None) -> tuple[Provider, ...]:
    """Load built-in providers merged with any valid user-defined providers and overrides."""
    override = globals().get("DEFAULT_PROVIDERS")
    if isinstance(override, tuple):
        bundled: tuple[Provider, ...] = override
    else:
        try:
            bundled = load_bundled_providers()
        except (OSError, ValueError):
            bundled = ()
    by_id: dict[str, Provider] = {p.id: p for p in bundled}
    path = config_path if config_path is not None else default_config_path()
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            data = None
        for provider in _load_providers_from_json(data):
            by_id[provider.id] = provider
        if isinstance(data, dict):
            raw_extend = data.get("extend")
            if isinstance(raw_extend, dict):
                for pid, patch in raw_extend.items():
                    if isinstance(pid, str) and pid in by_id and isinstance(patch, dict):
                        by_id[pid] = _apply_provider_extension(by_id[pid], patch)
            raw_disabled = data.get("disabled")
            if isinstance(raw_disabled, list):
                for pid in raw_disabled:
                    if isinstance(pid, str):
                        by_id.pop(pid.strip(), None)
    return tuple(by_id.values())


def diagnose_user_config(config_path: Path | None = None) -> list[str]:
    """Return human-readable problems found in an existing optional user providers.json."""
    path = config_path if config_path is not None else default_config_path()
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return [f"user config {path} is not valid JSON"]
    if not isinstance(data, dict):
        return [f"user config {path} must be a JSON object"]
    issues: list[str] = []
    raw_providers = data.get("providers")
    if raw_providers is not None and not isinstance(raw_providers, list):
        issues.append(f"user config {path} field 'providers' must be a list")
    elif isinstance(raw_providers, list):
        for idx, item in enumerate(raw_providers):
            if not isinstance(item, dict):
                issues.append(f"user config entry #{idx + 1} is not an object")
                continue
            pid = item.get("id")
            label = pid if isinstance(pid, str) and pid.strip() else f"#{idx + 1}"
            raw_format = item.get("format", "statuspage_v2")
            if not isinstance(raw_format, str) or raw_format.strip() not in SUPPORTED_FORMATS:
                fmt = raw_format.strip() if isinstance(raw_format, str) else repr(raw_format)
                hint = " (use statuspage_v2)" if fmt == "stripe" else ""
                issues.append(f"user provider '{label}' uses unsupported format '{fmt}'{hint}")
            elif _provider_from_dict(item) is None:
                issues.append(
                    f"user provider '{label}' is missing required fields or has an invalid URL"
                )
    raw_disabled = data.get("disabled")
    if raw_disabled is not None and not (
        isinstance(raw_disabled, list) and all(isinstance(item, str) for item in raw_disabled)
    ):
        issues.append(f"user config {path} field 'disabled' must be a list of provider IDs")
    raw_extend = data.get("extend")
    if raw_extend is not None and not isinstance(raw_extend, dict):
        issues.append(f"user config {path} field 'extend' must be an object keyed by provider ID")
    return issues


def _strip_heredocs_and_continuations(command: str) -> str:
    """Remove heredoc bodies and collapse backslash-newline line continuations outside single quotes."""
    # Strip heredoc bodies (`<<'EOF'\n...\nEOF`) so body prose/apostrophes are not parsed as commands.
    lines = command.splitlines(keepends=True)
    kept_lines: list[str] = []
    heredoc_delim: str | None = None
    heredoc_strip_tabs = False
    for line in lines:
        if heredoc_delim is not None:
            candidate = line.lstrip("\t") if heredoc_strip_tabs else line
            if candidate.rstrip("\r\n") == heredoc_delim:
                heredoc_delim = None
            continue
        m = re.search(r"<<(-?)\s*(['\"]?)([A-Za-z_][A-Za-z0-9_-]*)\2(?:\s|$)", line)
        if m:
            heredoc_strip_tabs = m.group(1) == "-"
            heredoc_delim = m.group(3)
            # Keep the command line up to `<<` (preserving any commands before the heredoc)
            kept_lines.append(line[: m.start()] + "\n")
            continue
        kept_lines.append(line)

    text = "".join(kept_lines)

    # Collapse `\\\n` line continuations outside single quotes.
    out: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "'" and not in_double:
            in_single = not in_single
            out.append(ch)
            i += 1
        elif ch == '"' and not in_single:
            in_double = not in_double
            out.append(ch)
            i += 1
        elif ch == "\\" and not in_single:
            if i + 1 < n and text[i + 1] == "\n":
                i += 2
                continue
            if i + 2 < n and text[i + 1] == "\r" and text[i + 2] == "\n":
                i += 3
                continue
            out.append(ch)
            if i + 1 < n:
                out.append(text[i + 1])
                i += 2
            else:
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _tokenize_segments(
    command: str, _depth: int = 0, *, inherited_env: Mapping[str, str] | None = None
) -> list[tuple[list[str], dict[str, str]]]:
    """Tokenize shell input respecting quotes and newlines, then split on unquoted operators."""
    if _depth > 3 or not command or not command.strip():
        return []
    prepared = _strip_heredocs_and_continuations(command)
    try:
        lexer = shlex.shlex(prepared, posix=True, punctuation_chars=";|&()\n")
        lexer.whitespace_split = True
        lexer.whitespace = " \t\r"
        lexer.commenters = "#"
        if sys.platform == "win32" and re.search(r"[A-Za-z]:\\", prepared):
            lexer.escape = ""
        tokens = list(lexer)
    except ValueError:
        tokens = prepared.split()

    segments: list[tuple[list[str], str, int]] = []
    current: list[str] = []
    depth = segment_depth = 0
    idx = 0
    while idx < len(tokens):
        token = tokens[idx]

        # Handle shell redirections like `2>&1`, `>&2`, `2> /dev/null`, `&> out.log`
        # without letting `&` split the command into a fake background segment.
        if _REDIR_ONLY_RE.match(token):
            if idx + 1 < len(tokens) and tokens[idx + 1] == "&":
                idx += 3 if idx + 2 < len(tokens) else 2
                continue
            idx += 2 if idx + 1 < len(tokens) else 1
            continue
        if token == "&" and idx + 1 < len(tokens) and tokens[idx + 1].startswith(">"):
            idx += 3 if tokens[idx + 1] in {">", ">>"} and idx + 2 < len(tokens) else 2
            continue
        if _REDIR_WITH_TARGET_RE.match(token):
            idx += 1
            continue

        # shlex merges adjacent punctuation chars (`&&\n`, `\n\n`, `)\n`, etc.) into one token.
        if token and all(ch in _OPERATOR_CHARS for ch in token):
            if any(ch in ";|&\n" for ch in token) and current:
                segments.append((current, token, segment_depth))
                current = []
            depth = max(0, depth + token.count("(") - token.count(")"))
            idx += 1
            continue

        if not current:
            segment_depth = depth
        current.append(token)
        idx += 1

    if current:
        segments.append((current, "", segment_depth))

    expanded: list[tuple[list[str], dict[str, str]]] = []
    shell_env = dict(inherited_env or {})
    previous_separator = ""
    for seg, separator, segment_depth in segments:
        inline_env = dict(shell_env)
        can_export = (
            not segment_depth
            and previous_separator.strip() in ("", ";", "&&")
            and separator.strip() in ("", ";", "&&")
        )
        previous_separator = separator
        cleaned = _strip_wrappers(seg, inline_env)
        if not cleaned:
            continue
        base = _command_name(cleaned[0])
        if can_export and base == "export" and cleaned == seg:
            for arg in cleaned[1:]:
                key, equals, value = arg.partition("=")
                if key in _ROUTING_ENV and equals:
                    shell_env[key] = value
        if base in _SHELL_BINS and len(cleaned) >= 3:
            c_idx = _find_shell_c_arg(cleaned[1:])
            if c_idx is not None:
                inner = _tokenize_segments(
                    cleaned[1 + c_idx], _depth=_depth + 1, inherited_env=inline_env
                )
                if inner:
                    expanded.extend(inner)
                    continue
        expanded.append((cleaned, inline_env))
    return expanded


def _find_shell_c_arg(args: Sequence[str]) -> int | None:
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok == "-c" or (tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]):
            if idx + 1 < len(args):
                return idx + 1
            return None
        if tok == "-o" and idx + 1 < len(args):
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        return None
    return None


def _command_name(token: str) -> str:
    if sys.platform == "win32":
        name = ntpath.basename(token).lower()
        return name[:-4] if name.endswith((".exe", ".cmd", ".bat")) else name
    return os.path.basename(token)


def _strip_wrappers(tokens: list[str], inline_env: dict[str, str]) -> list[str]:
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if _ENV_ASSIGN_RE.match(tok):
            key, _, value = tok.partition("=")
            if key in _ROUTING_ENV:
                inline_env[key] = value
            idx += 1
            continue
        base = _command_name(tok)
        if base in {"env", "sudo", "command", "nohup", "time", "corepack", "xargs"}:
            value_flags = _VALUE_FLAGS.get(base, set())
            idx += 1
            while idx < len(tokens) and tokens[idx].startswith("-"):
                flag = tokens[idx]
                if flag == "--":
                    idx += 1
                    break
                if flag in value_flags and idx + 1 < len(tokens):
                    idx += 2
                else:
                    idx += 1
            continue
        if base == "timeout":
            value_flags = _VALUE_FLAGS["timeout"]
            idx += 1
            while idx < len(tokens) and tokens[idx].startswith("-"):
                flag = tokens[idx]
                if flag in value_flags and idx + 1 < len(tokens):
                    idx += 2
                else:
                    idx += 1
            if idx < len(tokens):
                idx += 1
            continue
        break
    return tokens[idx:]


def _extract_subcommand(binary: str, args: Sequence[str]) -> tuple[str | None, int, bool]:
    """Return (subcommand, index_in_args, is_help_or_version)."""
    value_flags = _VALUE_FLAGS.get(binary, set())
    if binary in _PACKAGE_MANAGERS or binary in _RUNNER_BINS:
        value_flags = value_flags | {"--registry"}
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok in _HELP_VERSION_FLAGS:
            return (None, idx, True)
        if tok == "--":
            return (None, idx, False)
        if tok in value_flags:
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        rest = args[idx + 1 :]
        if any(r in {"-h", "--help"} for r in rest[:2]):
            return (tok, idx, True)
        return (tok, idx, False)
    return (None, len(args), False)


def _extract_git_cwd(args: Sequence[str], base_cwd: str | None) -> str | None:
    """Honor `git -C <path>` flags when locating .git/config."""
    effective = Path(base_cwd) if base_cwd else None
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok == "-C" and idx + 1 < len(args):
            target = Path(args[idx + 1])
            if target.is_absolute():
                effective = target
            elif effective is not None:
                effective = effective / target
            else:
                effective = target
            idx += 2
            continue
        if tok in _VALUE_FLAGS["git"] and idx + 1 < len(args):
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        break
    return str(effective) if effective is not None else base_cwd


def _find_git_config(cwd: str) -> Path | None:
    try:
        current = Path(cwd).resolve()
    except Exception:
        return None
    for directory in (current, *current.parents):
        dot_git = directory / ".git"
        if dot_git.is_dir():
            cfg = dot_git / "config"
            return cfg if cfg.is_file() else None
        if dot_git.is_file():
            try:
                text = dot_git.read_text(encoding="utf-8", errors="ignore").strip()
                if text.lower().startswith("gitdir:"):
                    gitdir = Path(text.split(":", 1)[1].strip())
                    if not gitdir.is_absolute():
                        gitdir = (directory / gitdir).resolve()
                    commondir = gitdir / "commondir"
                    if commondir.is_file():
                        common = (gitdir / commondir.read_text(encoding="utf-8").strip()).resolve()
                        cfg = common / "config"
                        if cfg.is_file():
                            return cfg
                    cfg = gitdir / "config"
                    return cfg if cfg.is_file() else None
            except Exception:
                return None
    return None


def _git_url_host(url: str) -> str:
    """Extract lowercase hostname from an HTTPS, SSH, or SCP-style git remote URL."""
    lower = url.strip().lower()
    m = re.match(r"^(?:(?:https?|ssh|git)://)?(?:[^@/\s]+@)?([a-z0-9.-]+)(?::\d+)?[:/]", lower)
    return m.group(1).rstrip(".") if m else ""


def _git_host_matches_provider(host: str, provider: Provider) -> bool:
    """Match provider hosts, subdomains, and SSH host aliases like github.com-work."""
    if not host or not provider.hosts:
        return False
    return any(_host_match(host, known) or host.startswith(f"{known}-") for known in provider.hosts)


def _parse_git_remotes(config_text: str) -> tuple[dict[str, str], dict[str, str]]:
    remotes: dict[str, str] = {}
    push_remotes: dict[str, str] = {}
    current_remote: str | None = None
    for line in config_text.splitlines():
        section = re.match(r'^\s*\[\s*remote\s+"([^"]+)"\s*\]', line)
        if section:
            current_remote = section.group(1)
            continue
        if re.match(r"^\s*\[", line):
            current_remote = None
            continue
        if current_remote is not None:
            push_match = re.match(r"^\s*pushurl\s*=\s*(.+?)\s*$", line, re.IGNORECASE)
            if push_match and current_remote not in push_remotes:
                push_remotes[current_remote] = push_match.group(1)
                continue
            url_match = re.match(r"^\s*url\s*=\s*(.+?)\s*$", line, re.IGNORECASE)
            if url_match and current_remote not in remotes:
                remotes[current_remote] = url_match.group(1)
    return (remotes, push_remotes)


def _extract_git_target_hosts(
    subcommand: str,
    sub_args: Sequence[str],
    full_args: Sequence[str],
    cwd: str | None,
) -> tuple[str, ...] | None:
    """Return known remote hostname(s) for a git command, or None if no remote is known."""
    positional: list[str] = []
    for tok in sub_args:
        if tok == "--" or tok.startswith("-"):
            continue
        if re.match(r"^(?:https?://|ssh://|git://|git@)", tok.lower()):
            host = _git_url_host(tok)
            return (host,) if host else ()
        positional.append(tok)

    effective_cwd = _extract_git_cwd(full_args, cwd)
    if not effective_cwd:
        return None
    cfg = _find_git_config(effective_cwd)
    if cfg is None:
        return None
    config_text = _read_project_command_file(cfg, prefix_only=True)
    if not config_text:
        return None
    remotes, push_remotes = _parse_git_remotes(config_text)
    if not remotes and not push_remotes:
        return None

    all_remote_names = set(remotes) | set(push_remotes)
    target_remote: str | None = None
    if subcommand in {"push", "pull", "fetch", "ls-remote"} and positional:
        if positional[0] in all_remote_names:
            target_remote = positional[0]
    if target_remote is None and "origin" in all_remote_names:
        target_remote = "origin"

    if target_remote is not None:
        raw_url = (
            push_remotes.get(target_remote) or remotes.get(target_remote, "")
            if subcommand == "push"
            else remotes.get(target_remote) or push_remotes.get(target_remote, "")
        )
        host = _git_url_host(raw_url)
        return (host,) if host else ()

    urls = list(push_remotes.values()) + list(remotes.values())
    hosts = tuple(dict.fromkeys(h for u in urls if (h := _git_url_host(u))))
    return hosts


def _first_positional(binary: str, args: Sequence[str]) -> str | None:
    """Return the first non-flag token in args, skipping flags known to take a value."""
    value_flags = _VALUE_FLAGS.get(binary, set())
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok == "--":
            return args[idx + 1] if idx + 1 < len(args) else None
        if tok in value_flags:
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        return tok
    return None


def _docker_custom_registry_hosts(subcommand: str, args: Sequence[str]) -> tuple[bool, set[str]]:
    """Return (is_custom_registry, custom_hosts) for Docker registry commands."""
    public = {"docker.io", "index.docker.io", "registry-1.docker.io", "hub.docker.com"}
    if subcommand == "login":
        server = _first_positional("docker_login", args)
        if server is None:
            return (False, set())
        try:
            host = (urlparse(server if "://" in server else "//" + server).hostname or "").lower()
        except ValueError:
            return (True, set())
        if host and host not in public:
            return (True, {host})
        return (not host, set())

    refs: list[str] = []
    if subcommand in {"pull", "push"}:
        refs = [_first_positional("docker", args) or ""]
    elif subcommand == "manifest":
        refs = [arg for arg in args if not arg.startswith("-")]
    elif subcommand == "buildx":
        if any(arg == "imagetools" for arg in args[:3]):
            refs = [arg for arg in args if not arg.startswith("-")]
        ref_flags = {"-t", "--tag", "--cache-from", "--cache-to", "--output", "-o"}
        idx = 0
        while idx < len(args):
            arg = args[idx]
            val: str | None = None
            if arg in ref_flags and idx + 1 < len(args):
                val = args[idx + 1]
                idx += 2
            else:
                for flag in ref_flags:
                    if arg.startswith(flag + "="):
                        val = arg[len(flag) + 1 :]
                        break
                idx += 1
            if val:
                for part in val.split(","):
                    if "=" in part:
                        k, v = part.split("=", 1)
                        if k.strip().lower() in {"ref", "name"}:
                            refs.append(v.strip())
                    else:
                        refs.append(part.strip())
    else:
        return (False, set())

    custom_hosts: set[str] = set()
    for ref in refs:
        first, sep, _ = ref.lower().partition("/")
        if (
            sep
            and not first.startswith(".")
            and ("." in first or ":" in first or first == "localhost")
        ):
            host_only = first.split(":", 1)[0]
            if host_only and host_only not in public:
                custom_hosts.add(host_only)
    return (bool(custom_hosts), custom_hosts)


def _custom_pypi_index(binary: str, args: Sequence[str], inline_env: Mapping[str, str]) -> bool:
    """Return True if pip or uv explicitly targets a non-PyPI package index."""
    if binary in {"pip", "pip3"}:
        index_url = _flag_value(args, "--index-url") or _flag_value(args, "-i") or ""
        env_keys: tuple[str, ...] = ("PIP_INDEX_URL",)
    elif binary in {"uv", "uvx"}:
        index_url = (
            _flag_value(args, "--index-url")
            or _flag_value(args, "-i")
            or _flag_value(args, "--default-index")
            or ""
        )
        env_keys = ("UV_INDEX_URL", "UV_DEFAULT_INDEX")
    else:
        return False
    if not index_url:
        index_url = next((inline_env[key] for key in env_keys if inline_env.get(key)), "")
    if not index_url:
        index_url = next((value for key in env_keys if (value := os.environ.get(key))), "")
    if not index_url:
        return False
    try:
        host = (urlparse(index_url).hostname or "").lower()
        return host not in {"pypi.org", "test.pypi.org", "files.pythonhosted.org"}
    except ValueError:
        return True


def _npmrc_registry(path: Path) -> str | None:
    try:
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(path, flags), "rb") as config:
            metadata = os.fstat(config.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > _PROJECT_FILE_LIMIT:
                return None
            remaining = _PROJECT_FILE_LIMIT
            registry = None
            while remaining:
                line = config.readline(remaining)
                if not line:
                    return registry
                remaining -= len(line)
                key, sep, value = line.partition(b"=")
                if sep and key.strip() == b"registry":
                    registry = value.strip().decode("utf-8").strip("\"'")
            return registry if not config.read(1) else None
    except (OSError, ValueError):
        return None


def _custom_npm_registry(
    args: Sequence[str], cwd: str | None, inline_env: Mapping[str, str]
) -> bool:
    registry = ""
    for idx, arg in enumerate(args):
        if arg == "--":
            break
        if arg.startswith("--registry="):
            registry = arg.split("=", 1)[1]
        elif arg == "--registry" and idx + 1 < len(args):
            registry = args[idx + 1]

    if not registry:
        registry = next((inline_env[key] for key in _NPM_REGISTRY_ENV if inline_env.get(key)), "")
    if not registry:
        registry = next((value for key in _NPM_REGISTRY_ENV if (value := os.environ.get(key))), "")
    if not registry and cwd:
        registry = _npmrc_registry(Path(cwd) / ".npmrc") or ""
    if not registry:
        registry = _npmrc_registry(Path.home() / ".npmrc") or ""
    if not registry:
        return False
    try:
        return urlparse(registry).hostname not in {"registry.npmjs.org", "registry.yarnpkg.com"}
    except ValueError:
        return True


def _host_match(host: str, known: str) -> bool:
    return host == known or host.endswith("." + known)


def provider_host_components(provider: Provider, targets: Iterable[str]) -> tuple[str, ...] | None:
    hints: list[str] = []
    matched = False
    for target in targets:
        known = max(
            (host for host in provider.hosts if _host_match(target, host)),
            key=len,
            default=None,
        )
        if known is not None:
            matched = True
            hints.extend(provider.host_components.get(known, provider.default_components))
    return tuple(dict.fromkeys(hints)) if matched else None


def _hosts_in_text(text: str, *, explicit_only: bool = False) -> set[str]:
    bare = _URI_IN_TEXT.sub(" ", text)
    names = {
        match[0].lower()
        for match in _DNS_IN_TEXT.finditer(bare)
        if not explicit_only
        or re.search(
            r"\b(?:from|host|server|lookup|dial tcp|connect to)[: \t]*$",
            bare[max(0, match.start() - 32) : match.start()],
            re.IGNORECASE,
        )
    }
    for match in _URI_IN_TEXT.finditer(text):
        try:
            address = urlparse(match[0].rstrip(".,;)]}"))
            if address.scheme in {"https", "http", "ssh", "git"} and address.hostname:
                names.add(address.hostname.lower().rstrip("."))
        except ValueError:
            continue
    return names


def find_provider_host(text: str, hosts: Sequence[str]) -> str | None:
    """Match DNS names on label boundaries, including subdomains of registered names."""
    if not hosts:
        return None
    names = _hosts_in_text(text)
    return next(
        (
            known
            for known in sorted(hosts, key=len, reverse=True)
            if any(_host_match(name, known) for name in names)
        ),
        None,
    )


def only_foreign_error_hosts(text: str, hosts: Sequence[str]) -> bool:
    named = _hosts_in_text(text, explicit_only=True)
    return bool(named) and not any(_host_match(name, known) for name in named for known in hosts)


def _flag_value(args: Sequence[str], flag: str) -> str | None:
    for idx, arg in enumerate(args):
        if arg == "--":
            break
        if arg.startswith(flag + "="):
            return arg[len(flag) + 1 :]
        if arg == flag and idx + 1 < len(args):
            return args[idx + 1]
    return None


def _cli_host_override(args: Sequence[str], inline_env: Mapping[str, str], env_var: str) -> str:
    host = _flag_value(args, "--hostname")
    if host is None:
        repository = _flag_value(args, "-R") or _flag_value(args, "--repo")
        parts = repository.split("/") if repository else []
        if len(parts) == 3 and all(parts):
            host = parts[0]
    if host is None:
        host = inline_env.get(env_var, os.environ.get(env_var, ""))
    return host.strip().lower().rstrip(".")


def _command_region(
    binary: str, subcommand: str | None, args: Sequence[str], inline_env: Mapping[str, str]
) -> str | None:
    if binary == "aws":
        keys: tuple[str, ...] = _AWS_REGION_ENV
        value = _flag_value(args, "--region") or _flag_value(args, "--location")
    elif binary == "gcloud":
        keys = (
            (*_GCP_REGION_ENV[::-1], *_GCP_ZONE_ENV)
            if subcommand == "run"
            else (*_GCP_REGION_ENV, *_GCP_ZONE_ENV)
        )
        value = (
            _flag_value(args, "--region")
            or _flag_value(args, "--location")
            or _flag_value(args, "--zone")
        )
    else:
        return None
    if value is None:
        for key in keys:
            value = inline_env.get(key, os.environ.get(key, ""))
            if value:
                break
    name = (value or "").strip().lower()
    if len(name) <= 48 and re.fullmatch(r"[a-z]+(?:-[a-z]+)+-?\d+(?:-[a-z])?", name):
        return name
    return None


def _url_host(value: str) -> str:
    try:
        parsed = urlparse(value)
        return (
            (parsed.hostname or "").lower().rstrip(".")
            if parsed.scheme in {"http", "https"}
            else ""
        )
    except ValueError:
        return ""


def _target_hosts(binary: str, args: Sequence[str]) -> set[str]:
    if binary == "kubectl":
        server = _flag_value(args, "--server") or _flag_value(args, "-s")
        return {_url_host(server)} if server else set()

    hosts: set[str] = set()
    skip_value = False
    data_flags = {
        "-d",
        "--data",
        "--data-ascii",
        "--data-binary",
        "--data-raw",
        "--data-urlencode",
        "--json",
        "-H",
        "--header",
        "-F",
        "--form",
        "--form-string",
        "-e",
        "--referer",
        "--proxy",
        "-x",
        "-u",
        "--user",
        "--post-data",
        "--body-data",
    }
    for arg in args:
        if skip_value:
            skip_value = False
            continue
        if binary in _URL_CLIENTS and arg in data_flags:
            skip_value = True
            continue
        if arg.startswith("--url=") and binary in _URL_CLIENTS:
            arg = arg[len("--url=") :]
        if binary == "terraform":
            arg = arg.removeprefix("-backend-config=")
            if "=" in arg:
                arg = arg.split("=", 1)[1]
        host = _url_host(arg)
        if not host and binary == "go" and "/" in arg:
            candidate = arg.split("/", 1)[0].lower()
            if _DNS_IN_TEXT.fullmatch(candidate):
                host = candidate
        if host:
            hosts.add(host)
    return hosts


def _match_tokens(
    tokens: list[str],
    providers: Sequence[Provider],
    cwd: str | None = None,
    *,
    inline_env: Mapping[str, str],
    wrapper_depth: int = 0,
) -> list[CommandMatch]:
    if not tokens or wrapper_depth > 4:
        return []

    binary = _command_name(tokens[0])
    args = tokens[1:]

    if binary in _PYTHON_BINS and len(args) >= 2 and args[0] == "-m":
        return _match_tokens(
            args[1:], providers, cwd=cwd, inline_env=inline_env, wrapper_depth=wrapper_depth + 1
        )

    if binary in {"cd", "echo", "printf", "export", "unset", "test", "[", "true", "false"}:
        return []

    subcommand, sub_idx, is_help = _extract_subcommand(binary, args)
    if is_help:
        return []

    sub_args = args[sub_idx + 1 :] if subcommand is not None else ()
    next_positional = _first_positional(binary, sub_args)
    if binary in _URL_CLIENTS or subcommand in _HOST_ROUTED_ACTIONS.get(binary, ()):
        targets = sorted(_target_hosts(binary, args))
        return [
            CommandMatch(provider, host_hints, require_error_evidence=binary not in _URL_CLIENTS)
            for provider in providers
            if (host_hints := provider_host_components(provider, targets)) is not None
        ]

    matches: list[CommandMatch] = []
    delegated: list[str] | None = None

    if binary in _RUNNER_BINS or binary == "uvx":
        if subcommand is not None:
            delegated = list(args[sub_idx:])
    elif (binary in _PACKAGE_MANAGERS and subcommand in {"exec", "dlx"}) or (
        binary in {"uv", "poetry"} and subcommand == "run"
    ):
        remaining = list(sub_args)
        if remaining[:1] == ["--"]:
            remaining = remaining[1:]
        _, start, _ = _extract_subcommand("uvx" if binary == "uv" else binary, remaining)
        delegated = remaining[start:]

    has_git_subcommand = (
        binary == "git"
        and subcommand is not None
        and any(f"git:{subcommand}" in p.subcommands for p in providers if "git" in p.commands)
    )
    git_target_hosts = (
        _extract_git_target_hosts(subcommand, sub_args, args, cwd)
        if has_git_subcommand and subcommand is not None
        else None
    )
    docker_custom_registry, docker_custom_hosts = (
        _docker_custom_registry_hosts(subcommand, sub_args)
        if binary == "docker" and subcommand
        else (False, set())
    )
    if docker_custom_hosts:
        for provider in providers:
            if provider.id == "docker":
                continue
            host_hints = provider_host_components(provider, sorted(docker_custom_hosts))
            if host_hints is not None:
                matches.append(
                    CommandMatch(
                        provider=provider,
                        component_hints=host_hints,
                        require_error_evidence=provider.id in {"aws", "gcp"},
                    )
                )

    for provider in providers:
        if binary not in provider.commands:
            continue

        if provider.id == "npm" and _custom_npm_registry(args, cwd, inline_env):
            continue

        if provider.id == "pypi" and _custom_pypi_index(binary, args, inline_env):
            continue

        if provider.id == "npm" and (binary in _RUNNER_BINS or subcommand == "dlx"):
            matches.append(
                CommandMatch(
                    provider=provider,
                    component_hints=provider.default_components,
                    require_error_evidence=True,
                )
            )
            continue

        if provider.id == "pypi" and binary == "uvx":
            matches.append(
                CommandMatch(
                    provider=provider,
                    component_hints=provider.default_components,
                    require_error_evidence=True,
                )
            )
            continue

        # Plain `yarn` runs `yarn install`.
        if provider.id == "npm" and binary == "yarn" and subcommand is None:
            matches.append(
                CommandMatch(provider=provider, component_hints=("Package installation",))
            )
            continue

        # Plain `vercel` / `vercel --prod` runs a deployment.
        if provider.id == "vercel" and binary in {"vercel", "vc"} and subcommand is None:
            matches.append(
                CommandMatch(provider=provider, component_hints=("Builds", "API", "Deploy Hooks"))
            )
            continue

        if provider.id == "rubygems" and binary == "bundle" and subcommand is None:
            matches.append(
                CommandMatch(
                    provider,
                    provider.default_components,
                    require_error_evidence=True,
                    require_error_host=True,
                )
            )
            continue

        if binary == "git":
            if not subcommand:
                continue
            hints = provider.subcommands.get(f"git:{subcommand}")
            if hints is None:
                continue
            if git_target_hosts is not None:
                if any(_git_host_matches_provider(host, provider) for host in git_target_hosts):
                    matches.append(CommandMatch(provider=provider, component_hints=hints))
            elif provider.id == "github":
                matches.append(CommandMatch(provider=provider, component_hints=hints))
            continue

        if provider.id == "github" and binary == "gh":
            host = _cli_host_override(args, inline_env, "GH_HOST")
            if host and host != "github.com":
                continue

        if provider.id == "gitlab" and binary == "glab":
            host = _cli_host_override(args, inline_env, "GITLAB_HOST")
            if host and host != "gitlab.com":
                continue

        if provider.id == "aws" and binary == "aws":
            endpoint = _flag_value(args, "--endpoint-url")
            if endpoint and not any(
                _host_match(_url_host(endpoint), known) for known in provider.hosts
            ):
                continue

        if provider.id == "docker" and binary == "docker" and docker_custom_registry:
            continue

        if provider.id == "supabase" and subcommand == "db":
            if next_positional in {"reset", "start", "diff", "lint"} or "--local" in args:
                continue

        hints = None
        if subcommand:
            key_prefixed = f"{binary}:{subcommand}"
            if key_prefixed in provider.subcommands:
                hints = provider.subcommands[key_prefixed]
            elif subcommand in provider.subcommands:
                hints = provider.subcommands[subcommand]

        # CI status commands (`gh run watch`, `gh run view`, `gh pr checks`) exit non-zero
        # when user tests fail in CI, so require upstream error evidence before alerting.
        req_evidence = (
            provider.id == "github"
            and binary == "gh"
            and (
                (subcommand == "run" and next_positional in {"watch", "view"})
                or (subcommand == "pr" and next_positional == "checks")
            )
        )
        if provider.id in {"aws", "gcp", "rubygems"}:
            req_evidence = True

        region = _command_region(binary, subcommand, args, inline_env)
        reject_foreign = (provider.id == "github" and binary == "gh") or (
            provider.id == "gitlab" and binary == "glab"
        )
        if hints is not None:
            matches.append(
                CommandMatch(
                    provider=provider,
                    component_hints=hints,
                    require_error_evidence=req_evidence,
                    require_error_host=provider.id == "rubygems",
                    region=region,
                    reject_foreign_error_host=reject_foreign,
                )
            )
        elif not provider.require_subcommand_match:
            matches.append(
                CommandMatch(
                    provider=provider,
                    component_hints=provider.default_components,
                    require_error_evidence=req_evidence,
                    region=region,
                    reject_foreign_error_host=reject_foreign,
                )
            )

    if delegated:
        matches.extend(
            _match_tokens(
                delegated,
                providers,
                cwd=cwd,
                inline_env=inline_env,
                wrapper_depth=wrapper_depth + 1,
            )
        )

    return matches


def _resolve_cd_target(segment: Sequence[str], current_cwd: str | None) -> str | None:
    """Update tracked cwd when encountering `cd <dir>` inside a compound command."""
    if not segment or _command_name(segment[0]) != "cd":
        return current_cwd
    target: str | None = None
    for tok in segment[1:]:
        if tok == "--":
            continue
        if tok.startswith("-"):
            continue
        target = tok
        break
    if not target:
        return current_cwd
    dest = Path(target).expanduser()
    if dest.is_absolute():
        return str(dest)
    if current_cwd:
        return str(Path(current_cwd) / dest)
    return str(dest)


def _read_project_command_file(path: Path, *, prefix_only: bool = False) -> str:
    try:
        flags = (
            os.O_RDONLY
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        with os.fdopen(os.open(path, flags), "rb") as source:
            metadata = os.fstat(source.fileno())
            if not stat.S_ISREG(metadata.st_mode):
                return ""
            if metadata.st_size > _PROJECT_FILE_LIMIT and not prefix_only:
                return ""
            data = source.read(_PROJECT_FILE_LIMIT + 1)
        if len(data) > _PROJECT_FILE_LIMIT:
            if not prefix_only:
                return ""
            data = data[:_PROJECT_FILE_LIMIT].rpartition(b"\n")[0]
        return data.decode("utf-8")
    except (OSError, ValueError):
        return ""


def _package_script(path: Path, name: str) -> str | None:
    try:
        data: object = json.loads(_read_project_command_file(path))
    except (ValueError, RecursionError):
        return None
    scripts = data.get("scripts") if isinstance(data, dict) else None
    body = scripts.get(name) if isinstance(scripts, dict) else None
    return body if isinstance(body, str) else None


def _make_recipe(path: Path, target: str) -> str:
    recipe: list[str] = []
    active = False
    for line in _read_project_command_file(path).splitlines():
        if line.startswith("\t"):
            if active:
                recipe.append(line.lstrip("\t @-+"))
        elif line.strip() and not line.lstrip().startswith("#"):
            rule, sep, dependencies = line.partition(":")
            active = bool(sep and target in rule.split() and "=" not in rule)
            if active and ";" in dependencies:
                recipe.append(dependencies.split(";", 1)[1].lstrip(" @-+"))
    return "\n".join(recipe)


def _script_path(binary: str, tokens: list[str]) -> str | None:
    if binary in _SHELL_BINS:
        script = _first_positional(binary, tokens[1:])
        return script if script and script.endswith(".sh") else None
    if tokens[0].startswith(("./", "../", "/")) and tokens[0].endswith(".sh"):
        return tokens[0]
    return None


def _find_package_json(base_dir: Path) -> Path | None:
    """Locate package.json starting at base_dir and walking up to the git root (max 6 levels)."""
    current = base_dir
    for _ in range(6):
        candidate = current / "package.json"
        if candidate.is_file():
            return candidate
        if (current / ".git").exists() or current.parent == current:
            break
        current = current.parent
    return None


def _resolve_tool_dir(base_dir: Path, raw_override: str | None) -> Path:
    if not raw_override:
        return Path(os.path.normpath(str(base_dir)))
    target = Path(raw_override).expanduser()
    combined = target if target.is_absolute() else (base_dir / target)
    return Path(os.path.normpath(str(combined)))


def _find_makefile(base_dir: Path, explicit_file: str | None) -> Path | None:
    if explicit_file:
        target = Path(explicit_file).expanduser()
        candidate = target if target.is_absolute() else (base_dir / target)
        return candidate if candidate.is_file() else None
    for name in ("GNUmakefile", "makefile", "Makefile"):
        candidate = base_dir / name
        if candidate.is_file():
            return candidate
    return None


def analyze_command(
    command: str,
    providers: Iterable[Provider] | None = None,
    *,
    cwd: str | None = None,
) -> CommandAnalysis:
    """Parse a shell command and return matched providers plus chain ambiguity."""
    if not command or not command.strip():
        return CommandAnalysis(matches=(), is_ambiguous_chain=False)

    provider_list = tuple(providers) if providers is not None else load_providers()
    merged: dict[str, CommandMatch] = {}
    unmatched_non_trivial_segments = 0
    host_fallback = False
    lookup_budget = 8
    npm_actions = {
        action
        for provider in provider_list
        if provider.id == "npm"
        for action in provider.subcommands
    }

    def walk(
        text: str, current_cwd: str | None, depth: int, env: Mapping[str, str] | None = None
    ) -> None:
        nonlocal lookup_budget, unmatched_non_trivial_segments, host_fallback
        for segment, inline_env in _tokenize_segments(text, inherited_env=env):
            base = _command_name(segment[0])
            if base == "cd":
                current_cwd = _resolve_cd_target(segment, current_cwd)
                continue
            args = segment[1:]
            action, action_index, help_requested = _extract_subcommand(base, args)
            bare_script = (
                base in {"pnpm", "yarn", "bun"}
                and action is not None
                and action not in npm_actions
                and action not in {"run", "exec", "dlx"}
            )
            if current_cwd and lookup_budget and not help_requested:
                path = Path(current_cwd)
                body = None
                effective_dir = path
                if depth < 2 and base in _PACKAGE_MANAGERS and (action == "run" or bare_script):
                    name = (
                        action if bare_script else _first_positional(base, args[action_index + 1 :])
                    )
                    if name:
                        pm_dir_flag = (
                            _flag_value(args, "-C")
                            or _flag_value(args, "--dir")
                            or _flag_value(args, "--prefix")
                            or _flag_value(args, "--cwd")
                        )
                        effective_dir = _resolve_tool_dir(path, pm_dir_flag)
                        pkg_json = _find_package_json(effective_dir)
                        if pkg_json is not None:
                            lookup_budget -= 1
                            effective_dir = pkg_json.parent
                            body = _package_script(pkg_json, name)
                elif depth == 0 and base == "make" and action:
                    make_dir_flag = _flag_value(args, "-C") or _flag_value(args, "--directory")
                    make_file_flag = (
                        _flag_value(args, "-f")
                        or _flag_value(args, "--file")
                        or _flag_value(args, "--makefile")
                    )
                    effective_dir = _resolve_tool_dir(path, make_dir_flag)
                    makefile = _find_makefile(effective_dir, make_file_flag)
                    if makefile is not None:
                        lookup_budget -= 1
                        body = _make_recipe(makefile, action)
                elif depth == 0:
                    script = _script_path(base, segment)
                    if script:
                        lookup_budget -= 1
                        body = _read_project_command_file(path / script, prefix_only=True)
                if body is not None and body.strip():
                    walk(body, str(effective_dir), depth + 1, inline_env)
                    continue

            candidate = args[action_index:] if base == "pnpm" and bare_script else segment
            matches = _match_tokens(
                candidate, provider_list, cwd=current_cwd, inline_env=inline_env
            )
            if not help_requested and action in _HOST_ROUTED_ACTIONS.get(base, ()):
                host_fallback = True
            if not matches and base not in _NON_AMBIGUOUS_HELPERS:
                unmatched_non_trivial_segments += 1
            for item in matches:
                existing = merged.get(item.provider.id)
                if existing is None:
                    merged[item.provider.id] = item
                else:
                    merged[item.provider.id] = CommandMatch(
                        item.provider,
                        tuple(dict.fromkeys((*existing.component_hints, *item.component_hints))),
                        existing.require_error_evidence and item.require_error_evidence,
                        existing.require_error_host and item.require_error_host,
                        item.region if existing.region == item.region else None,
                        existing.reject_foreign_error_host or item.reject_foreign_error_host,
                    )

    walk(command, cwd, 0)

    result_matches = tuple(merged.values())
    is_ambiguous = bool(result_matches) and unmatched_non_trivial_segments > 0
    return CommandAnalysis(
        matches=result_matches, is_ambiguous_chain=is_ambiguous, host_fallback=host_fallback
    )


def match_command(
    command: str,
    providers: Iterable[Provider] | None = None,
    *,
    cwd: str | None = None,
) -> list[CommandMatch]:
    """Return deduplicated providers matched by a shell command string."""
    return list(analyze_command(command, providers=providers, cwd=cwd).matches)
