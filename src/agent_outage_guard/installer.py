"""Idempotent, symlink-safe, handler-preserving hook installer for coding agents."""

from __future__ import annotations

import base64
import json
import ntpath
import os
import shlex
import shutil
import stat
import sys
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

HOOK_MARKER = "agent-outage-guard"
ANTIGRAVITY_HOOK_KEY = "agent-outage-guard"
MCP_TOOL_MATCHER = "^mcp__.*$"
_POWERSHELL_SINGLE_QUOTES = str.maketrans(
    {quote: quote * 2 for quote in "'\u2018\u2019\u201a\u201b"}
)


class TemporaryHookPathError(ValueError):
    """The hook would point to a temporary executable or package."""


class InvalidClientConfigError(ValueError):
    """The client's config is not a UTF-8 JSON object."""


class UnsupportedHookClientError(ValueError):
    """The client has no confirmed native hook launcher on this platform."""


@dataclass(frozen=True)
class InstallResult:
    """Outcome of installing or uninstalling hooks for one client."""

    client: str
    path: Path
    changed: bool
    message: str


def _is_windows() -> bool:
    return sys.platform == "win32"


def supports_hook_client(client: str) -> bool:
    return not (_is_windows() and client == "antigravity")


def _client_home() -> Path:
    profile = os.environ.get("USERPROFILE") if _is_windows() else None
    return Path(profile) if profile else Path.home()


def default_claude_settings_path() -> Path:
    claude_dir = os.environ.get("CLAUDE_CONFIG_DIR")
    base = Path(claude_dir).expanduser() if claude_dir else _client_home() / ".claude"
    return base / "settings.json"


def default_antigravity_hooks_path() -> Path:
    return _client_home() / ".gemini" / "config" / "hooks.json"


def default_codex_hooks_path() -> Path:
    codex_home = os.environ.get("CODEX_HOME")
    base = Path(codex_home).expanduser() if codex_home else _client_home() / ".codex"
    return base / "hooks.json"


def resolve_hook_base_command() -> str:
    """Return a shell-quoted prefix for a persistent Python or console launcher."""
    module_path = Path(__file__).resolve()
    checkout_bin = module_path.parent.parent.parent / "bin" / "agent-outage-guard"
    if checkout_bin.is_file():
        _require_persistent_path(checkout_bin)
        _require_persistent_path(Path(sys.executable))
        return shlex.join((sys.executable, str(checkout_bin)))
    argv0 = Path(sys.argv[0]).resolve() if sys.argv and sys.argv[0] else None
    if argv0 and argv0.is_file() and argv0.name.lower().removesuffix(".exe") == HOOK_MARKER:
        _require_persistent_path(argv0)
        return shlex.quote(str(argv0))
    _require_persistent_path(module_path)
    _require_persistent_path(Path(sys.executable))
    return f"{shlex.quote(sys.executable)} -m agent_outage_guard.cli"


def _require_persistent_path(path: Path) -> None:
    temp_root = Path(tempfile.gettempdir()).resolve()
    for candidate in (path.absolute(), path.resolve()):
        location = candidate.as_posix()
        if (
            candidate.is_relative_to(temp_root)
            or (not _is_windows() and candidate.is_relative_to(Path("/tmp").resolve()))
            or "/uv/archive-v" in location
            or ("/.cache/uv/" in location and "/builds-v" in location)
        ):
            raise TemporaryHookPathError(
                "Cannot install a hook from a temporary path. Use uv tool install, pipx, or a stable clone."
            )


def _resolve_target(path: Path) -> Path:
    """Resolve symlinks so atomic writes never replace a symlink with a regular file."""
    return path.resolve() if path.exists() or path.is_symlink() else path


def _load_json_object(target: Path) -> tuple[dict[str, Any], bytes | None]:
    if not target.exists():
        return ({}, None)
    raw_bytes = target.read_bytes()
    if not raw_bytes.strip():
        return ({}, raw_bytes)
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise InvalidClientConfigError(
            f"Invalid JSON in {target} (line {exc.lineno}, column {exc.colno})"
        ) from exc
    except UnicodeDecodeError as exc:
        raise InvalidClientConfigError(f"Invalid UTF-8 in {target}") from exc
    if not isinstance(parsed, dict):
        raise InvalidClientConfigError(f"Expected JSON object in {target}")
    return (parsed, raw_bytes)


def _write_private_atomic(path: Path, payload: bytes, mode: int = 0o600) -> None:
    """Atomically write bytes with explicit restrictive permissions (never following a symlink)."""
    if path.is_symlink():
        raise RuntimeError(f"Refusing to overwrite symlink directly: {path}")
    tmp_path: str | None = None
    fd, tmp_path = tempfile.mkstemp(prefix=".aog-", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
        if os.name == "posix":
            try:
                os.chmod(tmp_path, mode)
            except OSError:
                pass
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _write_json_safely(target: Path, data: dict[str, Any], expected_orig: bytes | None) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    target_mode = 0o600

    if expected_orig is not None:
        if not target.exists() or target.read_bytes() != expected_orig:
            raise RuntimeError(f"Refusing to overwrite {target}: file changed concurrently")
        try:
            target_mode = stat.S_IMODE(os.lstat(target).st_mode)
        except OSError:
            target_mode = 0o600
        backup_path = Path(f"{target}.bak")
        if backup_path.is_symlink():
            backup_path.unlink()
        # Always write backups privately (0600) so secrets in settings.json are never exposed.
        _write_private_atomic(backup_path, expected_orig, mode=0o600)
    elif target.exists():
        raise RuntimeError(f"Refusing to overwrite {target}: file was created concurrently")

    serialized = (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode(
        "utf-8", errors="backslashreplace"
    )
    _write_private_atomic(target, serialized, mode=target_mode)


def _is_python_executable(token: str) -> bool:
    name = ntpath.basename(token).lower().removesuffix(".exe")
    return name in {"python", "python3"} or (
        name.startswith("python3.") and name[len("python3.") :].replace(".", "").isdigit()
    )


def _handler_tokens(handler: object) -> list[str]:
    if not isinstance(handler, dict):
        return []
    cmd = handler.get("command")
    if not isinstance(cmd, str) or not cmd.strip():
        return []
    if "args" in handler:
        args = handler.get("args")
        if isinstance(args, list) and all(isinstance(arg, str) for arg in args):
            return [cmd, *args]
        return []
    try:
        return shlex.split(cmd)
    except ValueError:
        return []


def _handler_has_marker(handler: object) -> bool:
    """Return True only when a hook handler invokes agent-outage-guard's own `hook` subcommand."""
    tokens = _handler_tokens(handler)
    if not tokens:
        return False

    idx = 0
    if _is_python_executable(tokens[0]):
        idx = 1
        # Match `<python> -m agent_outage_guard.cli hook ...`
        if (
            idx + 2 < len(tokens)
            and tokens[idx] == "-m"
            and tokens[idx + 1] == "agent_outage_guard.cli"
            and tokens[idx + 2] == "hook"
        ):
            return True

    if idx + 1 < len(tokens):
        exe_name = ntpath.basename(tokens[idx]).lower().removesuffix(".exe")
        if exe_name == HOOK_MARKER and tokens[idx + 1] == "hook":
            return True
    return False


def registered_hook_commands(path: Path, client: str) -> tuple[str, ...]:
    """Read the guard commands registered for the client's required hook events."""
    data, _ = _load_json_object(path)
    expected: tuple[str, ...]
    if client == "antigravity":
        events = data.get(ANTIGRAVITY_HOOK_KEY)
        expected = ("PostToolUse", "PreInvocation")
    else:
        events = data.get("hooks")
        expected = ("PostToolUseFailure",) if client == "claude" else ("PostToolUse",)
    if not isinstance(events, dict):
        return ()
    commands: list[str] = []
    for event in expected:
        groups = events.get(event)
        if not isinstance(groups, list):
            return ()
        event_commands: list[str] = []
        for group in groups:
            if not isinstance(group, dict):
                continue
            handlers = group.get("hooks")
            for handler in handlers if isinstance(handlers, list) else [group]:
                if (
                    isinstance(handler, dict)
                    and handler.get("type") == "command"
                    and _handler_has_marker(handler)
                ):
                    event_commands.append(shlex.join(_handler_tokens(handler)))
                    if _is_windows() and client == "codex":
                        override = handler.get("commandWindows", handler.get("command_windows"))
                        if isinstance(override, str):
                            event_commands.append(override)
        if not event_commands:
            return ()
        commands.extend(event_commands)
    return tuple(commands)


def _decode_encoded_powershell_executable(tokens: list[str]) -> str | None:
    """Extract the target executable path from our Windows Codex -EncodedCommand wrapper."""
    for idx, tok in enumerate(tokens[:-1]):
        if tok.lower() == "-encodedcommand":
            try:
                script = base64.b64decode(tokens[idx + 1]).decode("utf-16-le")
            except (ValueError, UnicodeDecodeError):
                return ""
            if not script.startswith("& '"):
                return ""
            quotes = "'\u2018\u2019\u201a\u201b"
            rest = script[3:]
            chars: list[str] = []
            i = 0
            while i < len(rest):
                ch = rest[i]
                if ch in quotes:
                    if i + 1 < len(rest) and rest[i + 1] == ch:
                        chars.append(ch)
                        i += 2
                        continue
                    if ch == "'":
                        return "".join(chars)
                chars.append(ch)
                i += 1
            return ""
    return None


def hook_executable_exists(command: str) -> bool:
    try:
        tokens = shlex.split(command)
        if not tokens or not shutil.which(tokens[0]):
            return False
        if ntpath.basename(tokens[0]).lower().removesuffix(".exe") in {"powershell", "pwsh"}:
            inner = _decode_encoded_powershell_executable(tokens[1:])
            if inner is not None:
                if not inner:
                    return False
                return bool(shutil.which(inner)) or (
                    Path(inner).is_file() and os.access(inner, os.R_OK)
                )
        if _is_python_executable(tokens[0]) and tokens[1:2] != ["-m"]:
            return len(tokens) > 1 and Path(tokens[1]).is_file() and os.access(tokens[1], os.R_OK)
        return True
    except (OSError, ValueError):
        return False


def _describe_hooks(events: Mapping[str, object], *, owned: bool = False) -> str:
    """List the commands and matchers for the guard entries in a config."""
    lines: list[str] = []
    for event, groups in events.items():
        if not isinstance(groups, list):
            continue
        for group in groups:
            if not isinstance(group, dict):
                continue
            handlers = group.get("hooks")
            matcher = group.get("matcher")
            label = f"{event} (matcher: {matcher})" if isinstance(matcher, str) else event
            for handler in handlers if isinstance(handlers, list) else [group]:
                if not owned and not _handler_has_marker(handler):
                    continue
                if isinstance(handler, dict) and isinstance(handler.get("command"), str):
                    display = (
                        shlex.join(_handler_tokens(handler))
                        if "args" in handler
                        else handler["command"]
                    )
                    lines.append(f"\n  {label}: {display}")
    return "".join(lines)


def _command_handler(command: str, client: str) -> dict[str, object]:
    handler: dict[str, object] = {"type": "command", "command": command, "timeout": 8}
    if not _is_windows():
        return handler
    tokens = shlex.split(command)
    if client == "claude":
        handler["command"] = tokens[0]
        handler["args"] = tokens[1:]
    elif client == "codex":
        # Codex can invoke hooks through cmd.exe or PowerShell. Keep paths and args
        # inside the PowerShell payload so the outer shell cannot expand them.
        quoted = ["'" + token.translate(_POWERSHELL_SINGLE_QUOTES) + "'" for token in tokens]
        script = "& " + " ".join(quoted) + "; exit $LASTEXITCODE"
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        handler["commandWindows"] = (
            f"powershell.exe -NoProfile -NonInteractive -EncodedCommand {encoded}"
        )
    return handler


def _upsert_matcher_groups(
    groups: list[Any],
    matchers: tuple[str, ...],
    desired_handler: dict[str, object],
) -> tuple[list[Any], bool]:
    """Upsert only our handler inside matching groups without touching sibling handlers."""
    updated: list[Any] = []
    found: set[str] = set()
    changed = False

    for group in groups:
        if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
            updated.append(group)
            continue

        orig_handlers = group["hooks"]
        matcher = group.get("matcher")
        new_handlers: list[Any] = []
        group_modified = False

        for handler in orig_handlers:
            if _handler_has_marker(handler):
                if isinstance(matcher, str) and matcher in matchers and matcher not in found:
                    new_handlers.append(desired_handler)
                    found.add(matcher)
                    if handler != desired_handler:
                        group_modified = True
                else:
                    # Remove duplicate or stale-matcher guard handler while keeping siblings.
                    group_modified = True
            else:
                new_handlers.append(handler)

        if group_modified:
            changed = True
        if new_handlers:
            if group_modified:
                updated.append({**group, "hooks": new_handlers})
            else:
                updated.append(group)

    for matcher in matchers:
        if matcher not in found:
            updated.append({"matcher": matcher, "hooks": [desired_handler]})
            changed = True
    return (updated, changed)


def _remove_matcher_group(groups: list[Any]) -> tuple[list[Any], bool]:
    """Remove only agent-outage-guard handlers, preserving all unrelated sibling handlers."""
    updated: list[Any] = []
    changed = False

    for group in groups:
        if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
            updated.append(group)
            continue
        orig_handlers = group["hooks"]
        kept_handlers = [h for h in orig_handlers if not _handler_has_marker(h)]
        if len(kept_handlers) != len(orig_handlers):
            changed = True
            if kept_handlers:
                updated.append({**group, "hooks": kept_handlers})
        else:
            updated.append(group)

    return (updated, changed)


def install_claude(
    settings_path: Path | None = None,
    base_command: str | None = None,
    *,
    dry_run: bool = False,
) -> InstallResult:
    """Install PostToolUseFailure hooks for Bash and MCP tools."""
    target = _resolve_target(settings_path or default_claude_settings_path())
    base = base_command or resolve_hook_base_command()
    command = f"{base} hook --client claude"

    data, orig_bytes = _load_json_object(target)
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        hooks = {}
        data["hooks"] = hooks
    event_list = hooks.get("PostToolUseFailure")
    if not isinstance(event_list, list):
        event_list = []

    matchers = (
        ("Bash", MCP_TOOL_MATCHER, "PowerShell") if _is_windows() else ("Bash", MCP_TOOL_MATCHER)
    )
    new_list, changed = _upsert_matcher_groups(
        event_list, matchers, _command_handler(command, "claude")
    )
    detail = _describe_hooks({"PostToolUseFailure": new_list})
    if not changed:
        return InstallResult("claude", target, False, f"Already installed in {target}{detail}")

    hooks["PostToolUseFailure"] = new_list
    if not dry_run:
        _write_json_safely(target, data, orig_bytes)
    verb = "Would install" if dry_run else "Installed"
    return InstallResult("claude", target, True, f"{verb} Claude Code hook in {target}{detail}")


def uninstall_claude(
    settings_path: Path | None = None,
    *,
    dry_run: bool = False,
) -> InstallResult:
    """Remove agent-outage-guard hooks from Claude Code settings.json."""
    target = _resolve_target(settings_path or default_claude_settings_path())
    if not target.exists():
        return InstallResult("claude", target, False, f"Not installed ({target} not found)")

    data, orig_bytes = _load_json_object(target)
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        return InstallResult("claude", target, False, f"Not installed in {target}")

    changed = False
    removed_from: dict[str, object] = {}
    for event_key in ("PostToolUseFailure", "PostToolUse"):
        event_list = hooks.get(event_key)
        if isinstance(event_list, list):
            kept, removed = _remove_matcher_group(event_list)
            if removed:
                changed = True
                removed_from[event_key] = event_list
                if kept:
                    hooks[event_key] = kept
                else:
                    hooks.pop(event_key, None)

    if not changed:
        return InstallResult("claude", target, False, f"Not installed in {target}")
    if not dry_run:
        _write_json_safely(target, data, orig_bytes)
    verb = "Would remove" if dry_run else "Removed"
    detail = _describe_hooks(removed_from) if dry_run else ""
    return InstallResult("claude", target, True, f"{verb} Claude Code hook from {target}{detail}")


def install_antigravity(
    hooks_path: Path | None = None,
    base_command: str | None = None,
    *,
    dry_run: bool = False,
) -> InstallResult:
    """Install PostToolUse + PreInvocation hook into Antigravity hooks.json (preserving symlinks)."""
    if not supports_hook_client("antigravity"):
        raise UnsupportedHookClientError("Antigravity hook execution on Windows is unverified")
    target = _resolve_target(hooks_path or default_antigravity_hooks_path())
    base = base_command or resolve_hook_base_command()
    command = f"{base} hook --client antigravity"

    data, orig_bytes = _load_json_object(target)
    desired = {
        "PostToolUse": [
            {
                "matcher": "run_command",
                "hooks": [
                    {
                        "type": "command",
                        "command": command,
                        "timeout": 5,
                    }
                ],
            },
            {
                "matcher": "^mcp_.*$",
                "hooks": [
                    {
                        "type": "command",
                        "command": command,
                        "timeout": 5,
                    }
                ],
            },
        ],
        "PreInvocation": [
            {
                "type": "command",
                "command": command,
                "timeout": 8,
            }
        ],
    }

    detail = _describe_hooks(desired, owned=True)
    if data.get(ANTIGRAVITY_HOOK_KEY) == desired:
        return InstallResult("antigravity", target, False, f"Already installed in {target}{detail}")

    data[ANTIGRAVITY_HOOK_KEY] = desired
    if not dry_run:
        _write_json_safely(target, data, orig_bytes)
    verb = "Would install" if dry_run else "Installed"
    return InstallResult(
        "antigravity", target, True, f"{verb} Antigravity hook in {target}{detail}"
    )


def uninstall_antigravity(
    hooks_path: Path | None = None,
    *,
    dry_run: bool = False,
) -> InstallResult:
    """Remove agent-outage-guard entry from Antigravity hooks.json."""
    target = _resolve_target(hooks_path or default_antigravity_hooks_path())
    if not target.exists():
        return InstallResult("antigravity", target, False, f"Not installed ({target} not found)")

    data, orig_bytes = _load_json_object(target)
    if ANTIGRAVITY_HOOK_KEY not in data:
        return InstallResult("antigravity", target, False, f"Not installed in {target}")

    entry = data.pop(ANTIGRAVITY_HOOK_KEY)
    if not dry_run:
        _write_json_safely(target, data, orig_bytes)
    verb = "Would remove" if dry_run else "Removed"
    detail = _describe_hooks(entry, owned=True) if dry_run and isinstance(entry, dict) else ""
    return InstallResult(
        "antigravity", target, True, f"{verb} Antigravity hook from {target}{detail}"
    )


def install_codex(
    hooks_path: Path | None = None,
    base_command: str | None = None,
    *,
    dry_run: bool = False,
) -> InstallResult:
    """Install PostToolUse hooks for Bash and MCP tools."""
    target = _resolve_target(hooks_path or default_codex_hooks_path())
    base = base_command or resolve_hook_base_command()
    command = f"{base} hook --client codex"

    data, orig_bytes = _load_json_object(target)
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        hooks = {}
        data["hooks"] = hooks
    event_list = hooks.get("PostToolUse")
    if not isinstance(event_list, list):
        event_list = []

    new_list, changed = _upsert_matcher_groups(
        event_list, ("^Bash$", MCP_TOOL_MATCHER), _command_handler(command, "codex")
    )
    detail = _describe_hooks({"PostToolUse": new_list})
    if not changed:
        return InstallResult("codex", target, False, f"Already installed in {target}{detail}")

    hooks["PostToolUse"] = new_list
    if not dry_run:
        _write_json_safely(target, data, orig_bytes)
    verb = "Would install" if dry_run else "Installed"
    return InstallResult(
        "codex",
        target,
        True,
        f"{verb} Codex hook in {target} (run /hooks in Codex to trust user hooks){detail}",
    )


def uninstall_codex(
    hooks_path: Path | None = None,
    *,
    dry_run: bool = False,
) -> InstallResult:
    """Remove agent-outage-guard entry from Codex hooks.json."""
    target = _resolve_target(hooks_path or default_codex_hooks_path())
    if not target.exists():
        return InstallResult("codex", target, False, f"Not installed ({target} not found)")

    data, orig_bytes = _load_json_object(target)
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        return InstallResult("codex", target, False, f"Not installed in {target}")

    event_list = hooks.get("PostToolUse")
    if not isinstance(event_list, list):
        return InstallResult("codex", target, False, f"Not installed in {target}")

    kept, removed = _remove_matcher_group(event_list)
    if not removed:
        return InstallResult("codex", target, False, f"Not installed in {target}")

    if kept:
        hooks["PostToolUse"] = kept
    else:
        hooks.pop("PostToolUse", None)

    if not dry_run:
        _write_json_safely(target, data, orig_bytes)
    verb = "Would remove" if dry_run else "Removed"
    detail = _describe_hooks({"PostToolUse": event_list}) if dry_run else ""
    return InstallResult("codex", target, True, f"{verb} Codex hook from {target}{detail}")
