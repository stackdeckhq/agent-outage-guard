"""Command-line interface for agent-outage-guard."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from collections.abc import Callable, Sequence
from io import TextIOWrapper
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agent_outage_guard import __version__

if TYPE_CHECKING:
    import argparse

    from agent_outage_guard.status import check_matches_bounded as check_matches_bounded

_VALID_HOOK_CLIENTS = frozenset({"auto", "claude", "codex", "antigravity"})
_CLIENT_IDS = ("claude", "antigravity", "codex")
_LOCAL_ONLY_FAST_BINS = frozenset(
    {
        "ls",
        "cat",
        "head",
        "tail",
        "rg",
        "grep",
        "fd",
        "find",
        "wc",
        "pwd",
        "echo",
        "printf",
        "mkdir",
        "rm",
        "mv",
        "cp",
        "touch",
        "chmod",
        "stat",
        "which",
        "cd",
        "sed",
        "awk",
        "sort",
        "uniq",
        "diff",
        "tree",
        "true",
        "false",
    }
)
_SHELL_META_CHARS = frozenset(";|&()\n`$")
_UPSTREAM_FAST_NEEDLES = (
    "500",
    "502",
    "503",
    "504",
    "520",
    "521",
    "522",
    "523",
    "524",
    "525",
    "526",
    "529",
    "etimedout",
    "econnreset",
    "epipe",
    "und_err_",
    "-32603",
    "timed out",
    "readtimeouterror",
    "connecttimeouterror",
    "reset by peer",
    "handshake",
    "hung up",
    "early eof",
    "unexpected eof",
    "kex_exchange",
    "closed by remote",
    "returned error:",
    "service unavailable",
    "bad gateway",
    "gateway time",
    "internal server error",
)


def __getattr__(name: str) -> object:
    if name == "check_matches_bounded":
        from agent_outage_guard.status import check_matches_bounded as check_fn

        globals()["check_matches_bounded"] = check_fn
        return check_fn
    if name == "handle_hook_payload":
        from agent_outage_guard.hooks import handle_hook_payload as hook_fn

        return hook_fn
    if name == "_CLIENTS":
        clients = _load_clients()
        globals()["_CLIENTS"] = clients
        return clients
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _get_check_matches_bounded() -> Any:
    existing = globals().get("check_matches_bounded")
    if existing is not None:
        return existing
    from agent_outage_guard.status import check_matches_bounded as fn

    return fn


def _fast_cache_dir() -> Path:
    env_dir = os.environ.get("AGENT_OUTAGE_GUARD_CACHE_DIR")
    if env_dir:
        return Path(env_dir).expanduser()
    if sys.platform == "win32":
        local_app_data = os.environ.get("LOCALAPPDATA")
        base = Path(local_app_data) if local_app_data else Path.home() / "AppData" / "Local"
        return base / "agent-outage-guard" / "cache"
    xdg = os.environ.get("XDG_CACHE_HOME")
    if xdg:
        return Path(xdg).expanduser() / "agent-outage-guard"
    return Path.home() / ".cache" / "agent-outage-guard"


def _has_possible_upstream_error(text: str) -> bool:
    lower = text.lower()
    return any(needle in lower for needle in _UPSTREAM_FAST_NEEDLES)


def _can_skip_hook_fast(payload: dict[str, Any], client: str) -> bool:
    """Return True when a hook payload can safely exit {} without heavy imports."""
    resolved = client
    if resolved == "auto":
        ag_event = payload.get("hookEventName")
        if "toolCall" in payload or (
            isinstance(ag_event, str) and ag_event in {"PostToolUse", "PreInvocation"}
        ):
            resolved = "antigravity"
        elif payload.get("hook_event_name") == "PostToolUseFailure":
            resolved = "claude"
        elif payload.get("hook_event_name") == "PostToolUse":
            resolved = "codex"
        else:
            return True

    if resolved == "claude":
        if payload.get("hook_event_name") != "PostToolUseFailure":
            return True
        if payload.get("is_interrupt") is True:
            return True
        tool_name = str(payload.get("tool_name", ""))
        return not (tool_name.startswith("mcp__") or tool_name in {"", "Bash", "PowerShell"})

    if resolved == "codex":
        event = str(payload.get("hook_event_name") or payload.get("hookEventName") or "")
        if event != "PostToolUse":
            return True
        tool_name = str(payload.get("tool_name") or payload.get("toolName") or "")
        resp = payload.get("tool_response")
        if resp is None:
            resp = payload.get("toolResponse")
        if tool_name.startswith("mcp__"):
            return not (isinstance(resp, dict) and resp.get("isError") is True)
        if tool_name in {"", "Bash", "shell_command", "exec_command"}:
            if isinstance(resp, dict):
                for key in ("exitCode", "exit_code", "returncode"):
                    val = resp.get(key)
                    if type(val) is int:
                        return val == 0
                return resp.get("is_error") is not True
            if isinstance(resp, str):
                return not resp.strip() or not _has_possible_upstream_error(resp)
            return True
        return True

    if resolved == "antigravity":
        event = str(payload.get("hookEventName", ""))
        if event == "PreInvocation":
            conv_id = payload.get("conversationId")
            if not isinstance(conv_id, str) or not conv_id:
                return True
            conv_hash = hashlib.sha256(conv_id.encode("utf-8")).hexdigest()[:16]
            pending_dir = _fast_cache_dir() / "pending" / conv_hash
            try:
                with os.scandir(pending_dir) as entries:
                    return not any(entry.name.endswith(".json") for entry in entries)
            except OSError:
                return True
        if event == "PostToolUse":
            tool_call = payload.get("toolCall")
            if not isinstance(tool_call, dict):
                return True
            tname = tool_call.get("name")
            if tname == "run_command":
                args = tool_call.get("args")
                cmd = args.get("CommandLine") if isinstance(args, dict) else None
                if not isinstance(cmd, str) or not cmd.strip():
                    return True
                stripped = cmd.strip()
                if not any(ch in _SHELL_META_CHARS for ch in stripped):
                    first = os.path.basename(stripped.split(None, 1)[0])
                    if first in _LOCAL_ONLY_FAST_BINS:
                        return True
                return False
            if isinstance(tname, str) and tname.startswith("mcp_"):
                raw_error = payload.get("error")
                return not (isinstance(raw_error, str) and bool(raw_error.strip()))
            return True
        return True

    return True


def _run_hook(client: str) -> int:
    if os.environ.get("AGENT_OUTAGE_GUARD_DISABLED") in {"1", "true", "TRUE", "yes"}:
        print("{}")
        return 0

    debug_enabled = os.environ.get("AGENT_OUTAGE_GUARD_DEBUG") == "1"
    try:
        if sys.platform == "win32" and isinstance(sys.stdin, TextIOWrapper):
            raw = sys.stdin.buffer.read().decode("utf-8-sig")
        else:
            raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
    except Exception:
        if debug_enabled:
            print("[agent-outage-guard debug] could not read hook JSON", file=sys.stderr)
        print("{}")
        return 0

    if not isinstance(payload, dict):
        print("{}")
        return 0

    patched_handler = globals().get("handle_hook_payload")
    if not debug_enabled and patched_handler is None:
        try:
            if _can_skip_hook_fast(payload, client):
                print("{}")
                return 0
        except Exception:
            print("{}")
            return 0

    if patched_handler is None:
        from agent_outage_guard.hooks import handle_hook_payload as handler
    else:
        handler = patched_handler
    from agent_outage_guard.status import debug_hook

    try:
        result = handler(payload, client=client)
    except Exception:
        debug_hook("hook processing failed")
        result = {}

    debug_hook("returning a notice" if result else "returning no notice")
    print(json.dumps(result))
    return 0


def _cmd_hook(args: argparse.Namespace) -> int:
    return _run_hook(str(args.client))


def _load_clients() -> dict[str, tuple[str, Callable[[], Path], Any, Any]]:
    existing = globals().get("_CLIENTS")
    if isinstance(existing, dict):
        return existing
    from agent_outage_guard.installer import (
        default_antigravity_hooks_path,
        default_claude_settings_path,
        default_codex_hooks_path,
        install_antigravity,
        install_claude,
        install_codex,
        uninstall_antigravity,
        uninstall_claude,
        uninstall_codex,
    )

    return {
        "claude": ("Claude Code", default_claude_settings_path, install_claude, uninstall_claude),
        "antigravity": (
            "Antigravity",
            default_antigravity_hooks_path,
            install_antigravity,
            uninstall_antigravity,
        ),
        "codex": ("Codex", default_codex_hooks_path, install_codex, uninstall_codex),
    }


def _command_text(parts: Sequence[str]) -> str:
    return " ".join(parts[1:] if parts and parts[0] == "--" else parts).strip()


def _cmd_check(args: argparse.Namespace) -> int:
    command = _command_text(args.command)
    if not command:
        if args.json:
            print(json.dumps({"state": "error", "providers": []}))
            return 1
        print("Usage: agent-outage-guard check [--cwd DIR] <command...>", file=sys.stderr)
        return 2
    from agent_outage_guard.providers import analyze_command
    from agent_outage_guard.status import (
        format_maintenance_notice,
        format_outage_notice,
        redact_url_userinfo,
    )

    cwd = args.cwd or os.getcwd()
    analysis = analyze_command(command, cwd=cwd)
    results = _get_check_matches_bounded()(analysis.matches) if analysis.matches else []
    reports = [r.report for r in results if r.report is not None]
    maintenance = [r.maintenance for r in results if r.maintenance is not None]
    unavailable = ", ".join(r.provider.name for r in results if r.state == "unavailable")
    if reports:
        state, exit_code = "outage", 2
    elif unavailable:
        state, exit_code = "unavailable", 1
    elif maintenance:
        state, exit_code = "maintenance", 0
    else:
        state, exit_code = "healthy", 0
    if args.json:
        providers: list[dict[str, object]] = []
        for outcome in results:
            report = outcome.report
            window = outcome.maintenance
            components = (
                report.degraded_components if report else window.components if window else ()
            )
            providers.append(
                {
                    "id": outcome.provider.id,
                    "state": outcome.state,
                    "status_url": redact_url_userinfo(outcome.provider.status_url),
                    "impact": report.impact if report else "maintenance" if window else None,
                    "components": list(components),
                }
            )
        print(json.dumps({"state": state, "providers": providers}))
        return exit_code
    if not analysis.matches:
        print("No external provider matched this command.")
        return 0

    matched_names = ", ".join(
        f"{m.provider.name} ({', '.join(m.component_hints) or 'all'})" for m in analysis.matches
    )
    if unavailable:
        print(f"Status feed unavailable for {unavailable}.", file=sys.stderr)
    if reports:
        print(format_outage_notice(reports, include_titles=True))
    for window in maintenance:
        print(format_maintenance_notice(window, include_titles=True))
    if reports or maintenance or unavailable:
        return exit_code

    print(f"OK: no active matching incidents for {matched_names}.")
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    from tempfile import TemporaryDirectory

    from agent_outage_guard.installer import (
        InvalidClientConfigError,
        hook_executable_exists,
        registered_hook_commands,
        supports_hook_client,
    )
    from agent_outage_guard.providers import (
        CommandMatch,
        diagnose_user_config,
        load_bundled_providers,
        load_providers,
    )
    from agent_outage_guard.status import CABundleError, validate_ca_bundle

    clients = _load_clients()
    failed = False

    def report(passed: bool, message: str) -> None:
        nonlocal failed
        print(f"{'PASS' if passed else 'FAIL'} {message}")
        failed |= not passed

    for client in clients if args.client == "all" else [args.client]:
        label, config_path, _, _ = clients[client]
        if not supports_hook_client(client):
            if args.client == "all":
                print(f"Skipped {label}: hook execution on Windows is unverified")
            else:
                report(False, f"{label} hook execution on Windows is unverified")
            continue
        path = config_path()
        exists = path.is_file()
        report(exists, f"{label} config {path}")
        commands: tuple[str, ...] = ()
        if exists:
            try:
                commands = registered_hook_commands(path, client)
            except (OSError, InvalidClientConfigError):
                pass
        report(bool(commands), f"{label} hook registration")
        report(
            bool(commands) and all(map(hook_executable_exists, commands)),
            f"{label} registered executable",
        )

    try:
        bundled = load_bundled_providers()
    except (OSError, ValueError):
        bundled = ()
    report(bool(bundled), f"bundled providers ({len(bundled)} loaded)")

    if os.environ.get("AGENT_OUTAGE_GUARD_DISABLED") in {"1", "true", "TRUE", "yes"}:
        report(False, "AGENT_OUTAGE_GUARD_DISABLED is set (hooks are disabled)")

    for issue in diagnose_user_config():
        report(False, issue)

    ca_usable = True
    try:
        if setting := validate_ca_bundle():
            report(True, f"CA bundle ({setting})")
    except CABundleError as exc:
        report(False, f"CA bundle ({exc})")
        ca_usable = False

    if args.probe and ca_usable:
        provider = next((p for p in load_providers() if p.id == args.probe), None)
        if provider is None:
            report(False, "status feed probe (unknown provider)")
        else:
            with TemporaryDirectory(prefix="agent-outage-guard-probe-") as tmp:
                results = _get_check_matches_bounded()(
                    [CommandMatch(provider, ())],
                    cache_dir=Path(tmp),
                    timeout=1.5,
                    total_deadline=2.0,
                )
            report(
                bool(results) and results[0].state != "unavailable", f"{provider.name} status feed"
            )
    return int(failed)


def _cmd_simulate(args: argparse.Namespace) -> int:
    command = _command_text(args.command)
    if not command:
        print(
            "Usage: agent-outage-guard simulate [--state STATE | --live] <command...>",
            file=sys.stderr,
        )
        return 1
    from agent_outage_guard.hooks import evaluate_command_failure

    notice = evaluate_command_failure(
        command,
        args.error,
        cwd=args.cwd or os.getcwd(),
        forced_state=None if args.live else args.state or "outage",
    )
    if notice:
        print(notice)
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    import queue
    import threading
    import time

    from agent_outage_guard.providers import Provider, load_providers
    from agent_outage_guard.status import (
        default_timeout,
        evaluate_maintenance,
        evaluate_summary,
        fetch_provider_feed,
        format_maintenance_notice,
        is_valid_summary_payload,
        redact_url_userinfo,
    )

    providers = load_providers()
    wanted = {p.lower() for p in args.providers}
    selected = [p for p in providers if not wanted or p.id.lower() in wanted]
    if not selected:
        if args.json:
            print(json.dumps({"state": "error", "providers": []}))
            return 1
        print("No matching providers found.", file=sys.stderr)
        return 1

    req_timeout = default_timeout()
    worker_count = min(len(selected), 10)
    waves = (len(selected) + worker_count - 1) // worker_count
    total_deadline = min(max(req_timeout * waves + 2.0, 8.0), 30.0)
    deadline = time.monotonic() + total_deadline
    outcomes: list[tuple[Provider, object | None, str | None] | None] = [None] * len(selected)
    work: queue.Queue[tuple[int, Provider]] = queue.Queue()
    for idx, provider in enumerate(selected):
        work.put((idx, provider))

    def _worker() -> None:
        while True:
            if time.monotonic() >= deadline:
                return
            try:
                idx, provider = work.get_nowait()
            except queue.Empty:
                return
            try:
                summary = fetch_provider_feed(provider, timeout=req_timeout)
                if not is_valid_summary_payload(provider, summary):
                    raise ValueError("unexpected status feed payload shape")
                outcomes[idx] = (provider, summary, None)
            except Exception as exc:
                outcomes[idx] = (provider, None, redact_url_userinfo(str(exc)))

    threads: list[threading.Thread] = []
    for _ in range(worker_count):
        thread = threading.Thread(target=_worker, daemon=True)
        thread.start()
        threads.append(thread)

    for thread in threads:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        thread.join(timeout=remaining)

    exit_code = 0
    has_maintenance = False
    json_rows: list[dict[str, object]] = []
    for idx, provider in enumerate(selected):
        outcome = outcomes[idx]
        status_url = redact_url_userinfo(provider.status_url)
        error_msg: str | None
        if outcome is None:
            error_msg = "timed out waiting for status feed"
            summary: object | None = None
        else:
            _, summary, error_msg = outcome

        if error_msg is not None or summary is None:
            exit_code = max(exit_code, 1)
            json_rows.append(
                {
                    "id": provider.id,
                    "state": "unavailable",
                    "status_url": status_url,
                    "impact": None,
                    "components": [],
                }
            )
            if not args.json:
                print(f"{provider.id:12s} UNAVAILABLE ({error_msg or 'unavailable'})")
            continue

        report = evaluate_summary(provider, summary, ignore_hints=True)
        if report is None:
            window = evaluate_maintenance(provider, summary, ignore_hints=True)
            if window:
                has_maintenance = True
                json_rows.append(
                    {
                        "id": provider.id,
                        "state": "maintenance",
                        "status_url": status_url,
                        "impact": "maintenance",
                        "components": list(window.components),
                    }
                )
                if not args.json:
                    print(format_maintenance_notice(window, include_titles=True))
            else:
                if not args.degraded_only:
                    json_rows.append(
                        {
                            "id": provider.id,
                            "state": "healthy",
                            "status_url": status_url,
                            "impact": None,
                            "components": [],
                        }
                    )
                    if not args.json:
                        print(f"{provider.id:12s} OK          {status_url}")
        else:
            exit_code = 2
            headline = (
                report.incidents[0].name
                if report.incidents
                else ", ".join(report.degraded_components)
            )
            json_rows.append(
                {
                    "id": provider.id,
                    "state": "outage",
                    "status_url": status_url,
                    "impact": report.impact,
                    "components": list(report.degraded_components),
                }
            )
            if not args.json:
                print(f"{provider.id:12s} OUTAGE      ({report.impact}) {headline} | {status_url}")

    if args.json:
        overall = (
            "outage"
            if exit_code == 2
            else "unavailable"
            if exit_code == 1
            else "maintenance"
            if has_maintenance
            else "healthy"
        )
        print(json.dumps({"state": overall, "providers": json_rows}))
    return exit_code


def _cmd_providers(_args: argparse.Namespace) -> int:
    from agent_outage_guard.providers import load_providers
    from agent_outage_guard.status import redact_url_userinfo

    for provider in load_providers():
        cmds = ", ".join(provider.commands)
        print(
            f"{provider.id:12s} {provider.format:14s} [{cmds}] -> {redact_url_userinfo(provider.status_url)}"
        )
    return 0


def _cmd_verify_providers(args: argparse.Namespace) -> int:
    import queue
    import threading
    import time

    from agent_outage_guard.providers import Provider, load_providers
    from agent_outage_guard.status import (
        ProviderVerification,
        redact_url_userinfo,
        verify_provider_live,
    )

    providers = load_providers()
    wanted = {p.lower() for p in args.providers}
    selected = [p for p in providers if not wanted or p.id.lower() in wanted]
    if not selected:
        print("No matching providers found.", file=sys.stderr)
        return 1

    req_timeout = max(0.5, float(args.timeout))
    worker_count = min(len(selected), 10)
    waves = (len(selected) + worker_count - 1) // worker_count
    deadline = time.monotonic() + min(max(req_timeout * waves + 4.0, 12.0), 60.0)
    results: list[ProviderVerification | None] = [None] * len(selected)
    work: queue.Queue[tuple[int, Provider]] = queue.Queue()
    for idx, provider in enumerate(selected):
        work.put((idx, provider))

    def _worker() -> None:
        while True:
            if time.monotonic() >= deadline:
                return
            try:
                idx, provider = work.get_nowait()
            except queue.Empty:
                return
            results[idx] = verify_provider_live(provider, timeout=req_timeout)

    threads: list[threading.Thread] = []
    for _ in range(worker_count):
        thread = threading.Thread(target=_worker, daemon=True)
        thread.start()
        threads.append(thread)

    for thread in threads:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        thread.join(timeout=remaining)

    failed = False
    for idx, provider in enumerate(selected):
        res = results[idx]
        if res is not None and res.ok:
            print(
                f"OK   {provider.id:12s} ({provider.format}) {redact_url_userinfo(provider.summary_url)}"
            )
        else:
            failed = True
            err = res.error if res is not None else "timed out waiting for provider verification"
            print(f"FAIL {provider.id:12s} ({provider.format}) {err}")
    return 1 if failed else 0


def _cmd_cache(args: argparse.Namespace) -> int:
    if args.cache_action != "clear":
        return 1
    from agent_outage_guard.storage import CachePurgeError, default_cache_dir, purge_cache

    path = default_cache_dir()
    try:
        exists = purge_cache(path, dry_run=args.dry_run)
    except (CachePurgeError, OSError, RuntimeError) as exc:
        print(exc, file=sys.stderr)
        return 1
    if exists:
        print(f"{'Would clear' if args.dry_run else 'Cleared'} cache and state in {path}")
    else:
        print(f"No cache or state found in {path}")
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    import shlex
    import shutil
    import subprocess
    import threading
    from collections import deque

    raw_parts = list(args.command)
    if raw_parts and raw_parts[0] == "--":
        raw_parts = raw_parts[1:]
    if not raw_parts:
        print("Usage: agent-outage-guard run [--cwd DIR] -- <command...>", file=sys.stderr)
        return 2

    exec_parts = list(raw_parts)
    if sys.platform == "win32":
        resolved = shutil.which(exec_parts[0])
        if resolved:
            exec_parts[0] = resolved

    cwd = args.cwd or os.getcwd()
    try:
        proc = subprocess.Popen(
            exec_parts,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd,
        )
    except FileNotFoundError:
        print(f"agent-outage-guard run: command not found: {raw_parts[0]}", file=sys.stderr)
        return 127
    except OSError as exc:
        print(f"agent-outage-guard run: could not start command: {exc}", file=sys.stderr)
        return 126

    capture_limit = 65536
    captured_out: deque[bytes] = deque()
    captured_err: deque[bytes] = deque()
    capture_lock = threading.Lock()

    def _pump(stream: Any, target: Any, bucket: deque[bytes]) -> None:
        if stream is None:
            return
        bucket_bytes = 0
        read1 = getattr(stream, "read1", None)
        try:
            while True:
                chunk = read1(4096) if callable(read1) else stream.read(4096)
                if not chunk:
                    break
                try:
                    target.write(chunk)
                    target.flush()
                except BrokenPipeError:
                    return
                except OSError:
                    pass
                with capture_lock:
                    bucket.append(chunk)
                    bucket_bytes += len(chunk)
                    while bucket_bytes > capture_limit and len(bucket) > 1:
                        removed = bucket.popleft()
                        bucket_bytes -= len(removed)
        finally:
            try:
                stream.close()
            except OSError:
                pass

    stdout_target = getattr(sys.stdout, "buffer", None)
    stderr_target = getattr(sys.stderr, "buffer", None)

    class _TextBridge:
        def __init__(self, text_io: Any) -> None:
            self._io = text_io

        def write(self, data: bytes) -> None:
            self._io.write(data.decode("utf-8", errors="replace"))

        def flush(self) -> None:
            self._io.flush()

    t_out = threading.Thread(
        target=_pump,
        args=(proc.stdout, stdout_target or _TextBridge(sys.stdout), captured_out),
        daemon=True,
    )
    t_err = threading.Thread(
        target=_pump,
        args=(proc.stderr, stderr_target or _TextBridge(sys.stderr), captured_err),
        daemon=True,
    )
    t_out.start()
    t_err.start()

    try:
        returncode = proc.wait()
    except KeyboardInterrupt:
        try:
            proc.terminate()
            proc.wait(timeout=3.0)
        except Exception:
            try:
                proc.kill()
            except OSError:
                pass
        return 130
    finally:
        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)

    if returncode != 0:
        from agent_outage_guard.hooks import evaluate_command_failure

        with capture_lock:
            err_bytes = b"".join(captured_err)[-capture_limit:]
            out_bytes = b"".join(captured_out)[-capture_limit:]
        parts_text = [
            chunk.decode("utf-8", errors="replace") for chunk in (err_bytes, out_bytes) if chunk
        ]
        error_text = "\n".join(parts_text)
        try:
            notice = evaluate_command_failure(shlex.join(raw_parts), error_text, cwd=cwd)
        except Exception:
            notice = ""
        if notice:
            print(f"\n{notice}", file=sys.stderr)

    return 128 + (-returncode) if returncode < 0 else returncode


def _cmd_wait(args: argparse.Namespace) -> int:
    import queue
    import shlex
    import threading
    import time

    from agent_outage_guard.feeds import scope_cloud_feed
    from agent_outage_guard.providers import (
        CommandMatch,
        Provider,
        analyze_command,
        load_providers,
    )
    from agent_outage_guard.status import (
        ProviderCheckResult,
        default_timeout,
        evaluate_maintenance,
        evaluate_summary,
        fetch_provider_feed,
        is_valid_summary_payload,
        redact_url_userinfo,
    )

    raw_parts = list(args.target)
    explicit_command = bool(raw_parts and raw_parts[0] == "--")
    parts = raw_parts[1:] if explicit_command else raw_parts
    if not parts:
        if args.json:
            print(json.dumps({"state": "error", "providers": []}))
        else:
            print(
                "Usage: agent-outage-guard wait [--timeout SEC] [--interval SEC] <provider...| -- command...>",
                file=sys.stderr,
            )
        return 1

    all_providers = load_providers()
    by_id = {p.id.lower(): p for p in all_providers}
    cwd = args.cwd or os.getcwd()

    by_provider_id = not explicit_command and all(tok.lower() in by_id for tok in parts)
    if by_provider_id:
        matches: tuple[CommandMatch, ...] = tuple(
            CommandMatch(by_id[pid], ()) for pid in dict.fromkeys(tok.lower() for tok in parts)
        )
        ignore_hints = True
    elif not explicit_command:
        if any(tok.lower() in by_id for tok in parts):
            unknown = [tok for tok in parts if tok.lower() not in by_id]
            if args.json:
                print(json.dumps({"state": "error", "providers": []}))
            else:
                print(f"Unknown provider(s): {', '.join(unknown)}", file=sys.stderr)
            return 1
        command = shlex.join(parts)
        matches = analyze_command(command, providers=all_providers, cwd=cwd).matches
        if not matches:
            if args.json:
                print(json.dumps({"state": "error", "providers": []}))
            else:
                print(
                    f"Unknown provider or unmatched command: {' '.join(parts)} "
                    "(use -- before a shell command).",
                    file=sys.stderr,
                )
            return 1
        ignore_hints = False
    else:
        command = shlex.join(parts)
        matches = analyze_command(command, providers=all_providers, cwd=cwd).matches
        ignore_hints = False

    if not matches:
        if args.json:
            print(json.dumps({"state": "healthy", "providers": []}))
        else:
            print("No external provider matched.")
        return 0

    req_timeout = default_timeout()
    interval = max(1.0, float(args.interval))
    total_timeout = max(0.0, float(args.timeout))
    deadline = time.monotonic() + total_timeout

    def _poll_once(budget: float) -> list[ProviderCheckResult]:
        worker_count = min(len(matches), 10)
        waves = (len(matches) + worker_count - 1) // worker_count
        default_budget = min(max(req_timeout * waves + 2.0, 6.0), 30.0)
        effective_budget = min(default_budget, budget) if budget > 0 else default_budget
        per_req_timeout = min(req_timeout, max(0.2, effective_budget))
        poll_deadline = time.monotonic() + effective_budget
        results: list[ProviderCheckResult | None] = [None] * len(matches)
        work: queue.Queue[tuple[int, CommandMatch]] = queue.Queue()
        for idx, match in enumerate(matches):
            work.put((idx, match))

        def _worker() -> None:
            while True:
                if time.monotonic() >= poll_deadline:
                    return
                try:
                    idx, match = work.get_nowait()
                except queue.Empty:
                    return
                prov: Provider = match.provider
                try:
                    summary = fetch_provider_feed(prov, timeout=per_req_timeout)
                    if not is_valid_summary_payload(prov, summary):
                        raise ValueError("unexpected status feed payload shape")
                    scoped = (
                        summary
                        if ignore_hints
                        else scope_cloud_feed(prov.format, summary, match.region)
                    )
                    report = evaluate_summary(
                        prov,
                        scoped,
                        component_hints=match.component_hints,
                        ignore_hints=ignore_hints,
                    )
                    if report is not None:
                        results[idx] = ProviderCheckResult(prov, "outage", report=report)
                        continue
                    maint = evaluate_maintenance(
                        prov,
                        summary,
                        component_hints=match.component_hints,
                        ignore_hints=ignore_hints,
                    )
                    if maint is not None:
                        results[idx] = ProviderCheckResult(prov, "maintenance", maintenance=maint)
                    else:
                        results[idx] = ProviderCheckResult(prov, "healthy")
                except Exception:
                    results[idx] = ProviderCheckResult(prov, "unavailable")

        threads = [threading.Thread(target=_worker, daemon=True) for _ in range(worker_count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            rem = poll_deadline - time.monotonic()
            if rem <= 0:
                break
            thread.join(timeout=rem)
        return [
            results[idx] or ProviderCheckResult(match.provider, "unavailable")
            for idx, match in enumerate(matches)
        ]

    def _emit_json(overall: str, outcomes: list[ProviderCheckResult]) -> None:
        rows: list[dict[str, object]] = []
        for outcome in outcomes:
            report = outcome.report
            window = outcome.maintenance
            components = (
                report.degraded_components if report else window.components if window else ()
            )
            rows.append(
                {
                    "id": outcome.provider.id,
                    "state": outcome.state,
                    "status_url": redact_url_userinfo(outcome.provider.status_url),
                    "impact": report.impact if report else "maintenance" if window else None,
                    "components": list(components),
                }
            )
        print(json.dumps({"state": overall, "providers": rows}))

    first_poll = True
    while True:
        remaining_before = deadline - time.monotonic()
        poll_budget = 0.0 if (first_poll and total_timeout == 0.0) else max(0.2, remaining_before)
        first_poll = False
        outcomes = _poll_once(poll_budget)
        outages = [o for o in outcomes if o.state == "outage"]
        unavailable = [o for o in outcomes if o.state == "unavailable"]
        maintenance = [o for o in outcomes if o.state == "maintenance"]

        if not outages and not unavailable:
            overall = "maintenance" if maintenance else "healthy"
            if args.json:
                _emit_json(overall, outcomes)
            else:
                names = ", ".join(o.provider.name for o in outcomes)
                print(f"OK: {names} clear ({overall}).")
            return 0

        remaining = deadline - time.monotonic()
        if remaining <= 0.2:
            overall = "outage" if outages else "unavailable"
            if args.json:
                _emit_json(overall, outcomes)
            else:
                affected = ", ".join(o.provider.name for o in (outages or unavailable))
                print(f"Timed out waiting for {affected} ({overall}).", file=sys.stderr)
            return 2 if outages else 1

        sleep_for = min(interval, remaining)
        if not args.json:
            affected = ", ".join(o.provider.name for o in (outages or unavailable))
            state_label = "outage" if outages else "unavailable feed"
            print(
                f"Waiting for {affected} ({state_label}); next check in {int(round(sleep_for))}s...",
                file=sys.stderr,
            )
        try:
            time.sleep(sleep_for)
        except KeyboardInterrupt:
            return 130


def _cmd_install(args: argparse.Namespace) -> int:
    return _run_installer(args, uninstall=False)


def _cmd_uninstall(args: argparse.Namespace) -> int:
    code = _run_installer(args, uninstall=True)
    if not args.purge:
        return code
    from agent_outage_guard.storage import CachePurgeError, default_cache_dir, purge_cache

    path = default_cache_dir()
    try:
        exists = purge_cache(path, dry_run=args.dry_run)
    except (CachePurgeError, OSError, RuntimeError) as exc:
        print(exc, file=sys.stderr)
        return 1
    if exists:
        print(f"{'Would purge' if args.dry_run else 'Purged'} cache and state in {path}")
    else:
        print(f"No cache or state found in {path}")
    return code


def _run_installer(args: argparse.Namespace, *, uninstall: bool) -> int:
    from agent_outage_guard.installer import (
        InvalidClientConfigError,
        TemporaryHookPathError,
        UnsupportedHookClientError,
        supports_hook_client,
    )

    clients = _load_clients()
    failed = False
    home = Path.home()
    for name in clients if args.client == "all" else [args.client]:
        label, config_path, install, remove = clients[name]
        if not uninstall and args.client == "all" and not supports_hook_client(name):
            print(f"Skipped {label}: hook execution on Windows is unverified")
            continue
        path = config_path()
        client_dir = path.parent.parent if name == "antigravity" else path.parent
        if not uninstall and args.client == "all" and not client_dir.is_dir():
            display = (
                f"~/{client_dir.relative_to(home)}"
                if client_dir.is_relative_to(home)
                else str(client_dir)
            )
            print(f"Skipped {label}: {display} not found (not installed?)")
            continue
        operate = remove if uninstall else install
        try:
            res = operate(path, dry_run=args.dry_run)
        except TemporaryHookPathError as exc:
            print(exc, file=sys.stderr)
            return 1
        except (InvalidClientConfigError, UnsupportedHookClientError) as exc:
            print(exc, file=sys.stderr)
            failed = True
            continue
        print(res.message)
    return int(failed)


def build_parser() -> argparse.ArgumentParser:
    import argparse

    parser = argparse.ArgumentParser(
        prog="agent-outage-guard",
        description="Failure-triggered provider outage guard for coding agents.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_hook = sub.add_parser("hook", help="Handle a hook JSON payload on stdin.")
    p_hook.add_argument(
        "--client",
        choices=("auto", "claude", "codex", "antigravity"),
        default="auto",
        help="Target hook contract (default: auto-detect).",
    )
    p_hook.set_defaults(func=_cmd_hook)

    p_check = sub.add_parser("check", help="Check provider status for a shell command.")
    p_check.add_argument("--cwd", help="Working directory for command matching.")
    p_check.add_argument("--json", action="store_true", help="Print machine-readable results.")
    p_check.add_argument("command", nargs=argparse.REMAINDER, help="Shell command to inspect.")
    p_check.set_defaults(func=_cmd_check)

    p_doctor = sub.add_parser(
        "doctor", help="Check client hook installation and bundled providers."
    )
    p_doctor.add_argument("--client", choices=("all", *_CLIENT_IDS), default="all")
    p_doctor.add_argument(
        "--probe", nargs="?", const="github", metavar="PROVIDER", help="Check one live feed."
    )
    p_doctor.set_defaults(func=_cmd_doctor)

    p_simulate = sub.add_parser("simulate", help="Preview the notice for a failed command.")
    state = p_simulate.add_mutually_exclusive_group()
    state.add_argument(
        "--state",
        choices=("outage", "healthy", "unavailable"),
        help="Force a feed state (default: outage).",
    )
    state.add_argument("--live", action="store_true", help="Use provider status feeds.")
    p_simulate.add_argument("--error", default="", help="Error output to classify.")
    p_simulate.add_argument("--cwd", help="Working directory for command matching.")
    p_simulate.add_argument("command", nargs=argparse.REMAINDER, help="Shell command to inspect.")
    p_simulate.set_defaults(func=_cmd_simulate)

    p_status = sub.add_parser(
        "status", help="Show live Statuspage health for configured providers."
    )
    p_status.add_argument("--json", action="store_true", help="Print machine-readable results.")
    p_status.add_argument(
        "--degraded-only",
        action="store_true",
        help="Show only outages, maintenance, and unavailable feeds.",
    )
    p_status.add_argument("providers", nargs="*", help="Optional provider IDs to check.")
    p_status.set_defaults(func=_cmd_status)

    p_providers = sub.add_parser("providers", help="List built-in and custom providers.")
    p_providers.set_defaults(func=_cmd_providers)

    p_verify = sub.add_parser(
        "verify-providers",
        help="Live-check each provider feed schema and verify configured component names.",
    )
    p_verify.add_argument("providers", nargs="*", help="Optional provider IDs to verify.")
    p_verify.add_argument(
        "--timeout", type=float, default=6.0, help="HTTP timeout per feed (default: 6.0s)."
    )
    p_verify.set_defaults(func=_cmd_verify_providers)

    p_run = sub.add_parser(
        "run",
        help="Run a command and print an outage notice to stderr if it fails during an incident.",
    )
    p_run.add_argument("--cwd", help="Working directory for the command.")
    p_run.add_argument("command", nargs=argparse.REMAINDER, help="Command to run (prefix with --).")
    p_run.set_defaults(func=_cmd_run)

    p_wait = sub.add_parser(
        "wait",
        help="Wait until a provider or command's matched providers recover from an outage.",
    )
    p_wait.add_argument(
        "--timeout", type=float, default=300.0, help="Maximum seconds to wait (default: 300)."
    )
    p_wait.add_argument(
        "--interval", type=float, default=30.0, help="Seconds between checks (default: 30)."
    )
    p_wait.add_argument("--cwd", help="Working directory for command matching.")
    p_wait.add_argument("--json", action="store_true", help="Print final status as JSON.")
    p_wait.add_argument(
        "target",
        nargs=argparse.REMAINDER,
        help="Provider IDs or a shell command (prefix commands with --).",
    )
    p_wait.set_defaults(func=_cmd_wait)

    p_cache = sub.add_parser("cache", help="Manage local cached feeds and cooldown state.")
    cache_sub = p_cache.add_subparsers(dest="cache_action", required=True)
    p_cache_clear = cache_sub.add_parser("clear", help="Clear cached feeds and cooldown state.")
    p_cache_clear.add_argument(
        "--dry-run", action="store_true", help="Preview the directory without removing it."
    )
    p_cache_clear.set_defaults(func=_cmd_cache)

    p_install = sub.add_parser(
        "install", help="Install hooks for Claude Code, Antigravity, or Codex."
    )
    p_install.add_argument(
        "--client",
        choices=("all", "claude", "antigravity", "codex"),
        default="all",
    )
    p_install.add_argument(
        "--dry-run", action="store_true", help="Preview changes without editing files."
    )
    p_install.set_defaults(func=_cmd_install)

    p_uninstall = sub.add_parser(
        "uninstall", help="Remove hooks from Claude Code, Antigravity, or Codex."
    )
    p_uninstall.add_argument(
        "--client",
        choices=("all", "claude", "antigravity", "codex"),
        default="all",
    )
    p_uninstall.add_argument(
        "--dry-run", action="store_true", help="Preview changes without editing files."
    )
    p_uninstall.set_defaults(func=_cmd_uninstall)
    p_uninstall.add_argument(
        "--purge", action="store_true", help="Also remove the guard's cache and state."
    )

    return parser


def _parse_fast_hook_client(argv: Sequence[str]) -> str | None:
    if not argv or argv[0] != "hook":
        return None
    if len(argv) == 1:
        return "auto"
    if len(argv) == 2 and argv[1].startswith("--client="):
        client = argv[1].split("=", 1)[1]
        return client if client in _VALID_HOOK_CLIENTS else None
    if len(argv) == 3 and argv[1] == "--client" and argv[2] in _VALID_HOOK_CLIENTS:
        return argv[2]
    return None


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = sys.argv[1:] if argv is None else argv
    fast_client = _parse_fast_hook_client(raw_argv)
    if fast_client is not None:
        return _run_hook(fast_client)
    parser = build_parser()
    args = parser.parse_args(raw_argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
