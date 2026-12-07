"""Command-line interface for agent-outage-guard."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from io import TextIOWrapper
from pathlib import Path
from tempfile import TemporaryDirectory

from agent_outage_guard import __version__
from agent_outage_guard.hooks import evaluate_command_failure, handle_hook_payload
from agent_outage_guard.installer import (
    InvalidClientConfigError,
    TemporaryHookPathError,
    UnsupportedHookClientError,
    default_antigravity_hooks_path,
    default_claude_settings_path,
    default_codex_hooks_path,
    hook_executable_exists,
    install_antigravity,
    install_claude,
    install_codex,
    registered_hook_commands,
    supports_hook_client,
    uninstall_antigravity,
    uninstall_claude,
    uninstall_codex,
)
from agent_outage_guard.providers import (
    CommandMatch,
    analyze_command,
    load_bundled_providers,
    load_providers,
)
from agent_outage_guard.status import (
    CABundleError,
    check_matches_bounded,
    debug_hook,
    evaluate_maintenance,
    evaluate_summary,
    fetch_provider_feed,
    format_maintenance_notice,
    format_outage_notice,
    is_valid_summary_payload,
    redact_url_userinfo,
    validate_ca_bundle,
    verify_provider_live,
)
from agent_outage_guard.storage import CachePurgeError, default_cache_dir, purge_cache

_CLIENTS = {
    "claude": ("Claude Code", default_claude_settings_path, install_claude, uninstall_claude),
    "antigravity": (
        "Antigravity",
        default_antigravity_hooks_path,
        install_antigravity,
        uninstall_antigravity,
    ),
    "codex": ("Codex", default_codex_hooks_path, install_codex, uninstall_codex),
}


def _cmd_hook(args: argparse.Namespace) -> int:
    try:
        if sys.platform == "win32" and isinstance(sys.stdin, TextIOWrapper):
            raw = sys.stdin.buffer.read().decode("utf-8-sig")
        else:
            raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
    except Exception:
        debug_hook("could not read hook JSON")
        print("{}")
        return 0

    try:
        result = handle_hook_payload(payload, client=args.client)
    except Exception:
        debug_hook("hook processing failed")
        result = {}

    debug_hook("returning a notice" if result else "returning no notice")
    print(json.dumps(result))
    return 0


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
    cwd = args.cwd or os.getcwd()
    analysis = analyze_command(command, cwd=cwd)
    results = check_matches_bounded(analysis.matches) if analysis.matches else []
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
    failed = False

    def report(passed: bool, message: str) -> None:
        nonlocal failed
        print(f"{'PASS' if passed else 'FAIL'} {message}")
        failed |= not passed

    for client in _CLIENTS if args.client == "all" else [args.client]:
        label, config_path, _, _ = _CLIENTS[client]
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
                results = check_matches_bounded(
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
    providers = load_providers()
    wanted = {p.lower() for p in args.providers}
    selected = [p for p in providers if not wanted or p.id.lower() in wanted]
    if not selected:
        print("No matching providers found.", file=sys.stderr)
        return 1

    exit_code = 0
    for provider in selected:
        try:
            summary = fetch_provider_feed(provider)
            if not is_valid_summary_payload(provider, summary):
                raise ValueError("unexpected status feed payload shape")
        except Exception as exc:
            print(f"{provider.id:12s} UNAVAILABLE ({redact_url_userinfo(str(exc))})")
            exit_code = max(exit_code, 1)
            continue
        report = evaluate_summary(provider, summary, ignore_hints=True)
        status_url = redact_url_userinfo(provider.status_url)
        if report is None:
            window = evaluate_maintenance(provider, summary, ignore_hints=True)
            if window:
                print(format_maintenance_notice(window, include_titles=True))
            else:
                print(f"{provider.id:12s} OK          {status_url}")
        else:
            exit_code = 2
            headline = (
                report.incidents[0].name
                if report.incidents
                else ", ".join(report.degraded_components)
            )
            print(f"{provider.id:12s} OUTAGE      ({report.impact}) {headline} | {status_url}")
    return exit_code


def _cmd_providers(_args: argparse.Namespace) -> int:
    for provider in load_providers():
        cmds = ", ".join(provider.commands)
        print(
            f"{provider.id:12s} {provider.format:14s} [{cmds}] -> {redact_url_userinfo(provider.status_url)}"
        )
    return 0


def _cmd_verify_providers(args: argparse.Namespace) -> int:
    providers = load_providers()
    wanted = {p.lower() for p in args.providers}
    selected = [p for p in providers if not wanted or p.id.lower() in wanted]
    if not selected:
        print("No matching providers found.", file=sys.stderr)
        return 1

    failed = False
    for provider in selected:
        res = verify_provider_live(provider, timeout=args.timeout)
        if res.ok:
            print(
                f"OK   {provider.id:12s} ({provider.format}) {redact_url_userinfo(provider.summary_url)}"
            )
        else:
            failed = True
            print(f"FAIL {provider.id:12s} ({provider.format}) {res.error}")
    return 1 if failed else 0


def _cmd_install(args: argparse.Namespace) -> int:
    return _run_installer(args, uninstall=False)


def _cmd_uninstall(args: argparse.Namespace) -> int:
    code = _run_installer(args, uninstall=True)
    if not args.purge:
        return code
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
    failed = False
    home = Path.home()
    for name in _CLIENTS if args.client == "all" else [args.client]:
        label, config_path, install, remove = _CLIENTS[name]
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
    p_doctor.add_argument("--client", choices=("all", *_CLIENTS), default="all")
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


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
