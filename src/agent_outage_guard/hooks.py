"""Hook adapters for Claude Code, OpenAI Codex, and Antigravity."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import stat
import tempfile
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Literal

from agent_outage_guard.providers import (
    CommandAnalysis,
    CommandMatch,
    Provider,
    analyze_command,
    find_provider_host,
    load_providers,
    provider_host_components,
)
from agent_outage_guard.status import (
    DEFAULT_TOTAL_DEADLINE_SECONDS,
    ErrorEvidence,
    Fetcher,
    OutageReport,
    ProviderCheckResult,
    _utc_now_iso,
    check_matches_bounded,
    classify_error_evidence,
    debug_hook,
    default_cache_dir,
    ensure_private_dir,
    format_correlated_outage_notice,
    format_maintenance_notice,
    format_outage_notice,
    format_suspected_lag_notice,
)
from agent_outage_guard.storage import (
    _PENDING_NAME,
    _SCOPE_NAME,
    _is_owned_cache,
    ensure_cache_root,
    is_reparse_point,
    record_provider_failure,
    sweep_cooldowns,
)

DEFAULT_SESSION_COOLDOWN_SECONDS = 900.0
DEFAULT_PENDING_TTL_SECONDS = 120.0
DEFAULT_FAILURE_CLUSTER_WINDOW_SECONDS = 600.0
DEFAULT_FAILURE_CLUSTER_THRESHOLD = 3
_TRANSCRIPT_MAX_TAIL_BYTES = 2 * 1024 * 1024
_AGY_EXIT_CODE_RE = re.compile(r"Command exited with code (\d+)\.?")
_MCP_VALIDATION_RE = re.compile(
    r"\b(?:invalid (?:arguments?|params?|parameters?|input)|validation error)\b|(?<!\d)-32602\b",
    re.IGNORECASE,
)
SimulatedState = Literal["healthy", "outage", "unavailable"]


def _short_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def _read_json_file(path: Path) -> dict[str, Any] | None:
    if not path.is_file() or path.is_symlink():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _write_json_atomic(path: Path, data: dict[str, Any]) -> None:
    tmp_path: str | None = None
    try:
        safe_dir = ensure_private_dir(path.parent)
        if safe_dir is None:
            return
        fd, tmp_path = tempfile.mkstemp(prefix=".guard-", suffix=".tmp", dir=str(safe_dir))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(data, handle)
            os.replace(tmp_path, path)
            tmp_path = None
        finally:
            if tmp_path is not None:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
    except Exception:
        pass


def _claim_session_key(
    cache_dir: Path,
    session_id: str | None,
    key: str,
    *,
    cooldown: float = DEFAULT_SESSION_COOLDOWN_SECONDS,
    now: float | None = None,
) -> bool:
    """Atomically claim a session cooldown key via O_CREAT|O_EXCL so concurrent hooks never double-fire."""
    if not session_id or cooldown <= 0:
        return True
    ts = time.time() if now is None else now
    if not ensure_cache_root(cache_dir):
        return True
    seen_root = ensure_private_dir(cache_dir / "seen")
    if seen_root is None:
        return True
    seen_dir = ensure_private_dir(seen_root / _short_hash(session_id))
    if seen_dir is None:
        return True
    marker = seen_dir / f"{_short_hash(key)}.seen"

    for _ in range(2):
        try:
            fd = os.open(str(marker), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
            sweep_cooldowns(cache_dir, now=ts)
            return True
        except FileExistsError:
            try:
                st = os.lstat(marker)
                if ts - st.st_mtime < cooldown:
                    return False
                marker.unlink(missing_ok=True)
            except OSError:
                return False
        except OSError:
            return True
    return False


def _report_dedupe_key(report: OutageReport) -> str:
    inc_ids = ",".join(sorted(inc.id for inc in report.incidents))
    comps = ",".join(sorted(report.degraded_components))
    return f"outage:{report.provider.id}:{report.impact}:{inc_ids}:{comps}"


def _evaluate_analysis_failure(
    analysis: CommandAnalysis,
    error_text: str,
    *,
    fallback_evidence: dict[str, ErrorEvidence] | None = None,
    session_id: str | None = None,
    strict_upstream_only: bool = False,
    cache_dir: Path | None = None,
    timeout: float | None = None,
    total_deadline: float = DEFAULT_TOTAL_DEADLINE_SECONDS,
    fetcher: Fetcher | None = None,
    forced_state: SimulatedState | None = None,
    fallback_providers: Iterable[Provider] = (),
) -> str:
    if not analysis.matches and not analysis.host_fallback:
        debug_hook("no provider matched")
        return ""

    cdir = cache_dir if cache_dir is not None else default_cache_dir()
    eligible: list[CommandMatch] = []
    evidence_by_provider: dict[str, ErrorEvidence] = {}

    for match in analysis.matches:
        evidence = classify_error_evidence(error_text, match.provider)
        if (
            evidence.kind == "unknown"
            and not evidence.foreign_host_only
            and fallback_evidence
            and match.provider.id in fallback_evidence
        ):
            evidence = fallback_evidence[match.provider.id]
        if evidence.kind == "local":
            continue
        if match.reject_foreign_error_host and evidence.foreign_host_only:
            continue
        if match.require_error_host and not evidence.matched_host:
            continue
        if strict_upstream_only:
            if evidence.kind != "upstream" or not evidence.strict_upstream:
                continue
        elif analysis.is_ambiguous_chain or match.require_error_evidence:
            if evidence.kind != "upstream":
                continue

        eligible.append(match)
        evidence_by_provider[match.provider.id] = evidence

    if analysis.host_fallback:
        known_matches = {match.provider.id for match in analysis.matches}
        tail = error_text[-65536:]
        for provider in fallback_providers:
            if provider.id in known_matches:
                continue
            recorded = fallback_evidence.get(provider.id) if fallback_evidence else None
            if find_provider_host(tail, provider.hosts):
                evidence = classify_error_evidence(tail, provider)
            elif recorded is not None and recorded.matched_host in provider.hosts:
                evidence = recorded
            else:
                continue
            if evidence.kind != "upstream" or not evidence.matched_host:
                continue
            if strict_upstream_only and not evidence.strict_upstream:
                continue
            hints = provider_host_components(provider, [evidence.matched_host]) or ()
            eligible.append(CommandMatch(provider, hints, require_error_evidence=True))
            evidence_by_provider[provider.id] = evidence

    if not eligible:
        debug_hook("no match had sufficient upstream evidence")
        return ""

    if forced_state is None:
        outcomes = check_matches_bounded(
            eligible,
            cache_dir=cdir,
            timeout=timeout,
            total_deadline=total_deadline,
            fetcher=fetcher,
        )
    else:
        checked_at = _utc_now_iso()
        outcomes = [
            ProviderCheckResult(
                match.provider,
                forced_state,
                OutageReport(match.provider, "minor", (), match.component_hints, checked_at)
                if forced_state == "outage"
                else None,
            )
            for match in eligible
        ]
    states = ", ".join(outcome.state for outcome in outcomes)
    debug_hook(f"provider checks: {states}")

    confirmed = [o.report for o in outcomes if o.state == "outage" and o.report is not None]
    maintenance = [o.maintenance for o in outcomes if o.maintenance is not None]
    if confirmed or maintenance:
        fresh_reports = [
            r for r in confirmed if _claim_session_key(cdir, session_id, _report_dedupe_key(r))
        ]
        if confirmed and not fresh_reports:
            debug_hook("outage notice suppressed by cooldown")
        all_upstream = all(
            evidence_by_provider[r.provider.id].kind == "upstream" for r in fresh_reports
        )
        notices = [
            format_outage_notice(fresh_reports, evidence="upstream" if all_upstream else "unknown")
        ]
        for report in maintenance:
            windows = ",".join(sorted(window.id for window in report.windows))
            components = ",".join(sorted(report.components))
            key = f"maintenance:{report.provider.id}:{windows}:{components}"
            if _claim_session_key(cdir, session_id, key):
                evidence_kind = evidence_by_provider[report.provider.id].kind
                notices.append(
                    format_maintenance_notice(
                        report,
                        evidence="upstream" if evidence_kind == "upstream" else "unknown",
                    )
                )
        return "\n\n".join(notice for notice in notices if notice)

    # No confirmed outage: emit an unconfirmed lag advisory ONLY if the status feed
    # was verified healthy (never when offline/unavailable or behind a broken proxy)
    # AND stderr showed an explicit strict upstream error alongside a known provider host.
    for outcome in outcomes:
        if outcome.state != "healthy" or not outcome.allow_lag_advisory:
            continue
        prov = outcome.provider
        evidence = evidence_by_provider[prov.id]
        matched_host = evidence.matched_host
        if evidence.kind != "upstream" or not evidence.strict_upstream or not matched_host:
            continue
        failure_count = (
            record_provider_failure(
                cdir,
                f"{prov.id}:{matched_host}",
                window_seconds=DEFAULT_FAILURE_CLUSTER_WINDOW_SECONDS,
            )
            if forced_state is None
            else 1
        )
        suspected_key = f"suspected:{prov.id}:{matched_host}"
        cluster_key = f"cluster:{prov.id}"
        if failure_count >= DEFAULT_FAILURE_CLUSTER_THRESHOLD:
            if _claim_session_key(cdir, session_id, cluster_key):
                _claim_session_key(cdir, session_id, suspected_key)
                return format_correlated_outage_notice(
                    prov,
                    matched_host,
                    failure_count,
                    window_minutes=int(DEFAULT_FAILURE_CLUSTER_WINDOW_SECONDS // 60),
                )
            continue
        if _claim_session_key(cdir, session_id, suspected_key):
            return format_suspected_lag_notice(prov, matched_host)
    return ""


def evaluate_command_failure(
    command: str,
    error_text: str,
    *,
    cwd: str | None = None,
    session_id: str | None = None,
    strict_upstream_only: bool = False,
    providers: Iterable[Provider] | None = None,
    cache_dir: Path | None = None,
    timeout: float | None = None,
    total_deadline: float = DEFAULT_TOTAL_DEADLINE_SECONDS,
    fetcher: Fetcher | None = None,
    forced_state: SimulatedState | None = None,
) -> str:
    """Return a formatted outage or lag notice for a failed command, or empty string."""
    provider_list = tuple(providers) if providers is not None else load_providers()
    analysis = analyze_command(command, providers=provider_list, cwd=cwd)
    return _evaluate_analysis_failure(
        analysis,
        error_text,
        session_id=session_id,
        strict_upstream_only=strict_upstream_only,
        cache_dir=cache_dir,
        timeout=timeout,
        total_deadline=total_deadline,
        fetcher=fetcher,
        forced_state=forced_state,
        fallback_providers=provider_list,
    )


def _extract_claude_codex_command(payload: dict[str, Any]) -> str:
    tool_input = payload.get("tool_input") or payload.get("toolInput")
    if isinstance(tool_input, dict):
        cmd = tool_input.get("command") or tool_input.get("cmd")
        if isinstance(cmd, str):
            return cmd
        if isinstance(cmd, list) and all(isinstance(part, str) for part in cmd):
            return shlex.join(cmd)
    return ""


def _extract_codex_failure(payload: dict[str, Any]) -> tuple[bool, str, bool]:
    """Return (should_check, error_text, strict_upstream_only) for Codex PostToolUse."""
    resp = payload.get("tool_response")
    if resp is None:
        resp = payload.get("toolResponse")

    if isinstance(resp, dict):
        for key in ("exitCode", "exit_code", "returncode"):
            if key in resp and type(resp[key]) is int:
                if resp[key] == 0:
                    return (False, "", False)
                text_parts = [
                    str(resp.get("stderr", "")),
                    str(resp.get("stdout", "")),
                    str(resp.get("error", "")),
                ]
                return (True, "\n".join(p for p in text_parts if p), False)
        if resp.get("is_error") is True:
            return (True, json.dumps(resp), False)
        return (False, "", False)

    if isinstance(resp, str):
        return (bool(resp.strip()), resp, True)

    return (False, "", False)


def _codex_mcp_error(response: object) -> str:
    if not isinstance(response, dict) or response.get("isError") is not True:
        return ""
    content = response.get("content")
    if not isinstance(content, list):
        return ""
    lines: list[str] = []
    for item in content[:16]:
        if isinstance(item, dict) and item.get("type") == "text":
            text = item.get("text")
            if isinstance(text, str):
                lines.append(text[:1024])
    return "\n".join(lines)


def _match_mcp_tool(tool_name: str, provider_list: Iterable[Provider]) -> tuple[CommandMatch, ...]:
    if tool_name.startswith("mcp__"):
        server, separator, tool = tool_name[len("mcp__") :].partition("__")
        if not server or not separator or not tool:
            return ()
        normalized = server.casefold().replace("-", "_")
        return tuple(
            CommandMatch(provider, provider.default_components, require_error_evidence=True)
            for provider in provider_list
            if any(name.casefold().replace("-", "_") == normalized for name in provider.mcp_servers)
        )
    if tool_name.startswith("mcp_"):
        remainder = tool_name[len("mcp_") :].casefold().replace("-", "_")
        if not remainder:
            return ()
        best_len = 0
        best_providers: list[Provider] = []
        for provider in provider_list:
            matched_len = max(
                (
                    len(norm)
                    for name in provider.mcp_servers
                    if (norm := name.casefold().replace("-", "_"))
                    and remainder.startswith(norm + "_")
                    and len(remainder) > len(norm) + 1
                ),
                default=0,
            )
            if matched_len > best_len:
                best_len = matched_len
                best_providers = [provider]
            elif matched_len and matched_len == best_len:
                best_providers.append(provider)
        return tuple(
            CommandMatch(
                provider,
                provider.default_components,
                require_error_evidence=True,
                require_error_host=bool(provider.hosts),
                reject_foreign_error_host=True,
            )
            for provider in best_providers
        )
    return ()


def _evaluate_mcp_failure(
    tool_name: str,
    error_text: str,
    *,
    session_id: str | None,
    providers: Iterable[Provider] | None,
    cache_dir: Path,
    timeout: float | None,
    fetcher: Fetcher | None,
) -> str:
    if not error_text or _MCP_VALIDATION_RE.search(error_text):
        return ""
    provider_list = providers if providers is not None else load_providers()
    matches = _match_mcp_tool(tool_name, provider_list)
    if not matches:
        return ""
    return _evaluate_analysis_failure(
        CommandAnalysis(matches),
        error_text,
        session_id=session_id,
        cache_dir=cache_dir,
        timeout=timeout,
        fetcher=fetcher,
    )


def _handle_claude(
    payload: dict[str, Any],
    *,
    providers: Iterable[Provider] | None,
    cache_dir: Path,
    timeout: float | None,
    fetcher: Fetcher | None,
) -> dict[str, Any]:
    event_name = str(payload.get("hook_event_name", ""))
    if event_name != "PostToolUseFailure":
        return {}
    if payload.get("is_interrupt") is True:
        return {}
    tool_name = str(payload.get("tool_name", ""))

    error_text = payload.get("error")
    if not isinstance(error_text, str):
        error_text = ""

    session_id = payload.get("session_id")
    agent_id = payload.get("agent_id")
    cooldown_scope = session_id if isinstance(session_id, str) else None
    if cooldown_scope and isinstance(agent_id, str) and agent_id:
        cooldown_scope = json.dumps([cooldown_scope, agent_id])

    if tool_name.startswith("mcp__"):
        notice = _evaluate_mcp_failure(
            tool_name,
            error_text[:16384],
            session_id=cooldown_scope,
            providers=providers,
            cache_dir=cache_dir,
            timeout=timeout,
            fetcher=fetcher,
        )
    elif tool_name in {"", "Bash", "PowerShell"}:
        command = _extract_claude_codex_command(payload)
        if not command:
            return {}
        notice = evaluate_command_failure(
            command,
            error_text,
            cwd=payload.get("cwd") if isinstance(payload.get("cwd"), str) else None,
            session_id=cooldown_scope,
            providers=providers,
            cache_dir=cache_dir,
            timeout=timeout,
            fetcher=fetcher,
        )
    else:
        return {}
    if not notice:
        return {}
    return {
        "hookSpecificOutput": {
            "hookEventName": "PostToolUseFailure",
            "additionalContext": notice,
        }
    }


def _handle_codex(
    payload: dict[str, Any],
    *,
    providers: Iterable[Provider] | None,
    cache_dir: Path,
    timeout: float | None,
    fetcher: Fetcher | None,
) -> dict[str, Any]:
    event_name = str(payload.get("hook_event_name") or payload.get("hookEventName") or "")
    if event_name != "PostToolUse":
        return {}
    tool_name = str(payload.get("tool_name") or payload.get("toolName") or "")
    raw_session = payload.get("session_id")
    session_id = raw_session if isinstance(raw_session, str) else None
    if tool_name.startswith("mcp__"):
        resp = payload.get("tool_response")
        if resp is None:
            resp = payload.get("toolResponse")
        notice = _evaluate_mcp_failure(
            tool_name,
            _codex_mcp_error(resp),
            session_id=session_id,
            providers=providers,
            cache_dir=cache_dir,
            timeout=timeout,
            fetcher=fetcher,
        )
    elif tool_name in {"", "Bash", "shell_command", "exec_command"}:
        command = _extract_claude_codex_command(payload)
        should_check, error_text, strict_upstream_only = _extract_codex_failure(payload)
        if not command or not should_check:
            return {}
        notice = evaluate_command_failure(
            command,
            error_text,
            cwd=payload.get("cwd") if isinstance(payload.get("cwd"), str) else None,
            session_id=session_id,
            strict_upstream_only=strict_upstream_only,
            providers=providers,
            cache_dir=cache_dir,
            timeout=timeout,
            fetcher=fetcher,
        )
    else:
        return {}
    if not notice:
        return {}
    return {
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "additionalContext": notice,
        }
    }


def _pending_dir_for_conversation(cache_dir: Path, conversation_id: str) -> Path:
    return cache_dir / "pending" / _short_hash(conversation_id)


def _sweep_expired_pending(cache_dir: Path, now: float) -> None:
    """Opportunistically delete expired guard pending files in an owned cache directory."""
    try:
        if not _is_owned_cache(cache_dir):
            return
    except OSError:
        return
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    directory = getattr(os, "O_DIRECTORY", 0)
    if os.scandir in os.supports_fd and nofollow and directory:
        flags = os.O_RDONLY | directory | nofollow
        remaining = 64
        try:
            root_fd = os.open(cache_dir, flags)
            try:
                pending_fd = os.open("pending", flags, dir_fd=root_fd)
                try:
                    with os.scandir(pending_fd) as convs:
                        for conv in convs:
                            if remaining <= 0:
                                return
                            remaining -= 1
                            if not _SCOPE_NAME.fullmatch(conv.name) or not conv.is_dir(
                                follow_symlinks=False
                            ):
                                continue
                            try:
                                conv_fd = os.open(conv.name, flags, dir_fd=pending_fd)
                                has_entries = False
                                try:
                                    with os.scandir(conv_fd) as items:
                                        for item in items:
                                            if remaining <= 0:
                                                has_entries = True
                                                break
                                            remaining -= 1
                                            info = item.stat(follow_symlinks=False)
                                            if (
                                                _PENDING_NAME.fullmatch(item.name)
                                                and item.name.endswith(".json")
                                                and stat.S_ISREG(info.st_mode)
                                                and now - info.st_mtime
                                                > DEFAULT_PENDING_TTL_SECONDS
                                            ):
                                                os.unlink(item.name, dir_fd=conv_fd)
                                            else:
                                                has_entries = True
                                finally:
                                    os.close(conv_fd)
                                if not has_entries:
                                    os.rmdir(conv.name, dir_fd=pending_fd)
                            except OSError:
                                pass
                finally:
                    os.close(pending_fd)
            finally:
                os.close(root_fd)
        except OSError:
            pass
        return

    pending_root = cache_dir / "pending"
    try:
        if not stat.S_ISDIR(pending_root.lstat().st_mode):
            return
    except OSError:
        return
    remaining = 64
    try:
        for conv_dir in pending_root.iterdir():
            if remaining <= 0:
                return
            remaining -= 1
            if not _SCOPE_NAME.fullmatch(conv_dir.name):
                continue
            try:
                if not stat.S_ISDIR(conv_dir.lstat().st_mode):
                    continue
            except OSError:
                continue
            has_entries = False
            for entry in conv_dir.iterdir():
                if remaining <= 0:
                    has_entries = True
                    break
                remaining -= 1
                try:
                    entry_info = entry.lstat()
                    if (
                        _PENDING_NAME.fullmatch(entry.name)
                        and entry.name.endswith(".json")
                        and stat.S_ISREG(entry_info.st_mode)
                        and now - entry_info.st_mtime > DEFAULT_PENDING_TTL_SECONDS
                    ):
                        entry.unlink(missing_ok=True)
                    else:
                        has_entries = True
                except OSError:
                    has_entries = True
            if not has_entries:
                try:
                    conv_dir.rmdir()
                except OSError:
                    pass
    except OSError:
        pass


def _read_antigravity_step_from_transcript(
    transcript_path: str, step_idx: int | None
) -> tuple[bool, str]:
    """Read at most 2 MiB from the end of Antigravity transcript.jsonl to inspect step_idx."""
    if not transcript_path or step_idx is None:
        return (False, "")
    path = Path(transcript_path)
    try:
        linfo = path.lstat()
        if not stat.S_ISREG(linfo.st_mode) or is_reparse_point(linfo):
            return (False, "")
        flags = (
            os.O_RDONLY
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        fd = os.open(path, flags)
    except OSError:
        return (False, "")
    try:
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                return (False, "")
            trimmed = info.st_size > _TRANSCRIPT_MAX_TAIL_BYTES
            if trimmed:
                handle.seek(info.st_size - _TRANSCRIPT_MAX_TAIL_BYTES)
            raw = handle.read(_TRANSCRIPT_MAX_TAIL_BYTES)
    except Exception:
        return (False, "")

    if trimmed:
        _, sep, tail = raw.partition(b"\n")
        raw = tail if sep else b""
    chunk = raw.decode("utf-8", errors="ignore")

    for line in reversed(chunk.splitlines()):
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except Exception:
            continue
        if not isinstance(record, dict):
            continue
        if record.get("step_index") != step_idx:
            continue
        content = record.get("content")
        if not isinstance(content, str):
            return (False, "")
        match = _AGY_EXIT_CODE_RE.search(content)
        if match:
            exit_code = int(match.group(1))
            return (exit_code != 0, content)
        debug_hook("antigravity transcript step had no exit code line")
        return (False, content)
    if chunk.strip():
        debug_hook("antigravity transcript step_index not found")
    return (False, "")


def _handle_antigravity_post_tool_use(
    payload: dict[str, Any],
    *,
    providers: Iterable[Provider] | None,
    cache_dir: Path,
) -> dict[str, Any]:
    tool_call = payload.get("toolCall")
    if not isinstance(tool_call, dict):
        return {}
    tool_name = tool_call.get("name")
    raw_error = payload.get("error")
    error = raw_error if isinstance(raw_error, str) else ""
    provider_list = tuple(providers) if providers is not None else load_providers()

    if tool_name == "run_command":
        args = tool_call.get("args")
        if not isinstance(args, dict):
            return {}
        command = args.get("CommandLine")
        if not isinstance(command, str) or not command.strip():
            return {}
        cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else None
        analysis = analyze_command(command, providers=provider_list, cwd=cwd)
    elif isinstance(tool_name, str) and tool_name.startswith("mcp_"):
        if not error.strip() or _MCP_VALIDATION_RE.search(error):
            return {}
        matches = _match_mcp_tool(tool_name, provider_list)
        if not matches:
            return {}
        analysis = CommandAnalysis(matches)
    else:
        return {}

    if not analysis.matches and not analysis.host_fallback:
        return {}

    conv_id = payload.get("conversationId")
    if not isinstance(conv_id, str) or not conv_id:
        return {}

    step_idx = payload.get("stepIdx")
    raw_transcript = payload.get("transcriptPath")
    transcript_path = raw_transcript if isinstance(raw_transcript, str) else ""

    if not ensure_cache_root(cache_dir):
        return {}
    pending_dir = ensure_private_dir(_pending_dir_for_conversation(cache_dir, conv_id))
    if pending_dir is None:
        return {}

    now = time.time()
    _sweep_expired_pending(cache_dir, now)

    # Classify `error` in-memory per matched provider so diagnostics survive an unreadable
    # transcript without ever persisting raw commands or inline secrets to disk.
    classified_error: dict[str, dict[str, Any]] = {}
    if error.strip():
        candidates = (
            provider_list if analysis.host_fallback else [m.provider for m in analysis.matches]
        )
        for provider in candidates:
            ev = classify_error_evidence(error[-65536:], provider)
            classified_error[provider.id] = {
                "kind": ev.kind,
                "matched_host": ev.matched_host,
                "strict_upstream": ev.strict_upstream,
                "foreign_host_only": ev.foreign_host_only,
            }

    valid_step_idx = step_idx if type(step_idx) is int and step_idx >= 0 else None
    step_part = str(valid_step_idx) if valid_step_idx is not None else "step"
    entry_file = pending_dir / f"{step_part}-{os.getpid()}-{int(now * 1000)}.json"
    _write_json_atomic(
        entry_file,
        {
            "step_idx": valid_step_idx,
            "matches": [
                {
                    "provider_id": m.provider.id,
                    "component_hints": list(m.component_hints),
                    "require_error_evidence": m.require_error_evidence,
                    "require_error_host": m.require_error_host,
                    "region": m.region,
                    "reject_foreign_error_host": m.reject_foreign_error_host,
                }
                for m in analysis.matches
            ],
            "is_ambiguous_chain": analysis.is_ambiguous_chain,
            "host_fallback": analysis.host_fallback,
            "has_error": bool(error.strip()),
            "classified_error": classified_error,
            "transcript_path": transcript_path,
            "queued_at": now,
        },
    )
    return {}


def _reconstruct_analysis(
    entry: dict[str, Any], providers_by_id: dict[str, Provider]
) -> CommandAnalysis:
    raw_matches = entry.get("matches", [])
    matches: list[CommandMatch] = []
    if isinstance(raw_matches, list):
        for item in raw_matches:
            if not isinstance(item, dict):
                continue
            pid = item.get("provider_id")
            if not isinstance(pid, str) or pid not in providers_by_id:
                continue
            hints_raw = item.get("component_hints", [])
            hints = (
                tuple(h for h in hints_raw if isinstance(h, str))
                if isinstance(hints_raw, list)
                else ()
            )
            region = item.get("region")
            matches.append(
                CommandMatch(
                    provider=providers_by_id[pid],
                    component_hints=hints,
                    require_error_evidence=bool(item.get("require_error_evidence", False)),
                    require_error_host=item.get("require_error_host") is True,
                    region=region if isinstance(region, str) else None,
                    reject_foreign_error_host=item.get("reject_foreign_error_host") is True,
                )
            )
    return CommandAnalysis(
        matches=tuple(matches),
        is_ambiguous_chain=bool(entry.get("is_ambiguous_chain", False)),
        host_fallback=entry.get("host_fallback") is True,
    )


def _handle_antigravity_pre_invocation(
    payload: dict[str, Any],
    *,
    providers: Iterable[Provider] | None,
    cache_dir: Path,
    timeout: float | None,
    fetcher: Fetcher | None,
) -> dict[str, Any]:
    conv_id = payload.get("conversationId")
    if not isinstance(conv_id, str) or not conv_id:
        return {}

    pending_dir = _pending_dir_for_conversation(cache_dir, conv_id)
    if not pending_dir.is_dir() or pending_dir.is_symlink():
        return {}

    entries: list[dict[str, Any]] = []
    now = time.time()
    try:
        candidates = sorted(pending_dir.glob("*.json"))
    except Exception:
        return {}
    if not candidates:
        return {}

    for candidate in candidates:
        claimed = candidate.with_suffix(f".claimed.{os.getpid()}")
        try:
            os.replace(candidate, claimed)
        except OSError:
            continue
        try:
            data = _read_json_file(claimed)
        finally:
            try:
                claimed.unlink(missing_ok=True)
            except OSError:
                pass
        if not data:
            continue
        try:
            queued_at = float(data.get("queued_at", 0.0))
        except (TypeError, ValueError):
            continue
        if now - queued_at > DEFAULT_PENDING_TTL_SECONDS:
            continue
        entries.append(data)

    if not entries:
        return {}

    provider_list = tuple(providers) if providers is not None else load_providers()
    providers_by_id = {p.id: p for p in provider_list}

    deadline_at = time.monotonic() + DEFAULT_TOTAL_DEADLINE_SECONDS
    notices: list[str] = []

    for entry in entries:
        remaining = deadline_at - time.monotonic()
        if remaining <= 0.1:
            break

        analysis = _reconstruct_analysis(entry, providers_by_id)
        if not analysis.matches and not analysis.host_fallback:
            continue

        has_error = bool(entry.get("has_error", False))
        raw_transcript = entry.get("transcript_path")
        transcript_path = raw_transcript if isinstance(raw_transcript, str) else ""
        step_idx = entry.get("step_idx") if isinstance(entry.get("step_idx"), int) else None

        tx_failed, tx_content = _read_antigravity_step_from_transcript(transcript_path, step_idx)
        if not has_error and not tx_failed:
            continue

        fallback_evidence: dict[str, ErrorEvidence] = {}
        raw_classified = entry.get("classified_error")
        if isinstance(raw_classified, dict):
            for pid, ev_raw in raw_classified.items():
                if not isinstance(pid, str) or not isinstance(ev_raw, dict):
                    continue
                kind = ev_raw.get("kind")
                if kind in ("upstream", "local", "unknown"):
                    host = ev_raw.get("matched_host")
                    fallback_evidence[pid] = ErrorEvidence(
                        kind=kind,
                        matched_host=host if isinstance(host, str) else None,
                        strict_upstream=bool(ev_raw.get("strict_upstream", False)),
                        foreign_host_only=ev_raw.get("foreign_host_only") is True,
                    )

        notice = _evaluate_analysis_failure(
            analysis,
            tx_content,
            fallback_evidence=fallback_evidence,
            session_id=conv_id,
            cache_dir=cache_dir,
            timeout=timeout,
            total_deadline=remaining,
            fetcher=fetcher,
            fallback_providers=provider_list,
        )
        if notice:
            notices.append(notice)

    if not notices:
        return {}

    return {
        "injectSteps": [
            {
                "systemMessage": {
                    "systemMessage": "\n\n---\n\n".join(notices),
                }
            }
        ]
    }


def handle_hook_payload(
    payload: dict[str, Any],
    *,
    client: str = "auto",
    providers: Iterable[Provider] | None = None,
    cache_dir: Path | None = None,
    timeout: float | None = None,
    fetcher: Fetcher | None = None,
) -> dict[str, Any]:
    """Process one hook JSON payload from Claude Code, Codex, or Antigravity."""
    if os.environ.get("AGENT_OUTAGE_GUARD_DISABLED") in {"1", "true", "TRUE", "yes"}:
        return {}
    if not isinstance(payload, dict):
        return {}

    cdir = cache_dir if cache_dir is not None else default_cache_dir()

    resolved_client = client
    if resolved_client == "auto":
        if "toolCall" in payload or payload.get("hookEventName") in {
            "PostToolUse",
            "PreInvocation",
        }:
            resolved_client = "antigravity"
        elif payload.get("hook_event_name") == "PostToolUseFailure":
            resolved_client = "claude"
        elif payload.get("hook_event_name") == "PostToolUse":
            resolved_client = "codex"
        else:
            return {}

    if resolved_client == "claude":
        return _handle_claude(
            payload,
            providers=providers,
            cache_dir=cdir,
            timeout=timeout,
            fetcher=fetcher,
        )
    if resolved_client == "codex":
        return _handle_codex(
            payload,
            providers=providers,
            cache_dir=cdir,
            timeout=timeout,
            fetcher=fetcher,
        )
    if resolved_client == "antigravity":
        event_name = str(payload.get("hookEventName", ""))
        if event_name == "PostToolUse":
            return _handle_antigravity_post_tool_use(
                payload,
                providers=providers,
                cache_dir=cdir,
            )
        if event_name == "PreInvocation":
            return _handle_antigravity_pre_invocation(
                payload,
                providers=providers,
                cache_dir=cdir,
                timeout=timeout,
                fetcher=fetcher,
            )
    return {}
