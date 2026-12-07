"""Paths and bounded cleanup for persisted guard state."""

from __future__ import annotations

import os
import re
import shutil
import stat
import sys
import time
from itertools import islice
from pathlib import Path

_OWNER_MARKER = ".owned-by-agent-outage-guard"
_SWEEP_MARKER = ".sweep"
_SWEEP_INTERVAL = 6 * 60 * 60
_COOLDOWN_RETENTION = 7 * 86400
_SWEEP_ENTRY_LIMIT = 64
_SCOPE_NAME = re.compile(r"[0-9a-f]{16}")
_SEEN_NAME = re.compile(r"[0-9a-f]{16}\.seen")
_STATUS_NAME = re.compile(r"status-[A-Za-z0-9_.-]+-[0-9a-f]{12}\.json|\.status-[\w-]+\.tmp")
_PENDING_NAME = re.compile(r"(?:step|\d+)-\d+-\d+\.(?:json|claimed\.\d+)|\.guard-[\w-]+\.tmp")


class CachePurgeError(ValueError):
    """The requested path could not safely be purged."""


def default_cache_dir(*, use_override: bool = True) -> Path:
    env_dir = os.environ.get("AGENT_OUTAGE_GUARD_CACHE_DIR") if use_override else None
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


def is_reparse_point(info: os.stat_result) -> bool:
    return bool(
        getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    )


def _safe_entry(info: os.stat_result, kind: int) -> bool:
    if stat.S_IFMT(info.st_mode) != kind:
        return False
    if is_reparse_point(info):
        return False
    return not hasattr(os, "getuid") or (info.st_uid == os.getuid() and not info.st_mode & 0o022)


def ensure_cache_root(path: Path) -> bool:
    """Mark a cache root only when the guard creates the directory itself."""
    try:
        try:
            path.mkdir(mode=0o700, parents=True)
        except FileExistsError:
            return _safe_entry(path.lstat(), stat.S_IFDIR)
        with (path / _OWNER_MARKER).open("xb"):
            pass
        return True
    except (OSError, ValueError):
        return False


def _is_owned_cache(path: Path) -> bool:
    if not _safe_entry(path.lstat(), stat.S_IFDIR):
        return False
    resolved = path.resolve()
    if resolved == Path(resolved.anchor) or resolved == Path.home().resolve():
        return False
    if path.absolute() == default_cache_dir(use_override=False).absolute():
        return True
    try:
        marker = (path / _OWNER_MARKER).lstat()
        return _safe_entry(marker, stat.S_IFREG) and marker.st_size == 0
    except FileNotFoundError:
        return False


def _only_cache_entries(path: Path) -> bool:
    for entry in path.iterdir():
        info = entry.lstat()
        if entry.name == _OWNER_MARKER or _STATUS_NAME.fullmatch(entry.name):
            if not _safe_entry(info, stat.S_IFREG):
                return False
        elif entry.name in {"seen", "pending"} and _safe_entry(info, stat.S_IFDIR):
            names = _SEEN_NAME if entry.name == "seen" else _PENDING_NAME
            for scope in entry.iterdir():
                if entry.name == "seen" and scope.name == _SWEEP_MARKER:
                    if not _safe_entry(scope.lstat(), stat.S_IFREG):
                        return False
                    continue
                if not _SCOPE_NAME.fullmatch(scope.name) or not _safe_entry(
                    scope.lstat(), stat.S_IFDIR
                ):
                    return False
                if any(
                    not names.fullmatch(item.name) or not _safe_entry(item.lstat(), stat.S_IFREG)
                    for item in scope.iterdir()
                ):
                    return False
        else:
            return False
    return True


def purge_cache(path: Path, *, dry_run: bool) -> bool:
    """Remove a verified guard cache, including its cooldown and pending state."""
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    try:
        if not _is_owned_cache(path) or not _only_cache_entries(path):
            raise CachePurgeError(f"Refusing to purge an unrecognized cache directory: {path}")
        if not dry_run:
            if os.name != "nt" and not shutil.rmtree.avoids_symlink_attacks:
                raise CachePurgeError("Safe directory removal is unavailable on this platform")
            shutil.rmtree(path)
    except OSError as exc:
        raise CachePurgeError(f"Could not purge cache directory: {path}") from exc
    return True


def _remove_expired_markers(seen_fd: int, cutoff: float, flags: int) -> None:
    remaining = _SWEEP_ENTRY_LIMIT
    with os.scandir(seen_fd) as sessions:
        for session in islice(sessions, _SWEEP_ENTRY_LIMIT):
            remaining -= 1
            if _SCOPE_NAME.fullmatch(session.name) and session.is_dir(follow_symlinks=False):
                try:
                    session_fd = os.open(session.name, flags, dir_fd=seen_fd)
                    try:
                        with os.scandir(session_fd) as markers:
                            for mark in islice(markers, remaining):
                                remaining -= 1
                                info = mark.stat(follow_symlinks=False)
                                if (
                                    _SEEN_NAME.fullmatch(mark.name)
                                    and _safe_entry(info, stat.S_IFREG)
                                    and info.st_mtime < cutoff
                                ):
                                    os.unlink(mark.name, dir_fd=session_fd)
                    finally:
                        os.close(session_fd)
                    os.rmdir(session.name, dir_fd=seen_fd)
                except OSError:
                    pass
            if remaining == 0:
                return


def sweep_cooldowns(path: Path, *, now: float | None = None) -> None:
    """Make one bounded, nonblocking pass over expired cooldown markers."""
    if os.scandir not in os.supports_fd or os.utime not in os.supports_fd:
        return
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    directory = getattr(os, "O_DIRECTORY", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    if not (nofollow and directory and nonblock):
        return
    try:
        import fcntl

        if not _is_owned_cache(path):
            return
        flags = os.O_RDONLY | directory | nofollow
        root_fd = os.open(path, flags)
        try:
            seen_fd = os.open("seen", flags, dir_fd=root_fd)
            try:
                clock_fd = os.open(
                    _SWEEP_MARKER,
                    os.O_RDWR | os.O_CREAT | nofollow | nonblock,
                    0o600,
                    dir_fd=seen_fd,
                )
                try:
                    fcntl.flock(clock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    info = os.fstat(clock_fd)
                    if not _safe_entry(info, stat.S_IFREG):
                        return
                    stamp = time.time() if now is None else now
                    if info.st_size and stamp - info.st_mtime < _SWEEP_INTERVAL:
                        return
                    os.write(clock_fd, b"1")
                    os.utime(clock_fd, (stamp, stamp))
                    _remove_expired_markers(seen_fd, stamp - _COOLDOWN_RETENTION, flags)
                finally:
                    os.close(clock_fd)
            finally:
                os.close(seen_fd)
        finally:
            os.close(root_fd)
    except (ImportError, NotImplementedError, OSError, RuntimeError, ValueError):
        pass
