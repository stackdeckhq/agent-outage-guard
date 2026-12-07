"""Multi-format status feed fetching, private caching, exact filtering, and safe notices."""

from __future__ import annotations

import hashlib
import json
import os
import re
import ssl
import stat
import sys
import tempfile
import threading
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from http.client import HTTPMessage
from pathlib import Path
from typing import IO, Any, Callable, Literal
from urllib.parse import urlparse

from agent_outage_guard import __version__
from agent_outage_guard.feeds import ADAPTERS, FEEDS_WITH_COMPONENT_INVENTORY, scope_cloud_feed
from agent_outage_guard.providers import (
    CommandMatch,
    Provider,
    find_provider_host,
    is_valid_https_url,
    only_foreign_error_hosts,
)
from agent_outage_guard.storage import default_cache_dir as default_cache_dir
from agent_outage_guard.storage import ensure_cache_root, is_reparse_point

DEFAULT_HEALTHY_TTL_SECONDS = 45.0
DEFAULT_OUTAGE_TTL_SECONDS = 180.0
DEFAULT_ERROR_TTL_SECONDS = 30.0
DEFAULT_TIMEOUT_SECONDS = 2.0
DEFAULT_TOTAL_DEADLINE_SECONDS = 3.0
USER_AGENT = (
    f"agent-outage-guard/{__version__} (+https://github.com/stackdeckhq/agent-outage-guard)"
)

_ACTIVE_IMPACTS = {"minor", "major", "critical"}
_MAJOR_IMPACTS = {"major", "critical"}
_CLOSED_INCIDENT_STATUSES = {"resolved", "postmortem", "completed"}
_DEGRADED_COMPONENT_STATUSES = {"degraded_performance", "partial_outage", "major_outage"}
_COMPONENT_STATUS_TO_IMPACT = {
    "degraded_performance": "minor",
    "partial_outage": "major",
    "major_outage": "critical",
}
_INCIDENT_IO_IMPACT_MAP = {
    "operational": "none",
    "none": "none",
    "degraded_performance": "minor",
    "degraded": "minor",
    "minor": "minor",
    "partial_outage": "major",
    "major": "major",
    "full_outage": "critical",
    "major_outage": "critical",
    "critical": "critical",
}
_STRIPE_STATUS_IMPACT_MAP = {
    "up": "none",
    "operational": "none",
    "degraded": "minor",
    "issues": "minor",
    "minor": "minor",
    "down": "major",
    "outage": "major",
    "major": "major",
    "critical": "critical",
}

_LOOPBACK_RE = re.compile(
    r"(?:\b127\.0\.0\.1\b|\blocalhost\b|\b0\.0\.0\.0\b|\[::1\]|(?<!\w)::1(?!\w))", re.IGNORECASE
)

# Explicit upstream 5xx / remote transport failures (excludes local DNS/offline errors like ENOTFOUND/ECONNREFUSED).
_UPSTREAM_ERROR_RE = re.compile(
    r"(?:"
    r"\bHTTP(?:/[\d.]+)?\s+50[0234]\b|"
    r"\bstatus(?:\s+code)?[:\s]+50[0234]\b|"
    r"\b50[0234]\s+(?:Internal Server Error|Bad Gateway|Service Unavailable|Gateway Time-?out)\b|"
    r"\bE50[0234]\b|"
    r"\b(?:ETIMEDOUT|ECONNRESET|EPIPE)\b|"
    r"\b(?:Connection timed out|Connection reset by peer|TLS handshake timeout|"
    r"Operation timed out|remote end hung up unexpectedly|early EOF|"
    r"kex_exchange_identification|Connection closed by remote host|"
    r"The requested URL returned error:\s*5\d\d|"
    r"Service Unavailable|Bad Gateway|Gateway Timeout|Internal Server Error)\b"
    r")",
    re.IGNORECASE,
)

# Error lines that look like real stderr/failure lines (used in Codex string mode to avoid matching PR titles).
_STRICT_FAILURE_LINE_RE = re.compile(
    r"^(?:"
    r"(?:fatal|error|err!|npm error|ERR_PNPM|curl:|ssh:|gh:|wrangler:|Error:|✘|✖|Command exited with code [1-9]|Exit code[:\s]+[1-9])|"
    r"(?:HTTP(?:/[\d.]+)?\s+50[0234]\b)|"
    r"(?:Get|Post|Put|Delete|Patch|Head)\s+\"https?://|"
    r"(?:The requested URL returned error:\s*5\d\d)|"
    r"(?:kex_exchange_identification:|ssh:\s*connect to host\b)"
    r")",
    re.IGNORECASE,
)

_TABULAR_LIST_ROW_RE = re.compile(r"^(?:#?\d+\s+|\d+\t)")

_LOCAL_ERROR_RE = re.compile(
    r"(?:"
    r"Permission denied \(publickey\)|"
    r"\bCONFLICT\s*\(|"
    r"\bTS\d{4}:|"
    r"\bFAIL\s+\S+\.(?:test|spec)\.|"
    r"\b(?:non-fast-forward|merge conflict|not a git repository|"
    r"Authentication failed|Invalid username or token|"
    r"command not found|No such file or directory|SyntaxError|TypeError|ReferenceError|"
    r"error TS\d+|"
    r"pre-push hook (?:exited|declined)|fetch first|protected branch hook declined|"
    r"GH006|GH013|has no upstream branch|"
    r"binding has been specified twice|invalid configuration|validation error|"
    r"ERR_PNPM_(?:OUTDATED_LOCKFILE|PEER_DEP_ISSUES|NO_MATCHING_VERSION)|"
    r"ERESOLVE|EUSAGE|ETARGET|No matching version found|"
    r"HTTP(?:/[\d.]+)?\s+40[134]\b|HTTP(?:/[\d.]+)?\s+422\b|"
    r"E401|E403|E404|ENOENT|EACCES)\b"
    r")",
    re.IGNORECASE,
)

_ALLOWED_AGENT_STATUSES = frozenset(
    {"investigating", "identified", "monitoring", "degraded", "outage", "down", "issues"}
)
_ISO_TIMESTAMP_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)
_URL_USERINFO_RE = re.compile(r"([a-z][a-z0-9+.-]*://)[^/\s?#<>\"']+@", re.IGNORECASE)
_BARE_USERINFO_RE = re.compile(
    r"(?<![\w./-])[^/\s\"'<>:@]+:[^@\s\"'/<>]+@(?=[a-z0-9\[])", re.IGNORECASE
)

Fetcher = Callable[[str, float], object]


class CABundleError(ValueError):
    """The configured certificate bundle cannot establish trust."""


def redact_url_userinfo(message: str) -> str:
    """Strip credentials from displayed URLs and bare proxy authorities."""
    return _BARE_USERINFO_RE.sub("", _URL_USERINFO_RE.sub(r"\1", message))


def debug_hook(message: str) -> None:
    """Write guard diagnostics without exposing command, error, or proxy credentials."""
    if os.environ.get("AGENT_OUTAGE_GUARD_DEBUG") == "1":
        try:
            print(f"[agent-outage-guard debug] {redact_url_userinfo(message)}", file=sys.stderr)
        except (OSError, ValueError):
            pass


@dataclass(frozen=True)
class IncidentSummary:
    """Sanitized active incident extracted from a provider status feed."""

    id: str
    name: str
    status: str
    impact: str
    updated_at: str
    components: tuple[str, ...]


@dataclass(frozen=True)
class OutageReport:
    """Actionable outage finding for one provider."""

    provider: Provider
    impact: str
    incidents: tuple[IncidentSummary, ...]
    degraded_components: tuple[str, ...]
    checked_at: str


@dataclass(frozen=True)
class MaintenanceWindow:
    id: str
    ends_at: str


@dataclass(frozen=True)
class MaintenanceReport:
    provider: Provider
    components: tuple[str, ...]
    windows: tuple[MaintenanceWindow, ...]
    checked_at: str


@dataclass(frozen=True)
class ProviderCheckResult:
    """Outcome of checking one provider feed."""

    provider: Provider
    state: Literal["outage", "maintenance", "healthy", "unavailable"]
    report: OutageReport | None = None
    maintenance: MaintenanceReport | None = None
    allow_lag_advisory: bool = True


@dataclass(frozen=True)
class ErrorEvidence:
    """Classification of command failure output."""

    kind: Literal["upstream", "local", "unknown"]
    matched_host: str | None = None
    strict_upstream: bool = False
    foreign_host_only: bool = False


def sanitize_text(value: object, max_len: int = 140) -> str:
    """Strip control characters/newlines and cap length."""
    if not isinstance(value, str):
        return ""
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", value)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3].rstrip() + "..."
    return cleaned


def classify_error_evidence(error_text: str, provider: Provider) -> ErrorEvidence:
    """Inspect command output line-by-line for upstream vs local errors (ignoring loopback)."""
    if not error_text or not error_text.strip():
        return ErrorEvidence(kind="unknown")

    foreign_only = provider.id == "github" and only_foreign_error_hosts(error_text, provider.hosts)
    lines = error_text.splitlines()
    upstream_line_indices: list[int] = []
    strict_upstream_indices: list[int] = []

    for idx, line in enumerate(lines):
        if _LOOPBACK_RE.search(line):
            continue
        stripped = line.strip()
        if _UPSTREAM_ERROR_RE.search(line):
            upstream_line_indices.append(idx)
            if not _TABULAR_LIST_ROW_RE.match(stripped) and _STRICT_FAILURE_LINE_RE.search(
                stripped
            ):
                strict_upstream_indices.append(idx)

    if upstream_line_indices:
        # Require provider host to appear on the same line or within +/-2 lines of the error.
        matched_host: str | None = None
        for idx in upstream_line_indices:
            window = "\n".join(lines[max(0, idx - 2) : min(len(lines), idx + 3)])
            if _LOOPBACK_RE.search(lines[idx]):
                continue
            host = find_provider_host(window, provider.hosts)
            if host is not None:
                matched_host = host
                break
        return ErrorEvidence(
            kind="upstream",
            matched_host=matched_host,
            strict_upstream=bool(strict_upstream_indices),
            foreign_host_only=foreign_only,
        )

    if _LOCAL_ERROR_RE.search(error_text):
        return ErrorEvidence(kind="local")

    return ErrorEvidence(kind="unknown", foreign_host_only=foreign_only)


def ensure_private_dir(path: Path) -> Path | None:
    """Ensure a user-private 0700 directory exists (refuses symlinks and foreign owners)."""
    try:
        # Validate and create each missing path component with 0700 permissions.
        missing: list[Path] = []
        cursor = path
        while not cursor.exists() and not cursor.is_symlink():
            missing.append(cursor)
            if cursor.parent == cursor:
                break
            cursor = cursor.parent

        for ancestor in reversed(missing):
            ancestor.mkdir(mode=0o700, exist_ok=True)
            if os.name == "posix":
                try:
                    os.chmod(ancestor, 0o700)
                except OSError:
                    pass

        if path.is_symlink() or not path.is_dir():
            return None
        if os.name == "nt" and is_reparse_point(path.lstat()):
            return None
        if hasattr(os, "getuid"):
            st = os.lstat(path)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
                return None
            if st.st_mode & 0o077:
                try:
                    os.chmod(path, 0o700)
                except OSError:
                    pass
        return path
    except Exception:
        return None


def _is_trusted_existing_dir(path: Path) -> bool:
    """Validate an existing cache directory before reading any files from it."""
    try:
        if path.is_symlink() or not path.is_dir():
            return False
        if os.name == "nt" and is_reparse_point(path.lstat()):
            return False
        if hasattr(os, "getuid"):
            st = os.lstat(path)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
                return False
            if st.st_mode & 0o022:
                # Refuse group/world-writable directories.
                return False
        return True
    except Exception:
        return False


def default_healthy_ttl() -> float:
    raw = os.environ.get("AGENT_OUTAGE_GUARD_CACHE_TTL")
    if raw:
        try:
            return max(0.0, float(raw))
        except ValueError:
            pass
    return DEFAULT_HEALTHY_TTL_SECONDS


def default_timeout() -> float:
    raw = os.environ.get("AGENT_OUTAGE_GUARD_TIMEOUT")
    if raw:
        try:
            return max(0.2, float(raw))
        except ValueError:
            pass
    return DEFAULT_TIMEOUT_SECONDS


def _is_allowed_redirect(orig_url: str, new_url: str) -> bool:
    """Allow HTTPS redirects only to the exact same host or its www. counterpart."""
    if not is_valid_https_url(new_url):
        return False
    orig_host = (urlparse(orig_url).hostname or "").lower().rstrip(".")
    new_host = (urlparse(new_url).hostname or "").lower().rstrip(".")
    if not orig_host or not new_host:
        return False
    if (
        _LOOPBACK_RE.search(new_host)
        or new_host.endswith(".local")
        or new_host.endswith(".internal")
    ):
        return False
    return orig_host == new_host or orig_host == f"www.{new_host}" or new_host == f"www.{orig_host}"


def _custom_ca_setting() -> tuple[str, str] | None:
    for variable in ("AGENT_OUTAGE_GUARD_CA_BUNDLE", "SSL_CERT_FILE"):
        if value := os.environ.get(variable):
            return variable, value
    return None


@lru_cache(maxsize=4)
def _load_ca_bundle(path: Path, fingerprint: tuple[int, int, int, int]) -> ssl.SSLContext:
    # A changed file gets a new context, even if its path stays the same.
    return ssl.create_default_context(cafile=str(path))


def _custom_ca_context(variable: str, value: str) -> ssl.SSLContext:
    try:
        path = Path(value).expanduser().absolute()
        info = path.stat()
    except (OSError, RuntimeError, ValueError):
        raise CABundleError(f"{variable} does not point to a readable CA bundle") from None
    if not stat.S_ISREG(info.st_mode) or info.st_size > 16 * 1024 * 1024:
        raise CABundleError(f"{variable} must point to a regular CA bundle file of at most 16 MiB")
    try:
        fingerprint = (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size)
        return _load_ca_bundle(path, fingerprint)
    except (OSError, ValueError):
        raise CABundleError(f"{variable} could not be loaded as a valid CA bundle") from None


def validate_ca_bundle() -> str | None:
    """Validate a custom trust bundle and return the setting that selected it."""
    setting = _custom_ca_setting()
    if setting:
        _custom_ca_context(*setting)
        return setting[0]
    return None


def _fetch_feed_bytes(url: str, timeout: float, accept: str) -> bytes:
    """Fetch a bounded feed strictly over HTTPS."""
    if not is_valid_https_url(url):
        raise ValueError(f"Refusing non-HTTPS status URL: {redact_url_userinfo(url)}")

    import urllib.request

    class _SafeHttpsRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(
            self,
            req: urllib.request.Request,
            fp: IO[bytes],
            code: int,
            msg: str,
            headers: HTTPMessage,
            newurl: str,
        ) -> urllib.request.Request | None:
            if not _is_allowed_redirect(url, newurl):
                raise ValueError(
                    f"Refusing redirect outside trusted origin: {redact_url_userinfo(newurl)}"
                )
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    setting = _custom_ca_setting()
    context = _custom_ca_context(*setting) if setting else ssl.create_default_context()
    opener = urllib.request.build_opener(
        _SafeHttpsRedirectHandler, urllib.request.HTTPSHandler(context=context)
    )
    req = urllib.request.Request(
        url,
        headers={
            "Accept": accept,
            "User-Agent": USER_AGENT,
        },
    )
    with opener.open(req, timeout=timeout) as response:
        final_url = response.geturl()
        if not _is_allowed_redirect(url, final_url):
            raise ValueError(
                f"Refusing final URL outside trusted origin: {redact_url_userinfo(final_url)}"
            )
        raw: object = response.read(1_000_001)
    if not isinstance(raw, bytes):
        raise ValueError("Expected a binary status feed response")
    if len(raw) > 1_000_000:
        raise ValueError("Status feed exceeds the size limit")
    return raw


def fetch_json(
    url: str, timeout: float = DEFAULT_TIMEOUT_SECONDS
) -> dict[str, object] | list[object]:
    # json.loads detects the UTF-16 encoding used by the AWS public feed.
    data = json.loads(_fetch_feed_bytes(url, timeout, "application/json"))
    if not isinstance(data, (dict, list)):
        raise ValueError("Expected JSON object or array from status feed")
    return data


def fetch_provider_feed(provider: Provider, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> object:
    if provider.format == "azure_rss":
        return _fetch_feed_bytes(provider.summary_url, timeout, "application/rss+xml").decode(
            "utf-8-sig"
        )
    return fetch_json(provider.summary_url, timeout)


def _cache_key(provider: Provider) -> str:
    safe_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", provider.id)
    url_hash = hashlib.sha256(provider.summary_url.encode("utf-8")).hexdigest()[:12]
    return f"status-{safe_id}-{url_hash}.json"


def _read_cache(cache_file: Path, now: float) -> tuple[bool, object]:
    """Return (hit, payload_or_None). Validates parent directory ownership first."""
    if not _is_trusted_existing_dir(cache_file.parent):
        return (False, None)
    if not cache_file.is_file() or cache_file.is_symlink():
        return (False, None)
    try:
        envelope = json.loads(cache_file.read_text(encoding="utf-8"))
        expires_at = float(envelope.get("expires_at", 0.0))
        if now > expires_at:
            return (False, None)
        if envelope.get("error") is True:
            return (True, None)
        payload = envelope.get("payload")
        if isinstance(payload, (dict, list, str)):
            return (True, payload)
    except Exception:
        return (False, None)
    return (False, None)


def _write_cache(cache_file: Path, envelope: dict[str, Any]) -> None:
    tmp_path: str | None = None
    try:
        if not ensure_cache_root(cache_file.parent):
            return
        safe_dir = ensure_private_dir(cache_file.parent)
        if safe_dir is None:
            return
        fd, tmp_path = tempfile.mkstemp(prefix=".status-", suffix=".tmp", dir=str(safe_dir))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(envelope, handle)
            os.replace(tmp_path, cache_file)
            tmp_path = None
        finally:
            if tmp_path is not None:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
    except Exception:
        pass


def _is_ignored_component(provider: Provider, name: str) -> bool:
    for pattern in provider.compiled_ignore_patterns:
        if pattern.search(name):
            return True
    return False


def _matches_exact_hints(name: str, hints: Sequence[str]) -> bool:
    if not hints:
        return True
    lower = name.lower()
    return any(lower == hint.lower() for hint in hints)


def _matches_incident_title_word(title: str, hints: Sequence[str]) -> bool:
    if not hints:
        return True
    for hint in hints:
        if re.search(rf"\b{re.escape(hint)}\b", title, re.IGNORECASE):
            return True
    return False


def _rank_impact(impact: str) -> int:
    return {"none": 0, "maintenance": 0, "minor": 1, "major": 2, "critical": 3}.get(impact, 0)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _evaluate_incident_io(
    provider: Provider,
    summary: dict[str, Any],
    hints: tuple[str, ...],
    checked_at: str,
) -> OutageReport | None:
    raw_incidents = summary.get("ongoing_incidents", [])
    if not isinstance(raw_incidents, list) or not raw_incidents:
        return None

    matched_incidents: list[IncidentSummary] = []
    degraded_components: list[str] = []

    for raw in raw_incidents:
        if not isinstance(raw, dict):
            continue
        status = sanitize_text(raw.get("status", "investigating"), max_len=32).lower()
        if status in _CLOSED_INCIDENT_STATUSES:
            continue

        raw_impact = sanitize_text(raw.get("current_worst_impact", ""), max_len=32).lower()
        impact = _INCIDENT_IO_IMPACT_MAP.get(raw_impact, "minor") if raw_impact else "minor"
        if impact not in _ACTIVE_IMPACTS:
            continue

        name = sanitize_text(raw.get("name", "Active incident"), max_len=140) or "Active incident"
        inc_id = sanitize_text(raw.get("id", ""), max_len=64) or name
        updated_at = sanitize_text(raw.get("updated_at", ""), max_len=40)

        raw_comps = raw.get("affected_components", [])
        had_listed_components = isinstance(raw_comps, list) and len(raw_comps) > 0
        comp_names: list[str] = []
        if isinstance(raw_comps, list):
            for comp in raw_comps:
                if not isinstance(comp, dict):
                    continue
                cname = sanitize_text(comp.get("name", ""), max_len=80)
                if cname and not _is_ignored_component(provider, cname):
                    comp_names.append(cname)

        if comp_names:
            relevant = any(_matches_exact_hints(c, hints) for c in comp_names)
        elif had_listed_components:
            relevant = False
        else:
            relevant = impact in _MAJOR_IMPACTS or _matches_incident_title_word(name, hints)

        if relevant:
            matched_incidents.append(
                IncidentSummary(
                    id=inc_id,
                    name=name,
                    status=status or "investigating",
                    impact=impact,
                    updated_at=updated_at,
                    components=tuple(comp_names),
                )
            )
            degraded_components.extend(comp_names)

    if not matched_incidents:
        return None

    impact = "minor"
    for inc in matched_incidents:
        if _rank_impact(inc.impact) > _rank_impact(impact):
            impact = inc.impact

    return OutageReport(
        provider=provider,
        impact=impact,
        incidents=tuple(matched_incidents),
        degraded_components=tuple(dict.fromkeys(degraded_components)),
        checked_at=checked_at,
    )


def _evaluate_stripe(
    provider: Provider,
    summary: dict[str, Any],
    hints: tuple[str, ...],
    checked_at: str,
) -> OutageReport | None:
    statuses = summary.get("statuses")
    largestatus = sanitize_text(summary.get("largestatus", "up"), max_len=32).lower()
    message = sanitize_text(summary.get("message", ""), max_len=140)
    updated_at = sanitize_text(summary.get("time", ""), max_len=48)

    degraded: list[str] = []
    highest_impact = "none"

    if isinstance(statuses, dict) and statuses:
        for key, raw_val in statuses.items():
            if not isinstance(key, str):
                continue
            cname = sanitize_text(key, max_len=64)
            if not cname or _is_ignored_component(provider, cname):
                continue
            if not _matches_exact_hints(cname, hints):
                continue
            val = sanitize_text(raw_val, max_len=32).lower()
            comp_impact = _STRIPE_STATUS_IMPACT_MAP.get(
                val, "minor" if val and val != "up" else "none"
            )
            if comp_impact in _ACTIVE_IMPACTS:
                degraded.append(cname)
                if _rank_impact(comp_impact) > _rank_impact(highest_impact):
                    highest_impact = comp_impact
    elif largestatus and largestatus != "up":
        highest_impact = _STRIPE_STATUS_IMPACT_MAP.get(largestatus, "minor")

    if not degraded and highest_impact not in _ACTIVE_IMPACTS:
        return None

    title = message or f"{provider.name} service disruption"
    incident = IncidentSummary(
        id=f"stripe:{largestatus}:{','.join(sorted(degraded))}",
        name=title,
        status=largestatus or "degraded",
        impact=highest_impact if highest_impact in _ACTIVE_IMPACTS else "minor",
        updated_at=updated_at,
        components=tuple(degraded),
    )
    return OutageReport(
        provider=provider,
        impact=incident.impact,
        incidents=(incident,),
        degraded_components=tuple(degraded),
        checked_at=checked_at,
    )


def evaluate_summary(
    provider: Provider,
    summary: object,
    component_hints: Sequence[str] = (),
    *,
    ignore_hints: bool = False,
    checked_at: str | None = None,
) -> OutageReport | None:
    """Evaluate a provider status payload with the requested component scope."""
    adapter = ADAPTERS.get(provider.format)
    if adapter:
        summary = adapter(summary)
    if not isinstance(summary, dict):
        return None
    hints: tuple[str, ...] = (
        ()
        if ignore_hints
        else (tuple(component_hints) if component_hints else provider.default_components)
    )
    ts = checked_at or _utc_now_iso()

    if provider.format == "incident_io":
        return _evaluate_incident_io(provider, summary, hints, ts)
    if provider.format == "stripe":
        return _evaluate_stripe(provider, summary, hints, ts)

    matched_incidents: list[IncidentSummary] = []
    raw_incidents = summary.get("incidents", [])
    if isinstance(raw_incidents, list):
        for raw in raw_incidents:
            if not isinstance(raw, dict):
                continue
            status = sanitize_text(raw.get("status", ""), max_len=32).lower()
            impact = sanitize_text(raw.get("impact", "none"), max_len=32).lower()
            if status in _CLOSED_INCIDENT_STATUSES or impact not in _ACTIVE_IMPACTS:
                continue

            name = (
                sanitize_text(raw.get("name", "Active incident"), max_len=140) or "Active incident"
            )
            inc_id = sanitize_text(raw.get("id", ""), max_len=64) or name
            updated_at = sanitize_text(raw.get("updated_at", ""), max_len=40)

            raw_comps = raw.get("components", [])
            had_listed_components = isinstance(raw_comps, list) and len(raw_comps) > 0
            comp_names: list[str] = []
            if isinstance(raw_comps, list):
                for comp in raw_comps:
                    if not isinstance(comp, dict) or comp.get("group") is True:
                        continue
                    cname = sanitize_text(comp.get("name", ""), max_len=80)
                    if cname and not _is_ignored_component(provider, cname):
                        comp_names.append(cname)

            if comp_names:
                relevant = any(_matches_exact_hints(c, hints) for c in comp_names)
            elif had_listed_components:
                relevant = False
            else:
                relevant = impact in _MAJOR_IMPACTS or _matches_incident_title_word(name, hints)

            if relevant:
                matched_incidents.append(
                    IncidentSummary(
                        id=inc_id,
                        name=name,
                        status=status or "investigating",
                        impact=impact,
                        updated_at=updated_at,
                        components=tuple(comp_names),
                    )
                )

    degraded_components: list[str] = []
    highest_component_impact = "none"
    raw_components = summary.get("components", [])
    if isinstance(raw_components, list):
        for comp in raw_components:
            if not isinstance(comp, dict) or comp.get("group") is True:
                continue
            cname = sanitize_text(comp.get("name", ""), max_len=80)
            cstatus = sanitize_text(comp.get("status", ""), max_len=32).lower()
            if not cname or cstatus not in _DEGRADED_COMPONENT_STATUSES:
                continue
            if _is_ignored_component(provider, cname):
                continue
            if _matches_exact_hints(cname, hints):
                degraded_components.append(cname)
                comp_impact = _COMPONENT_STATUS_TO_IMPACT.get(cstatus, "minor")
                if _rank_impact(comp_impact) > _rank_impact(highest_component_impact):
                    highest_component_impact = comp_impact

    if not matched_incidents and not degraded_components:
        return None

    impact = highest_component_impact
    for inc in matched_incidents:
        if _rank_impact(inc.impact) > _rank_impact(impact):
            impact = inc.impact
    if impact not in _ACTIVE_IMPACTS:
        impact = "minor"

    return OutageReport(
        provider=provider,
        impact=impact,
        incidents=tuple(matched_incidents),
        degraded_components=tuple(dict.fromkeys(degraded_components)),
        checked_at=ts,
    )


def _summary_has_any_active_incident(provider: Provider, summary: object) -> bool:
    if provider.format in ADAPTERS:
        return evaluate_summary(provider, summary, ignore_hints=True) is not None
    if not isinstance(summary, dict):
        return False
    if provider.format == "incident_io":
        ongoing = summary.get("ongoing_incidents")
        return isinstance(ongoing, list) and len(ongoing) > 0
    if provider.format == "stripe":
        largestatus = str(summary.get("largestatus", "up")).lower()
        if largestatus != "up":
            return True
        statuses = summary.get("statuses")
        return isinstance(statuses, dict) and any(str(v).lower() != "up" for v in statuses.values())

    status_block = summary.get("status")
    if isinstance(status_block, dict):
        indicator = str(status_block.get("indicator", "none")).lower()
        if indicator in _ACTIVE_IMPACTS:
            return True
    incidents = summary.get("incidents")
    return isinstance(incidents, list) and len(incidents) > 0


def _maintenance_components(
    provider: Provider, components: object, hints: Sequence[str], *, active_only: bool = False
) -> list[str]:
    names = []
    for component in components if isinstance(components, list) else []:
        if not isinstance(component, dict) or component.get("group") is True:
            continue
        if active_only and component.get("status") != "under_maintenance":
            continue
        name = sanitize_text(component.get("name"), max_len=80)
        if name and not _is_ignored_component(provider, name) and _matches_exact_hints(name, hints):
            names.append(name)
    return names


def evaluate_maintenance(
    provider: Provider,
    summary: object,
    component_hints: Sequence[str] = (),
    *,
    ignore_hints: bool = False,
) -> MaintenanceReport | None:
    """Return active maintenance in the requested component scope."""
    if provider.format not in {
        "statuspage_v2",
        "incident_io",
        "status_io",
        "instatus",
        "better_stack",
    }:
        return None
    adapter = ADAPTERS.get(provider.format)
    if adapter:
        summary = adapter(summary)
    if not isinstance(summary, dict):
        return None
    hints = () if ignore_hints else (tuple(component_hints) or provider.default_components)
    components = _maintenance_components(
        provider, summary.get("components"), hints, active_only=True
    )
    incident_io = provider.format == "incident_io"
    key = "in_progress_maintenances" if incident_io else "scheduled_maintenances"
    windows = []
    raw_windows = summary.get(key)
    for raw in raw_windows if isinstance(raw_windows, list) else []:
        if not isinstance(raw, dict):
            continue
        if not incident_io and raw.get("status") not in ("in_progress", "verifying"):
            continue
        raw_components = raw.get("affected_components" if incident_io else "components")
        matched = _maintenance_components(provider, raw_components, hints)
        if not matched and (hints or raw_components):
            continue
        identifier = sanitize_text(raw.get("id"), max_len=64)
        if not identifier:
            continue
        ends_at = sanitize_text(
            raw.get("ends_at" if incident_io else "scheduled_until"), max_len=40
        )
        windows.append(
            MaintenanceWindow(identifier, ends_at if _ISO_TIMESTAMP_RE.fullmatch(ends_at) else "")
        )
        components.extend(matched)
    if not components and not windows:
        return None
    return MaintenanceReport(
        provider, tuple(dict.fromkeys(components)), tuple(windows), _utc_now_iso()
    )


def is_valid_summary_payload(provider: Provider, summary: object) -> bool:
    """Validate that a fetched payload actually matches the expected provider feed schema."""
    adapter = ADAPTERS.get(provider.format)
    if adapter:
        return adapter(summary) is not None
    if not isinstance(summary, dict) or not summary:
        return False
    if provider.format == "statuspage_v2":
        incidents = summary.get("incidents")
        return (
            isinstance(summary.get("status"), dict)
            and isinstance(summary.get("components"), list)
            and (incidents is None or isinstance(incidents, list))
        )
    if provider.format == "incident_io":
        return isinstance(summary.get("ongoing_incidents"), list)
    if provider.format == "stripe":
        return isinstance(summary.get("statuses"), dict) and isinstance(
            summary.get("largestatus"), str
        )
    return False


def check_provider_result(
    provider: Provider,
    component_hints: Sequence[str] = (),
    *,
    cache_dir: Path | None = None,
    healthy_ttl: float | None = None,
    outage_ttl: float = DEFAULT_OUTAGE_TTL_SECONDS,
    error_ttl: float = DEFAULT_ERROR_TTL_SECONDS,
    timeout: float | None = None,
    fetcher: Fetcher | None = None,
    scope_region: bool = False,
    region: str | None = None,
) -> ProviderCheckResult:
    """Fetch (or read cached) status feed and distinguish outage vs healthy vs unavailable."""
    cdir = cache_dir if cache_dir is not None else default_cache_dir()
    try:
        validate_ca_bundle()
    except CABundleError as exc:
        debug_hook(str(exc))
        return ProviderCheckResult(provider=provider, state="unavailable")
    h_ttl = healthy_ttl if healthy_ttl is not None else default_healthy_ttl()
    req_timeout = timeout if timeout is not None else default_timeout()
    cache_file = cdir / _cache_key(provider)
    now = time.time()

    hit, summary = _read_cache(cache_file, now)
    if not hit:
        try:
            summary = (
                fetcher(provider.summary_url, req_timeout)
                if fetcher
                else fetch_provider_feed(provider, req_timeout)
            )
            if not is_valid_summary_payload(provider, summary):
                raise ValueError("Unexpected status feed payload shape")
        except Exception:
            if error_ttl > 0:
                _write_cache(cache_file, {"error": True, "expires_at": now + error_ttl})
            return ProviderCheckResult(provider=provider, state="unavailable")
        ttl = outage_ttl if _summary_has_any_active_incident(provider, summary) else h_ttl
        if ttl > 0:
            _write_cache(
                cache_file, {"fetched_at": now, "expires_at": now + ttl, "payload": summary}
            )

    if summary is None or not is_valid_summary_payload(provider, summary):
        return ProviderCheckResult(provider=provider, state="unavailable")

    scoped = scope_cloud_feed(provider.format, summary, region) if scope_region else summary
    report = evaluate_summary(provider, scoped, component_hints=component_hints)
    if report is not None:
        return ProviderCheckResult(provider=provider, state="outage", report=report)
    maintenance = evaluate_maintenance(provider, summary, component_hints=component_hints)
    if maintenance is not None:
        return ProviderCheckResult(provider=provider, state="maintenance", maintenance=maintenance)
    # A feed with an outage elsewhere cannot corroborate a status-page lag advisory.
    allow_lag = scoped is summary or evaluate_summary(provider, summary, ignore_hints=True) is None
    return ProviderCheckResult(provider=provider, state="healthy", allow_lag_advisory=allow_lag)


def check_provider_status(
    provider: Provider,
    component_hints: Sequence[str] = (),
    *,
    cache_dir: Path | None = None,
    healthy_ttl: float | None = None,
    outage_ttl: float = DEFAULT_OUTAGE_TTL_SECONDS,
    error_ttl: float = DEFAULT_ERROR_TTL_SECONDS,
    timeout: float | None = None,
    fetcher: Fetcher | None = None,
) -> OutageReport | None:
    """Convenience wrapper returning OutageReport if degraded, else None."""
    return check_provider_result(
        provider,
        component_hints,
        cache_dir=cache_dir,
        healthy_ttl=healthy_ttl,
        outage_ttl=outage_ttl,
        error_ttl=error_ttl,
        timeout=timeout,
        fetcher=fetcher,
    ).report


def check_matches_bounded(
    matches: Sequence[CommandMatch],
    *,
    cache_dir: Path | None = None,
    timeout: float | None = None,
    total_deadline: float = DEFAULT_TOTAL_DEADLINE_SECONDS,
    fetcher: Fetcher | None = None,
) -> list[ProviderCheckResult]:
    """Check provider matches using daemon threads so the process never hangs past total_deadline."""
    if not matches:
        return []

    results: list[ProviderCheckResult | None] = [None] * len(matches)
    threads: list[threading.Thread] = []

    def _worker(idx: int, match: CommandMatch) -> None:
        try:
            results[idx] = check_provider_result(
                match.provider,
                match.component_hints,
                cache_dir=cache_dir,
                timeout=timeout,
                fetcher=fetcher,
                scope_region=True,
                region=match.region,
            )
        except Exception:
            results[idx] = ProviderCheckResult(provider=match.provider, state="unavailable")

    for idx, match in enumerate(matches):
        thread = threading.Thread(target=_worker, args=(idx, match), daemon=True)
        thread.start()
        threads.append(thread)

    deadline = time.monotonic() + max(0.1, total_deadline)
    for thread in threads:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        thread.join(timeout=remaining)

    final: list[ProviderCheckResult] = []
    for idx, match in enumerate(matches):
        res = results[idx]
        if res is not None:
            final.append(res)
        else:
            final.append(ProviderCheckResult(provider=match.provider, state="unavailable"))
    return final


def check_matches_concurrently(
    matches: Sequence[CommandMatch],
    *,
    cache_dir: Path | None = None,
    timeout: float | None = None,
    total_deadline: float = DEFAULT_TOTAL_DEADLINE_SECONDS,
    fetcher: Fetcher | None = None,
) -> list[OutageReport]:
    """Return all confirmed OutageReports within a strict daemon-thread deadline."""
    outcomes = check_matches_bounded(
        matches,
        cache_dir=cache_dir,
        timeout=timeout,
        total_deadline=total_deadline,
        fetcher=fetcher,
    )
    return [o.report for o in outcomes if o.state == "outage" and o.report is not None]


def _safe_component_label(name: str) -> str:
    """Allow only benign identifier characters in component labels injected into agent context."""
    cleaned = sanitize_text(name, max_len=64)
    cleaned = re.sub(r"[^A-Za-z0-9 ._()&/–-]", "", cleaned).strip()
    return cleaned


def _safe_components(
    provider: Provider, names: Sequence[str], *, include_titles: bool
) -> list[str]:
    if include_titles:
        return [label for name in names[:4] if (label := _safe_component_label(name))]
    known = {name.lower(): name for name in _configured_component_names(provider)}
    return [known[name.lower()] for name in names if name.lower() in known][:4]


def format_outage_notice(
    reports: Iterable[OutageReport],
    *,
    include_titles: bool = False,
    evidence: Literal["upstream", "unknown"] | None = None,
) -> str:
    """Format confirmed outage reports.

    By default (include_titles=False) omits untrusted external incident titles so
    remote feed text cannot inject instructions into privileged agent context.
    """
    report_list = list(reports)
    if not report_list:
        return ""

    blocks: list[str] = []
    for report in report_list:
        headline = "Degraded service" if report.impact == "minor" else "Active external outage"
        lines = [
            (
                f"[agent-outage-guard] {headline} reported on {report.provider.name} "
                f"(impact: {report.impact}, checked: {report.checked_at})."
            )
        ]
        if include_titles:
            for inc in report.incidents[:2]:
                meta = f"status: {inc.status}"
                if inc.updated_at:
                    meta += f", updated: {inc.updated_at}"
                lines.append(f'Incident: "{inc.name}" ({meta})')
        elif report.incidents:
            # Strict closed allowlists prevent untrusted feed text from injecting instructions
            # into privileged agent context (systemMessage / additionalContext).
            statuses = sorted(
                {inc.status for inc in report.incidents if inc.status in _ALLOWED_AGENT_STATUSES}
            )
            latest_update = next(
                (
                    inc.updated_at
                    for inc in report.incidents
                    if _ISO_TIMESTAMP_RE.match(inc.updated_at)
                ),
                "",
            )
            summary_bits = [f"{len(report.incidents)} active incident(s)"]
            if statuses:
                summary_bits.append(f"status: {', '.join(statuses[:3])}")
            if latest_update:
                summary_bits.append(f"updated: {latest_update}")
            lines.append("Details: " + ", ".join(summary_bits))

        safe_comps = _safe_components(
            report.provider, report.degraded_components, include_titles=include_titles
        )
        if safe_comps:
            lines.append(f"Affected components: {', '.join(safe_comps)}")
        lines.append(f"Status page: {redact_url_userinfo(report.provider.status_url)}")
        blocks.append("\n".join(lines))

    scope = []
    if evidence == "unknown":
        scope.append(
            "Read the command error first. The reported incident may or may not be the cause."
        )
    elif evidence == "upstream":
        scope.append("Applies to the failed command above.")
    if evidence == "upstream" or any(r.impact in _MAJOR_IMPACTS for r in report_list):
        scope.append("Do not edit code to work around this provider failure.")
        scope.append(
            "Retry at most once after a short wait, or stop and report this outage to the user."
        )
    if scope:
        blocks.append("Scope: " + " ".join(scope))
    return "\n\n".join(blocks)


def format_maintenance_notice(
    report: MaintenanceReport,
    *,
    include_titles: bool = False,
    evidence: Literal["upstream", "unknown"] | None = None,
) -> str:
    lines = [
        f"[agent-outage-guard] Scheduled maintenance reported on {report.provider.name} "
        f"(checked: {report.checked_at})."
    ]
    components = _safe_components(report.provider, report.components, include_titles=include_titles)
    if components:
        lines.append(f"Affected components: {', '.join(components)}")
    ends = list(
        dict.fromkeys(
            window.ends_at
            for window in report.windows
            if _ISO_TIMESTAMP_RE.fullmatch(window.ends_at)
        )
    )
    if ends:
        lines.append(f"Scheduled end: {', '.join(ends[:3])}")
    lines.append(f"Status page: {redact_url_userinfo(report.provider.status_url)}")
    if evidence == "upstream":
        lines.extend(
            (
                "",
                "Scope: Applies to the failed command above. Do not edit code to work around this provider failure.",
            )
        )
    elif evidence == "unknown":
        lines.extend(
            (
                "",
                "Scope: Read the command error first. The maintenance window may or may not be the cause.",
            )
        )
    return "\n".join(lines)


def format_suspected_lag_notice(
    provider: Provider, matched_host: str, *, checked_at: str | None = None
) -> str:
    """Format a cautious advisory when explicit upstream 5xx/transport errors hit while feed verified healthy."""
    ts = checked_at or _utc_now_iso()
    return (
        f"[agent-outage-guard] Possible upstream transport or 5xx error from {matched_host} "
        f"({provider.name} status page verified green as of {ts}; status pages can lag 5 to 20 minutes).\n"
        f"Status page: {redact_url_userinfo(provider.status_url)}\n"
        "Scope: unconfirmed. Retry at most once after a short wait before editing code, "
        "and report the failure to the user if it persists."
    )


@dataclass(frozen=True)
class ProviderVerification:
    """Result of verifying a provider's live feed schema and component names."""

    provider_id: str
    ok: bool
    feed_format: str
    missing_components: tuple[str, ...] = ()
    error: str = ""


def _configured_component_names(provider: Provider) -> list[str]:
    names: list[str] = list(provider.default_components)
    for hints in provider.subcommands.values():
        names.extend(hints)
    for hints in provider.host_components.values():
        names.extend(hints)
    return list(dict.fromkeys(names))


def verify_provider_live(
    provider: Provider,
    *,
    timeout: float = 6.0,
    fetcher: Fetcher | None = None,
) -> ProviderVerification:
    """Fetch a provider's live feed and verify schema + configured component names."""
    try:
        payload = (
            fetcher(provider.summary_url, timeout)
            if fetcher
            else fetch_provider_feed(provider, timeout)
        )
    except Exception as exc:
        return ProviderVerification(
            provider_id=provider.id,
            ok=False,
            feed_format=provider.format,
            error=f"fetch failed: {redact_url_userinfo(str(exc))}",
        )

    configured = _configured_component_names(provider)

    adapter = ADAPTERS.get(provider.format)
    if adapter:
        summary = adapter(payload)
        if summary is None:
            return ProviderVerification(
                provider.id, False, provider.format, error="unexpected status feed shape"
            )
        if provider.format not in FEEDS_WITH_COMPONENT_INVENTORY:
            return ProviderVerification(provider.id, True, provider.format)
        payload = summary

    if not isinstance(payload, dict):
        return ProviderVerification(
            provider.id, False, provider.format, error="expected a status feed object"
        )

    if provider.format == "statuspage_v2" or adapter:
        incidents_field = payload.get("incidents")
        if (
            not isinstance(payload.get("components"), list)
            or not isinstance(payload.get("status"), dict)
            or (incidents_field is not None and not isinstance(incidents_field, list))
        ):
            return ProviderVerification(
                provider_id=provider.id,
                ok=False,
                feed_format=provider.format,
                error="missing statuspage_v2 status/components fields",
            )
        live_names = {
            str(c.get("name", "")).strip().lower()
            for c in payload.get("components", [])
            if isinstance(c, dict) and not c.get("group") and isinstance(c.get("name"), str)
        }
        missing = [c for c in configured if c.lower() not in live_names]
        if missing and provider.summary_url.endswith("/api/v2/summary.json"):
            comps_url = provider.summary_url[: -len("/summary.json")] + "/components.json"
            try:
                comps_payload = (
                    fetcher(comps_url, timeout) if fetcher else fetch_json(comps_url, timeout)
                )
                if isinstance(comps_payload, dict) and isinstance(
                    comps_payload.get("components"), list
                ):
                    for c in comps_payload["components"]:
                        if (
                            isinstance(c, dict)
                            and not c.get("group")
                            and isinstance(c.get("name"), str)
                        ):
                            live_names.add(c["name"].strip().lower())
                    missing = [c for c in configured if c.lower() not in live_names]
            except Exception:
                pass
        return ProviderVerification(
            provider_id=provider.id,
            ok=len(missing) == 0,
            feed_format=provider.format,
            missing_components=tuple(missing),
            error=f"missing live components: {', '.join(missing)}" if missing else "",
        )

    if provider.format == "incident_io":
        if not isinstance(payload.get("ongoing_incidents"), list):
            return ProviderVerification(
                provider_id=provider.id,
                ok=False,
                feed_format=provider.format,
                error="missing incident_io ongoing_incidents list",
            )
        return ProviderVerification(provider_id=provider.id, ok=True, feed_format=provider.format)

    if provider.format == "stripe":
        statuses = payload.get("statuses")
        if not isinstance(statuses, dict) or not isinstance(payload.get("largestatus"), str):
            return ProviderVerification(
                provider_id=provider.id,
                ok=False,
                feed_format=provider.format,
                error="missing stripe statuses/largestatus fields",
            )
        live_keys = {str(k).strip().lower() for k in statuses.keys()}
        missing = [c for c in configured if c.lower() not in live_keys]
        return ProviderVerification(
            provider_id=provider.id,
            ok=len(missing) == 0,
            feed_format=provider.format,
            missing_components=tuple(missing),
            error=f"missing live stripe status keys: {', '.join(missing)}" if missing else "",
        )

    return ProviderVerification(
        provider_id=provider.id,
        ok=False,
        feed_format=provider.format,
        error=f"unsupported format: {provider.format}",
    )
