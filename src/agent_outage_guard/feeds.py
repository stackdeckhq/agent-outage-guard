"""Adapt public feed formats to the shape used for component and incident matching."""

from __future__ import annotations

import hashlib
import re
from datetime import timedelta
from email.utils import parsedate_to_datetime
from xml.etree import ElementTree

_STATUS_IO_IMPACTS = {300: "minor", 400: "major", 500: "critical"}
_BETTER_STACK_IMPACTS = {"degraded": "minor", "downtime": "major", "down": "major"}
_GCP_IMPACTS = {"SERVICE_DISRUPTION": "minor", "SERVICE_OUTAGE": "major"}
_AWS_IMPACTS = {"2": "minor", "3": "major"}
_COMPONENT_STATES = {
    "minor": "degraded_performance",
    "major": "partial_outage",
    "critical": "major_outage",
}
_MAINTENANCE_STATES = {"maintenance", "under_maintenance"}
_AZURE_ACTIVE = re.compile(
    r"\b(?:investigating|identified|service disruption|degraded)\b", re.IGNORECASE
)
_AZURE_CLOSED = re.compile(
    r"\b(?:resolved|mitigated|post.?incident review|retrospective)\b", re.IGNORECASE
)


def _object(value: object) -> dict[str, object]:
    return value if isinstance(value, dict) else {}


def _items(value: object) -> list[object]:
    return value if isinstance(value, list) else []


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _component(name: str, impact: str = "") -> dict[str, object]:
    status = (
        "under_maintenance"
        if impact in _MAINTENANCE_STATES
        else _COMPONENT_STATES.get(impact, "operational")
    )
    return {"name": name, "status": status}


def _incident(
    incident_id: str, impact: str, components: list[dict[str, object]], updated_at: str = ""
) -> dict[str, object]:
    return {
        "id": incident_id,
        "name": "Provider service incident",
        "status": "investigating",
        "impact": impact,
        "components": components,
        "updated_at": updated_at,
    }


def _summary(
    components: list[dict[str, object]],
    incidents: list[dict[str, object]],
) -> dict[str, object]:
    return {"status": {"indicator": "none"}, "components": components, "incidents": incidents}


def _page_summary(components: list[dict[str, object]], impact: str) -> dict[str, object]:
    # Use the aggregate state only when the feed does not identify a degraded component.
    broad_incidents = []
    if impact and all(
        component["status"] in ("operational", "under_maintenance") for component in components
    ):
        broad_incidents.append(_incident("page", impact, []))
    return _summary(components, broad_incidents)


def _instatus(payload: object) -> dict[str, object] | None:
    state = _text(_object(_object(payload).get("page")).get("status"))
    if state not in {"UP", "HASISSUES", "UNDERMAINTENANCE"}:
        return None
    summary = _page_summary([], "minor" if state == "HASISSUES" else "")
    if state == "UNDERMAINTENANCE":
        summary["scheduled_maintenances"] = [{"id": "page", "status": "in_progress"}]
    return summary


def _status_io(payload: object) -> dict[str, object] | None:
    result = _object(_object(payload).get("result"))
    overall = _object(result.get("status_overall")).get("status_code")
    services = result.get("status")
    if type(overall) is not int or not isinstance(services, list):
        return None
    components = []
    for raw_service in services:
        service = _object(raw_service)
        name = _text(service.get("name"))
        state = service.get("status_code")
        if not name or type(state) is not int:
            return None
        components.append(_component(name, _STATUS_IO_IMPACTS.get(state, "")))
    summary = _page_summary(components, _STATUS_IO_IMPACTS.get(overall, ""))
    active = _items(_object(result.get("maintenance")).get("active"))
    summary["scheduled_maintenances"] = [
        {
            "id": window.get("_id"),
            "status": "in_progress",
            "scheduled_until": window.get("datetime_planned_end"),
            "components": window.get("components_affected"),
        }
        for raw in active
        if (window := _object(raw))
    ]
    return summary


def _better_stack(payload: object) -> dict[str, object] | None:
    root = _object(payload)
    page = _object(root.get("data"))
    state = _text(_object(page.get("attributes")).get("aggregate_state"))
    resources = root.get("included")
    if page.get("type") != "status_page" or not state or not isinstance(resources, list):
        return None
    components = []
    for item in resources:
        resource = _object(item)
        if resource.get("type") != "status_page_resource":
            continue
        attrs = _object(resource.get("attributes"))
        name = _text(attrs.get("public_name"))
        status = _text(attrs.get("status"))
        if not name or not status:
            return None
        impact = status if status in _MAINTENANCE_STATES else _BETTER_STACK_IMPACTS.get(status, "")
        components.append(_component(name, impact))
    summary = _page_summary(components, _BETTER_STACK_IMPACTS.get(state, ""))
    if state in _MAINTENANCE_STATES and not any(
        c["status"] == "under_maintenance" for c in components
    ):
        summary["scheduled_maintenances"] = [{"id": "page", "status": "in_progress"}]
    return summary


def _gcp(payload: object) -> dict[str, object] | None:
    if not isinstance(payload, list):
        return None
    incidents = []
    components = []
    for item in payload:
        row = _object(item)
        identifier = _text(row.get("id"))
        state = _text(row.get("status_impact"))
        end = row.get("end")
        if not identifier or not _text(row.get("begin")) or not state:
            return None
        if end is not None and not isinstance(end, str):
            return None
        latest_state = _text(_object(row.get("most_recent_update")).get("status"))
        impact = _GCP_IMPACTS.get(state)
        if end or latest_state == "AVAILABLE" or not impact:
            continue
        names = []
        for item_product in _items(row.get("affected_products")):
            product = _object(item_product)
            name = _text(product.get("current_title")) or _text(product.get("title"))
            if name:
                names.append(name)
        service = _text(row.get("service_name"))
        if not names and service and service != "Multiple Products":
            names.append(service)
        affected = [_component(name, impact) for name in names]
        components.extend(affected)
        incidents.append(_incident(identifier, impact, affected, _text(row.get("modified"))))
    return _summary(components, incidents)


def _aws_state(value: object) -> str:
    return str(value) if type(value) is int else _text(value)


def _region_applies(regions: set[str], region: str | None) -> bool:
    return not regions or bool(regions & {"global", "aws-global"}) or region in regions


def _aws_regions(row: dict[str, object]) -> set[str]:
    arn = _text(row.get("arn")).split(":", 5)
    arn_region = arn[3] if len(arn) == 6 and arn[0] == "arn" else ""
    return {
        name.lower()
        for name in (_text(row.get("region_name")), _text(row.get("region")), arn_region)
        if name
    }


def _gcp_regions(row: dict[str, object]) -> set[str]:
    locations = row.get("currently_affected_locations")
    if not locations:
        return set()
    names = {
        (_text(location.get("id")) or _text(location.get("title"))).lower()
        for item in _items(locations)
        if (location := _object(item))
    }
    # A nonempty field without valid names is an unknown scope, not a global event.
    return (names - {""}) or {""}


def scope_cloud_feed(feed_format: str, payload: object, region: str | None) -> object:
    """Keep global events and events explicitly scoped to the command's region."""
    if not isinstance(payload, list):
        return payload
    if feed_format == "aws_health":
        regions = _aws_regions
    elif feed_format == "gcp_health":
        regions = _gcp_regions
    else:
        return payload
    scoped = [item for item in payload if _region_applies(regions(_object(item)), region)]
    return payload if len(scoped) == len(payload) else scoped


def _aws(payload: object) -> dict[str, object] | None:
    if not isinstance(payload, list):
        return None
    incidents = []
    components = []
    for item in payload:
        row = _object(item)
        identifier = _text(row.get("arn"))
        state = _aws_state(row.get("status"))
        service = _text(row.get("service_name"))
        if not identifier or state not in {"0", "1", "2", "3"} or not service:
            return None
        impact = _AWS_IMPACTS.get(state)
        if not impact:
            continue
        services = _object(row.get("impacted_services"))
        affected = []
        for service_raw in services.values():
            detail = _object(service_raw)
            name = _text(detail.get("service_name"))
            current = _AWS_IMPACTS.get(_aws_state(detail.get("current")))
            if name and current:
                affected.append(_component(name, current))
        if not services and service.casefold() != "multiple services":
            affected.append(_component(service, impact))
        if not affected:
            continue
        components.extend(affected)
        key = hashlib.sha256(identifier.encode("utf-8", errors="replace")).hexdigest()[:24]
        incidents.append(_incident(key, impact, affected))
    return _summary(components, incidents)


def _azure(payload: object) -> dict[str, object] | None:
    if not isinstance(payload, str) or re.search(
        r"<!\s*(?:DOCTYPE|ENTITY)\b", payload, re.IGNORECASE
    ):
        return None
    try:
        root = ElementTree.fromstring(payload)
        channel = root.find("channel")
        if root.tag != "rss" or channel is None or channel.findtext("title") != "Azure Status":
            return None
        built = parsedate_to_datetime(channel.findtext("lastBuildDate", ""))
    except (ValueError, ElementTree.ParseError):
        return None
    if built.tzinfo is None:
        return None

    incidents = []
    for item in channel.findall("item"):
        try:
            published = parsedate_to_datetime(item.findtext("pubDate", ""))
            age = built - published
        except (TypeError, ValueError):
            continue
        if not timedelta(0) <= age <= timedelta(days=1):
            continue
        description = " ".join((item.findtext("title", ""), item.findtext("description", "")))
        if not _AZURE_ACTIVE.search(description) or _AZURE_CLOSED.search(description):
            continue
        key = hashlib.sha256(published.isoformat().encode("ascii")).hexdigest()[:24]
        incidents.append(_incident(key, "minor", [], published.isoformat()))
    return _summary([], incidents)


ADAPTERS = {
    "instatus": _instatus,
    "status_io": _status_io,
    "better_stack": _better_stack,
    "gcp_health": _gcp,
    "aws_health": _aws,
    "azure_rss": _azure,
}

FEEDS_WITH_COMPONENT_INVENTORY = {"status_io", "better_stack"}
