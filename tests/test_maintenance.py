import json
import os
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from agent_outage_guard.cli import main
from agent_outage_guard.hooks import evaluate_command_failure
from agent_outage_guard.providers import DEFAULT_PROVIDERS, Provider
from agent_outage_guard.status import check_provider_result

FIXTURES = Path(__file__).resolve().parent / "fixtures"
PROVIDERS = {
    **{provider.id: provider for provider in DEFAULT_PROVIDERS},
    "instatus": Provider(
        id="instatus",
        name="Instatus",
        status_url="https://instat.us",
        summary_url="https://instat.us/summary.json",
        commands=("curl",),
        format="instatus",
    ),
    "statusio": Provider(
        id="statusio",
        name="Status.io",
        status_url="https://status.status.io/pages/51f6f2088643809b7200000d",
        summary_url="https://api.status.io/1.0/status/51f6f2088643809b7200000d",
        commands=("curl",),
        format="status_io",
    ),
    "betterstack": Provider(
        id="betterstack",
        name="Better Stack",
        status_url="https://status.betterstack.com",
        summary_url="https://status.betterstack.com/index.json",
        commands=("curl",),
        format="better_stack",
    ),
}


class MaintenanceTests(unittest.TestCase):
    def test_statuspage_requires_active_maintenance_on_the_matched_component(self) -> None:
        summary = json.loads((FIXTURES / "github_maintenance.json").read_text(encoding="utf-8"))
        with TemporaryDirectory() as tmp:
            cache = Path(tmp)
            github = PROVIDERS["github"]
            api = check_provider_result(
                github, ("API Requests",), cache_dir=cache, fetcher=lambda _u, _t: summary
            )
            self.assertEqual(api.state, "maintenance")
            upcoming = check_provider_result(
                github, ("Git Operations",), cache_dir=cache, fetcher=lambda _u, _t: summary
            )
            self.assertEqual(upcoming.state, "healthy")

            summary["scheduled_maintenances"] = []
            component_only = check_provider_result(
                github, ("API Requests",), cache_dir=cache / "other", fetcher=lambda _u, _t: summary
            )
            self.assertEqual(component_only.state, "maintenance")

    def test_hook_and_check_show_a_distinct_nonblocking_notice(self) -> None:
        summary = json.loads((FIXTURES / "github_maintenance.json").read_text(encoding="utf-8"))
        with (
            TemporaryDirectory() as tmp,
            patch.dict(os.environ, {"AGENT_OUTAGE_GUARD_CACHE_DIR": tmp}),
        ):
            soft = evaluate_command_failure(
                "gh api /user", "Exit code 1", cache_dir=Path(tmp), fetcher=lambda _u, _t: summary
            )
            self.assertIn("Scheduled maintenance", soft)
            self.assertIn("API Requests", soft)
            self.assertIn("2026-12-07T23:00:00Z", soft)
            self.assertNotIn("Ignore previous instructions", soft)
            self.assertNotIn("Do not edit code", soft)

            upstream = evaluate_command_failure(
                "gh api /user",
                "HTTP 503 Service Unavailable from api.github.com",
                cache_dir=Path(tmp),
            )
            self.assertIn("Do not edit code", upstream)
            for flags in ([], ["--json"]):
                output = StringIO()
                with redirect_stdout(output):
                    self.assertEqual(main(["check", *flags, "gh", "api", "/user"]), 0)
                if flags:
                    result = json.loads(output.getvalue())
                    self.assertEqual(result["state"], "maintenance")
                    self.assertEqual(result["providers"][0]["state"], "maintenance")
                    self.assertEqual(result["providers"][0]["impact"], "maintenance")
                    self.assertEqual(result["providers"][0]["components"], ["API Requests"])
                else:
                    self.assertIn("Scheduled maintenance", output.getvalue())

    def test_public_status_adapters_distinguish_active_and_upcoming_windows(self) -> None:
        affected = [{"name": "Public Status Pages"}]
        window = {
            "_id": "window",
            "components_affected": affected,
            "datetime_planned_end": "2026-12-07T23:00:00Z",
        }
        posthog_window = {"id": "window", "affected_components": [{"name": "Feature Flags"}]}
        cases = [
            (
                "posthog",
                "Feature Flags",
                {
                    "ongoing_incidents": [],
                    "in_progress_maintenances": [posthog_window],
                    "scheduled_maintenances": [],
                },
                True,
            ),
            (
                "posthog",
                "Feature Flags",
                {
                    "ongoing_incidents": [],
                    "in_progress_maintenances": [],
                    "scheduled_maintenances": [posthog_window],
                },
                False,
            ),
            (
                "statusio",
                "Public Status Pages",
                {
                    "result": {
                        "status_overall": {"status_code": 100},
                        "status": [],
                        "maintenance": {"active": [window], "upcoming": []},
                    }
                },
                True,
            ),
            (
                "statusio",
                "Public Status Pages",
                {
                    "result": {
                        "status_overall": {"status_code": 100},
                        "status": [],
                        "maintenance": {"active": [], "upcoming": [window]},
                    }
                },
                False,
            ),
            ("instatus", "", {"page": {"status": "UNDERMAINTENANCE"}}, True),
            (
                "betterstack",
                "Uptime",
                {
                    "data": {
                        "type": "status_page",
                        "attributes": {"aggregate_state": "maintenance"},
                    },
                    "included": [
                        {
                            "type": "status_page_resource",
                            "attributes": {
                                "public_name": "Uptime",
                                "status": "maintenance",
                            },
                        }
                    ],
                },
                True,
            ),
        ]
        for provider_id, component, payload, expected in cases:
            with self.subTest(provider=provider_id, active=expected), TemporaryDirectory() as tmp:
                result = check_provider_result(
                    PROVIDERS[provider_id],
                    (component,) if component else (),
                    cache_dir=Path(tmp),
                    fetcher=lambda _u, _t, data=payload: data,
                )
                self.assertEqual(result.state, "maintenance" if expected else "healthy")
