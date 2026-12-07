"""Offline tests backed by captured real provider payloads in tests/fixtures/."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from agent_outage_guard.providers import DEFAULT_PROVIDERS, Provider
from agent_outage_guard.status import evaluate_summary, verify_provider_live

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
BY_ID = {p.id: p for p in DEFAULT_PROVIDERS}


def _load_fixture(name: str) -> dict[str, object]:
    return json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))


class TestRealProviderFixtures(unittest.TestCase):
    def test_github_healthy_and_rewound_actions_outage(self) -> None:
        gh = BY_ID["github"]
        healthy = _load_fixture("github_summary_healthy.json")
        self.assertIsNone(
            evaluate_summary(gh, healthy, component_hints=("Actions", "API Requests"))
        )

        outage = _load_fixture("github_summary_actions_outage.json")
        # Matches Actions commands cleanly.
        actions_report = evaluate_summary(gh, outage, component_hints=("Actions", "API Requests"))
        self.assertIsNotNone(actions_report)
        assert actions_report is not None
        self.assertIn("Actions", actions_report.degraded_components)
        self.assertTrue(any("Actions" in inc.name for inc in actions_report.incidents))

        # Does not falsely blame Git Operations when the incident explicitly lists Actions/Pages.
        git_report = evaluate_summary(gh, outage, component_hints=("Git Operations",))
        self.assertIsNone(git_report)

    def test_cloudflare_live_snapshot_ignores_pops_and_groups(self) -> None:
        cf = BY_ID["cloudflare"]
        snapshot = _load_fixture("cloudflare_summary_live.json")

        # Workers incident is detected for `wrangler deploy`.
        workers_report = evaluate_summary(
            cf, snapshot, component_hints=("Workers", "Workers Builds", "Workers Assets", "API")
        )
        self.assertIsNotNone(workers_report)
        assert workers_report is not None
        self.assertEqual(workers_report.impact, "minor")
        self.assertTrue(any("Workers" in inc.name for inc in workers_report.incidents))

        # Tunnel/Zero Trust commands stay quiet despite POP partial outages, group rows, and Stream/Workers incidents.
        tunnel_report = evaluate_summary(cf, snapshot, component_hints=("Tunnel", "Zero Trust"))
        self.assertIsNone(tunnel_report)

    def test_posthog_incident_io_healthy_and_outage(self) -> None:
        ph = BY_ID["posthog"]
        self.assertEqual(ph.format, "incident_io")
        self.assertTrue(ph.summary_url.endswith("/api/v1/summary"))

        healthy = _load_fixture("posthog_summary_healthy.json")
        self.assertIsNone(evaluate_summary(ph, healthy))

        outage = _load_fixture("posthog_summary_outage.json")
        report = evaluate_summary(ph, outage)
        self.assertIsNotNone(report)
        assert report is not None
        self.assertEqual(report.impact, "major")
        self.assertIn("Ingestion", report.degraded_components)
        self.assertEqual(report.incidents[0].name, "Elevated API and ingestion error rates")

    def test_stripe_healthy_and_outage(self) -> None:
        stripe = BY_ID["stripe"]
        self.assertEqual(stripe.format, "statuspage_v2")
        self.assertEqual(stripe.summary_url, "https://www.stripestatus.com/api/v2/summary.json")

        healthy = _load_fixture("stripe_summary_healthy.json")
        self.assertIsNone(evaluate_summary(stripe, healthy))

        outage = _load_fixture("stripe_summary_outage.json")
        report = evaluate_summary(stripe, outage)
        self.assertIsNotNone(report)
        assert report is not None
        self.assertEqual(report.impact, "major")
        self.assertEqual(report.degraded_components, ("Stripe API",))
        self.assertIn("Elevated API error rates", report.incidents[0].name)

    def test_custom_stripe_legacy_format_parser_still_works(self) -> None:
        legacy_stripe = Provider(
            id="stripe-legacy",
            name="Stripe Legacy",
            status_url="https://status.stripe.com",
            summary_url="https://status.stripe.com/current",
            commands=("stripe",),
            format="stripe",
            default_components=("api", "webhooks"),
        )
        self.assertIsNone(
            evaluate_summary(legacy_stripe, _load_fixture("stripe_current_healthy.json"))
        )
        report = evaluate_summary(legacy_stripe, _load_fixture("stripe_current_outage.json"))
        self.assertIsNotNone(report)
        assert report is not None
        self.assertEqual(report.degraded_components, ("api",))

    def test_verify_provider_live_checks_component_contracts_offline(self) -> None:
        gh_ok = verify_provider_live(
            BY_ID["github"],
            fetcher=lambda _u, _t: _load_fixture("github_summary_healthy.json"),
        )
        self.assertTrue(gh_ok.ok, gh_ok.error)

        ph_ok = verify_provider_live(
            BY_ID["posthog"],
            fetcher=lambda _u, _t: _load_fixture("posthog_summary_healthy.json"),
        )
        self.assertTrue(ph_ok.ok, ph_ok.error)

        st_ok = verify_provider_live(
            BY_ID["stripe"],
            fetcher=lambda _u, _t: _load_fixture("stripe_summary_healthy.json"),
        )
        self.assertTrue(st_ok.ok, st_ok.error)

        # Missing component fails contract verification clearly.
        gh_bad = verify_provider_live(
            BY_ID["github"],
            fetcher=lambda _u, _t: {
                "status": {"indicator": "none"},
                "components": [],
                "incidents": [],
            },
        )
        self.assertFalse(gh_bad.ok)
        self.assertIn("Actions", gh_bad.missing_components)


if __name__ == "__main__":
    unittest.main()
