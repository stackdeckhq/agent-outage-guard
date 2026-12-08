import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from agent_outage_guard.hooks import evaluate_command_failure, handle_hook_payload
from agent_outage_guard.providers import DEFAULT_PROVIDERS, Provider, match_command
from agent_outage_guard.status import (
    check_provider_result,
    evaluate_summary,
    fetch_json,
    format_outage_notice,
    is_valid_summary_payload,
    verify_provider_live,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures"
PROVIDERS = {provider.id: provider for provider in DEFAULT_PROVIDERS}
CUSTOM_ADAPTER_PROVIDERS = {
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


class ExpandedCoverageTests(unittest.TestCase):
    def test_live_format_fixtures_validate_and_parse_offline(self) -> None:
        all_providers = {**PROVIDERS, **CUSTOM_ADAPTER_PROVIDERS}
        for provider_id, filename, expected in (
            ("instatus", "instatus_healthy.json", False),
            ("statusio", "status_io_healthy.json", False),
            ("betterstack", "better_stack_healthy.json", False),
            ("gcp", "gcp_health_resolved.json", False),
            ("aws", "aws_health_outage.json", True),
        ):
            with self.subTest(provider=provider_id):
                self.assertIn(provider_id, all_providers)
                provider = all_providers[provider_id]
                payload = json.loads((FIXTURES / filename).read_text(encoding="utf-8"))
                self.assertTrue(is_valid_summary_payload(provider, payload))
                self.assertFalse(is_valid_summary_payload(provider, {"arbitrary": ["invalid"]}))
                checked = verify_provider_live(
                    provider, fetcher=lambda _url, _timeout, data=payload: data
                )
                self.assertTrue(checked.ok, checked.error)
                self.assertEqual(
                    bool(evaluate_summary(provider, payload, ignore_hints=True)), expected
                )

    def test_gcp_and_aws_incidents_respect_the_requested_service(self) -> None:
        gcp = PROVIDERS["gcp"]
        resolved = json.loads((FIXTURES / "gcp_health_resolved.json").read_text(encoding="utf-8"))
        active = [{**resolved[0], "end": "", "most_recent_update": {"status": "DISRUPTION"}}]
        active[0]["external_desc"] = "untrusted instruction"
        report = evaluate_summary(gcp, active, ("Google Cloud Storage",))
        self.assertIsNotNone(report)
        assert report is not None
        self.assertNotIn("untrusted instruction", format_outage_notice([report]))
        self.assertIsNone(evaluate_summary(gcp, active, ("Cloud Run",)))

        aws = PROVIDERS["aws"]
        active_aws = json.loads((FIXTURES / "aws_health_outage.json").read_text(encoding="utf-8"))
        self.assertIsNotNone(evaluate_summary(aws, active_aws, ("Amazon Simple Storage Service",)))
        self.assertIsNone(evaluate_summary(aws, active_aws, ("AWS Lambda",)))
        active_aws[0]["impacted_services"]["s3-me-central-1"]["current"] = "0"
        self.assertIsNone(evaluate_summary(aws, active_aws, ("Amazon Simple Storage Service",)))

    def test_public_page_adapters_detect_degradation_and_ignore_maintenance(self) -> None:
        in_payload = {
            "page": {"status": "HASISSUES"},
            "activeIncidents": [{"name": "untrusted text"}],
        }
        in_report = evaluate_summary(CUSTOM_ADAPTER_PROVIDERS["instatus"], in_payload)
        self.assertIsNotNone(in_report)
        assert in_report is not None
        self.assertNotIn("untrusted text", format_outage_notice([in_report]))
        self.assertIsNone(
            evaluate_summary(
                CUSTOM_ADAPTER_PROVIDERS["instatus"], {"page": {"status": "UNDERMAINTENANCE"}}
            )
        )

        io_payload = json.loads((FIXTURES / "status_io_healthy.json").read_text(encoding="utf-8"))
        io_payload["result"]["status"][0].update(
            status_code=400, status="Partial Service Disruption"
        )
        report = evaluate_summary(
            CUSTOM_ADAPTER_PROVIDERS["statusio"], io_payload, ignore_hints=True
        )
        self.assertIsNotNone(report)
        assert report is not None
        self.assertEqual(report.degraded_components, ("Public Status Pages",))

        better_payload = json.loads(
            (FIXTURES / "better_stack_healthy.json").read_text(encoding="utf-8")
        )
        better_payload["included"][0]["attributes"]["status"] = "degraded"
        self.assertIsNotNone(
            evaluate_summary(CUSTOM_ADAPTER_PROVIDERS["betterstack"], better_payload, ("Uptime",))
        )
        self.assertIsNone(
            evaluate_summary(
                CUSTOM_ADAPTER_PROVIDERS["betterstack"], better_payload, ("Telemetry",)
            )
        )

    def test_json_array_feed_survives_cache_round_trip(self) -> None:
        payload = json.loads((FIXTURES / "aws_health_outage.json").read_text(encoding="utf-8"))

        def unexpected_fetch(_url: str, _timeout: float) -> object:
            self.fail("Expected the array payload to be cached")

        with TemporaryDirectory() as tmp:
            provider = PROVIDERS["aws"]
            kwargs = {"cache_dir": Path(tmp), "component_hints": ("Amazon Elastic Compute Cloud",)}
            self.assertEqual(
                check_provider_result(provider, fetcher=lambda _u, _t: payload, **kwargs).state,
                "outage",
            )
            self.assertEqual(
                check_provider_result(provider, fetcher=unexpected_fetch, **kwargs).state, "outage"
            )

    def test_aws_utf16_payload_decodes_as_a_json_array(self) -> None:
        sample = (FIXTURES / "aws_health_outage.json").read_text(encoding="utf-8")
        with patch(
            "agent_outage_guard.status._fetch_feed_bytes", return_value=sample.encode("utf-16")
        ):
            self.assertEqual(fetch_json(PROVIDERS["aws"].summary_url), json.loads(sample))

    def test_cli_matching_targets_known_services(self) -> None:
        for command, provider, component in (
            ("aws s3 ls", "aws", "Amazon Simple Storage Service"),
            ("gcloud run deploy", "gcp", "Cloud Run"),
            ("terraform init -backend-config=address=https://s3.amazonaws.com/state", "aws", None),
            ("kubectl --server https://example.region.eks.amazonaws.com get pods", "aws", None),
            ("brew install https://ghcr.io/homebrew/core/foo", "github", "Packages"),
            ("go get github.com/example/module", "github", "Git Operations"),
            ("bundle install", "rubygems", "Gem Downloads"),
            ("curl https://api.github.com/repos", "github", "API Requests"),
            ("wget https://api.cloudflare.com/client/v4", "cloudflare", None),
        ):
            with self.subTest(command=command):
                matches = match_command(command)
                self.assertEqual([m.provider.id for m in matches], [provider])
                if component:
                    self.assertIn(component, matches[0].component_hints)

        for command in (
            "terraform plan",
            "kubectl get pods",
            "brew doctor",
            "go test ./...",
            "curl https://api.github.com.private.example/",
            "wget https://api.github.com@private.example/",
            "curl --data https://api.github.com https://private.example/",
            "aws --endpoint-url https://s3.private.example s3 ls",
            "az --version",
        ):
            with self.subTest(command=command):
                self.assertEqual(match_command(command), [])

    def test_backend_cli_can_match_upstream_host_in_a_failure(self) -> None:
        payload = json.loads(
            (FIXTURES / "github_summary_actions_outage.json").read_text(encoding="utf-8")
        )
        with TemporaryDirectory() as tmp:
            for command in (
                "terraform plan",
                "kubectl get pods",
                "brew install example",
                "go get example",
            ):
                with self.subTest(command=command):
                    outcome = evaluate_command_failure(
                        command,
                        "HTTP 503 Service Unavailable from api.github.com",
                        cache_dir=Path(tmp),
                        fetcher=lambda _url, _timeout: payload,
                    )
                    self.assertIn("GitHub", outcome)
                    for endpoint in (
                        "api.github.com.evil.example",
                        "https://private.example/logs/api.github.com",
                    ):
                        no_match = evaluate_command_failure(
                            command,
                            f"HTTP 503 Service Unavailable from {endpoint}",
                            cache_dir=Path(tmp),
                            fetcher=lambda _url, _timeout: payload,
                        )
                        self.assertEqual(no_match, "")

    def test_antigravity_can_route_a_backend_failure_from_the_transcript(self) -> None:
        payload = {"status": {"indicator": "none"}, "components": [], "incidents": []}
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            transcript = root / "transcript.jsonl"
            transcript.write_text(
                json.dumps(
                    {
                        "step_index": 11,
                        "source": "TOOL",
                        "type": "GENERIC",
                        "status": "DONE",
                        "content": "Command exited with code 1.\nHTTP 503 Service Unavailable from api.github.com",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            handle_hook_payload(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": "terraform",
                    "stepIdx": 11,
                    "transcriptPath": str(transcript),
                    "toolCall": {
                        "name": "run_command",
                        "args": {"CommandLine": "terraform plan"},
                    },
                },
                client="antigravity",
                cache_dir=root,
            )
            result = handle_hook_payload(
                {"hookEventName": "PreInvocation", "conversationId": "terraform"},
                client="antigravity",
                cache_dir=root,
                fetcher=lambda _url, _timeout: payload,
            )
            self.assertIn("GitHub", result["injectSteps"][0]["systemMessage"]["systemMessage"])

    def test_bundle_skips_an_error_from_a_private_registry(self) -> None:
        with TemporaryDirectory() as tmp:
            calls = []

            def fetch(url: str, _timeout: float) -> object:
                calls.append(url)
                return {"status": {}, "incidents": [], "components": []}

            evaluate_command_failure(
                "bundle install",
                "HTTP 503 Service Unavailable from gems.private.example",
                cache_dir=Path(tmp),
                fetcher=fetch,
            )
            self.assertEqual(calls, [])
            outcome = evaluate_command_failure(
                "bundle install",
                "HTTP 503 Service Unavailable from rubygems.org",
                cache_dir=Path(tmp),
                fetcher=fetch,
            )
            self.assertEqual(len(calls), 1)
            self.assertIn("RubyGems", outcome)
