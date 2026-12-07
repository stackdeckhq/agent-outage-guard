import json
import os
import unittest
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from agent_outage_guard.hooks import evaluate_command_failure
from agent_outage_guard.providers import match_command
from agent_outage_guard.status import check_matches_bounded

FIXTURES = Path(__file__).resolve().parent / "fixtures"
AWS_ERROR = "upload failed: Connection reset by peer"
GCP_ERROR = "ERROR: HTTP 503 Service Unavailable from run.googleapis.com"


class CloudRegionTests(unittest.TestCase):
    def test_aws_outage_needs_matching_region_or_global_scope(self) -> None:
        feed = json.loads((FIXTURES / "aws_health_outage.json").read_text(encoding="utf-8"))
        with (
            TemporaryDirectory() as tmp,
            patch.dict(os.environ, {"AWS_REGION": "", "AWS_DEFAULT_REGION": ""}),
        ):

            def notice(command: str, error: str = AWS_ERROR) -> str:
                return evaluate_command_failure(
                    command, error, cache_dir=Path(tmp), fetcher=lambda _u, _t: feed
                )

            self.assertEqual(notice("aws s3 cp build.zip s3://bucket/ --region us-east-1"), "")
            self.assertEqual(notice("aws s3 ls"), "")
            self.assertEqual(
                notice(
                    "kubectl get pods",
                    'Get "https://ABCD.gr7.us-west-2.eks.amazonaws.com/api": TLS handshake timeout',
                ),
                "",
            )
            self.assertIn("Amazon Web Services", notice("aws s3 ls --region=me-central-1"))
            self.assertIn("Amazon Web Services", notice("AWS_REGION=me-central-1 aws s3 ls"))
            with patch.dict(os.environ, {"AWS_DEFAULT_REGION": "me-central-1"}):
                self.assertIn("Amazon Web Services", notice("aws s3 ls"))
                self.assertEqual(notice("aws s3 ls --region us-east-1"), "")
            feed[0]["region_name"] = "Global"
            result = evaluate_command_failure(
                "aws s3 ls",
                AWS_ERROR,
                cache_dir=Path(tmp) / "global",
                fetcher=lambda _u, _t: feed,
            )
            self.assertIn("Amazon Web Services", result)

    def test_gcp_uses_affected_locations_without_foreign_region_lag_notice(self) -> None:
        feed = [
            {
                "id": "cloud-run",
                "begin": "2026-12-07T10:00:00Z",
                "end": None,
                "service_name": "Cloud Run",
                "status_impact": "SERVICE_DISRUPTION",
                "affected_products": [{"title": "Cloud Run"}],
                "currently_affected_locations": [{"id": "asia-southeast1", "title": "Singapore"}],
            }
        ]
        with (
            TemporaryDirectory() as tmp,
            patch.dict(
                os.environ,
                {
                    "CLOUDSDK_COMPUTE_REGION": "",
                    "CLOUDSDK_RUN_REGION": "",
                },
            ),
        ):

            def notice(command: str) -> str:
                return evaluate_command_failure(
                    command, GCP_ERROR, cache_dir=Path(tmp), fetcher=lambda _u, _t: feed
                )

            self.assertEqual(notice("gcloud run deploy api --region us-central1"), "")
            self.assertEqual(notice("gcloud run deploy api"), "")
            self.assertIn(
                "Google Cloud", notice("gcloud --location asia-southeast1 run deploy api")
            )
            self.assertIn(
                "Google Cloud", notice("CLOUDSDK_RUN_REGION=asia-southeast1 gcloud run deploy api")
            )
            with patch.dict(os.environ, {"CLOUDSDK_COMPUTE_REGION": "asia-southeast1"}):
                self.assertIn("Google Cloud", notice("gcloud run deploy api"))
            feed[0].pop("currently_affected_locations")
            result = evaluate_command_failure(
                "gcloud run deploy api",
                GCP_ERROR,
                cache_dir=Path(tmp) / "global",
                fetcher=lambda _u, _t: feed,
            )
            self.assertIn("Google Cloud", result)

    def test_azure_rss_is_available_to_explicit_checks_only(self) -> None:
        now = datetime.now(timezone.utc)
        rss = (
            '<?xml version="1.0"?><rss version="2.0"><channel><title>Azure Status</title>'
            f"<lastBuildDate>{format_datetime(now)}</lastBuildDate>"
            "<item><title>Azure Cosmos DB - Australia East - Investigating</title>"
            f"<pubDate>{format_datetime(now - timedelta(hours=1))}</pubDate></item>"
            "</channel></rss>"
        )
        command = "az webapp deploy --resource-group rg --name app"
        error = (
            "ERROR: HTTP 503 Service Unavailable from https://app.scm.azurewebsites.net/api/publish"
        )
        with TemporaryDirectory() as tmp:
            self.assertEqual(
                evaluate_command_failure(
                    command,
                    error,
                    cache_dir=Path(tmp),
                    fetcher=lambda _u, _t: rss,
                ),
                "",
            )
            (result,) = check_matches_bounded(
                match_command(command),
                cache_dir=Path(tmp),
                fetcher=lambda _u, _t: rss,
            )
            self.assertEqual(result.state, "outage")
