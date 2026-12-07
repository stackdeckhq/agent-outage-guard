import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from agent_outage_guard.hooks import evaluate_command_failure
from agent_outage_guard.providers import match_command
from agent_outage_guard.status import check_matches_bounded

GITHUB_FEED = {
    "status": {"indicator": "minor"},
    "components": [{"name": "API Requests", "status": "degraded_performance"}],
    "incidents": [],
}


class PrivateEndpointTests(unittest.TestCase):
    def test_github_enterprise_flags_and_export_skip_public_github(self) -> None:
        with patch.dict(os.environ, {"GH_HOST": ""}):
            for command in (
                "gh api --hostname ghe.corp.example /user",
                "gh --hostname=ghe.corp.example api /user",
                "gh pr view 1 -R ghe.corp.example/org/repo",
                "gh --repo ghe.corp.example/org/repo pr view 1",
                "export GH_HOST=ghe.corp.example && gh api /user",
            ):
                with self.subTest(command=command):
                    self.assertEqual(match_command(command), [])
            for command in (
                "gh -R owner/repo pr view 1",
                "gh --hostname github.com api /user",
                "gh -R github.com/owner/repo pr view 1",
                "export GH_HOST=ghe.corp.example | gh api /user",
            ):
                self.assertEqual([m.provider.id for m in match_command(command)], ["github"])

    def test_registry_exports_apply_to_later_commands_and_nested_shells(self) -> None:
        with (
            TemporaryDirectory() as tmp,
            patch.dict(
                os.environ,
                {
                    "npm_config_registry": "",
                    "NPM_CONFIG_REGISTRY": "",
                },
            ),
            patch("agent_outage_guard.providers.Path.home", return_value=Path(tmp)),
        ):
            for variable in ("npm_config_registry", "NPM_CONFIG_REGISTRY"):
                for runner in (
                    "npm install",
                    "pnpm install",
                    "yarn install",
                    "bash -c 'npm install'",
                ):
                    with self.subTest(variable=variable, runner=runner):
                        command = f"export {variable}=https://packages.corp.example; {runner}"
                        self.assertEqual(match_command(command, cwd=tmp), [])
            command = (
                "bash -c 'export npm_config_registry=https://packages.corp.example' && npm install"
            )
            self.assertEqual([m.provider.id for m in match_command(command, cwd=tmp)], ["npm"])

    def test_github_cli_foreign_error_host_skips_public_feed(self) -> None:
        with TemporaryDirectory() as tmp, patch.dict(os.environ, {"GH_HOST": ""}):

            def disallowed_fetch(_url: str, _timeout: float) -> object:
                raise AssertionError("the public feed should not be fetched")

            with patch(
                "agent_outage_guard.hooks.check_matches_bounded", wraps=check_matches_bounded
            ) as checks:
                for error in (
                    "HTTP 502: Bad Gateway (https://ghe.corp.example/api/v3/user)",
                    "HTTP 503 Service Unavailable from ghe.corp.example",
                ):
                    self.assertEqual(
                        evaluate_command_failure(
                            "gh api /user",
                            error,
                            cache_dir=Path(tmp),
                            fetcher=disallowed_fetch,
                        ),
                        "",
                    )
                checks.assert_not_called()
            for error in (
                "HTTP 503 Service Unavailable",
                "HTTP 503 Service Unavailable from https://api.github.com/user",
            ):
                notice = evaluate_command_failure(
                    "gh api /user",
                    error,
                    cache_dir=Path(tmp),
                    fetcher=lambda _url, _timeout: GITHUB_FEED,
                )
                self.assertIn("reported on GitHub", notice)
