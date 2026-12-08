import json
import os
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from agent_outage_guard.cli import main
from agent_outage_guard.installer import install_antigravity, install_claude, install_codex
from agent_outage_guard.providers import DEFAULT_PROVIDERS
from agent_outage_guard.status import OutageReport, ProviderCheckResult


def run_cli(*args: str) -> tuple[int, str, str]:
    stdout = StringIO()
    stderr = StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = main(args)
    return code, stdout.getvalue(), stderr.getvalue()


class DiagnosticTests(unittest.TestCase):
    def test_check_json_states_and_exit_codes(self) -> None:
        git = DEFAULT_PROVIDERS[0]
        report = OutageReport(git, "minor", (), ("API Requests",), "2026-12-07T19:00:00Z")
        for state, expected in (("healthy", 0), ("unavailable", 1), ("outage", 2)):
            with (
                self.subTest(state=state),
                patch(
                    "agent_outage_guard.cli.check_matches_bounded",
                    return_value=[
                        ProviderCheckResult(git, state, report if state == "outage" else None),
                    ],
                ),
            ):
                code, output, error = run_cli("check", "--json", "gh pr list")
                self.assertEqual(code, expected)
                self.assertEqual(error, "")
                self.assertEqual(
                    json.loads(output),
                    {
                        "state": state,
                        "providers": [
                            {
                                "id": "github",
                                "state": state,
                                "status_url": git.status_url,
                                "impact": "minor" if state == "outage" else None,
                                "components": ["API Requests"] if state == "outage" else [],
                            }
                        ],
                    },
                )
        self.assertEqual(
            run_cli("check", "--json", "echo hi"),
            (0, '{"state": "healthy", "providers": []}\n', ""),
        )
        code, output, error = run_cli("check", "--json")
        self.assertEqual(
            (code, json.loads(output), error), (1, {"state": "error", "providers": []}, "")
        )

    def test_doctor_resolves_config_overrides_and_detects_broken_executable(self) -> None:
        with (
            TemporaryDirectory() as temp,
            patch.dict(
                os.environ,
                {
                    "HOME": temp,
                    "USERPROFILE": temp,
                    "CLAUDE_CONFIG_DIR": f"{temp}/claude-custom",
                    "CODEX_HOME": f"{temp}/codex-custom",
                },
            ),
            patch("agent_outage_guard.cli.check_matches_bounded") as probe,
            patch("agent_outage_guard.installer._is_windows", return_value=False),
        ):
            base = f'"{sys.executable}" -m agent_outage_guard.cli'
            install_claude(base_command=base)
            install_codex(base_command=base)
            install_antigravity(base_command=base)
            code, out, err = run_cli("doctor")
            self.assertEqual(code, 0, out)
            self.assertIn(str(Path(temp) / "claude-custom/settings.json"), out)
            self.assertIn(str(Path(temp) / "codex-custom/hooks.json"), out)
            self.assertIn(str(Path(temp) / ".gemini/config/hooks.json"), out)
            self.assertIn("PASS bundled providers", out)
            self.assertEqual(err, "")
            probe.assert_not_called()

            install_claude(base_command=f"{temp}/agent-outage-guard")
            code, out, _ = run_cli("doctor", "--client", "claude")
            self.assertEqual(code, 1)
            self.assertIn("FAIL Claude Code registered executable", out)
            Path(temp, "codex-custom", "hooks.json").unlink()
            code, out, _ = run_cli("doctor", "--client", "codex")
            self.assertEqual(code, 1)
            self.assertIn("FAIL Codex config", out)

    def test_doctor_optional_feed_probe_has_a_deadline(self) -> None:
        with TemporaryDirectory() as tmp, patch.dict(os.environ, {"CODEX_HOME": tmp}):
            install_codex(base_command=f'"{sys.executable}" -m agent_outage_guard.cli')
            git = DEFAULT_PROVIDERS[0]
            for state, code_expected in (("healthy", 0), ("unavailable", 1)):
                with patch(
                    "agent_outage_guard.cli.check_matches_bounded",
                    return_value=[
                        ProviderCheckResult(git, state),
                    ],
                ) as probe:
                    code, out, _ = run_cli("doctor", "--client", "codex", "--probe", "github")
                    self.assertEqual(code, code_expected)
                    self.assertIn(f"{'PASS' if code == 0 else 'FAIL'} GitHub status feed", out)
                    self.assertLessEqual(probe.call_args.kwargs["total_deadline"], 2.0)

    def test_simulate_formats_the_hook_notice_offline(self) -> None:
        with patch("agent_outage_guard.hooks.check_matches_bounded") as live:
            code, out, error = run_cli("simulate", "--state", "outage", "gh pr list")
            self.assertEqual((code, error), (0, ""))
            self.assertTrue(
                out.startswith("[agent-outage-guard] Degraded service reported on GitHub"), out
            )
            self.assertIn("Affected components: Pull Requests", out)
            self.assertIn("Read the command error first", out)
            for args in (
                ("--state", "healthy", "gh pr list"),
                ("--state", "unavailable", "gh pr list"),
                ("--error", "Authentication failed", "gh pr list"),
            ):
                self.assertEqual(run_cli("simulate", *args), (0, "", ""))
            live.assert_not_called()

    def test_debug_is_stderr_only_and_does_not_echo_hook_input(self) -> None:
        payload = {
            "hook_event_name": "PostToolUseFailure",
            "tool_name": "Bash",
            "tool_input": {"command": "echo GH_TOKEN=example-secret"},
            "error": "error contains example-secret",
        }
        for setting in ("", "1"):
            with (
                patch.dict(os.environ, {"AGENT_OUTAGE_GUARD_DEBUG": setting}),
                patch("sys.stdin", StringIO(json.dumps(payload))),
            ):
                code, out, error = run_cli("hook", "--client", "claude")
                self.assertEqual((code, out), (0, "{}\n"))
                if setting:
                    self.assertIn("no provider matched", error)
                else:
                    self.assertEqual(error, "")
                self.assertNotIn("example-secret", error)

    def test_status_supports_json_and_degraded_only_concurrently(self) -> None:
        healthy = {"status": {"indicator": "none"}, "components": [], "incidents": []}
        outage = {
            "status": {"indicator": "minor"},
            "components": [{"name": "API Requests", "status": "degraded_performance"}],
            "incidents": [
                {
                    "id": "inc-1",
                    "name": "API issues",
                    "status": "investigating",
                    "impact": "minor",
                    "updated_at": "2026-12-08T00:00:00Z",
                    "components": [{"name": "API Requests", "status": "degraded_performance"}],
                }
            ],
        }

        def fake_fetch(provider: object, timeout: float = 2.0) -> object:
            pid = getattr(provider, "id", "")
            if pid == "github":
                return outage
            return healthy

        with patch("agent_outage_guard.status.fetch_provider_feed", side_effect=fake_fetch):
            code, out, err = run_cli("status", "--json", "--degraded-only", "github", "npm")
            self.assertEqual((code, err), (2, ""))
            data = json.loads(out)
            self.assertEqual(data["state"], "outage")
            self.assertEqual(
                data["providers"],
                [
                    {
                        "id": "github",
                        "state": "outage",
                        "status_url": "https://www.githubstatus.com",
                        "impact": "minor",
                        "components": ["API Requests"],
                    }
                ],
            )
            self.assertNotIn("API issues", out)

            code, out, err = run_cli("status", "--degraded-only", "npm")
            self.assertEqual((code, out, err), (0, "", ""))

            code, out, err = run_cli("status", "--json", "npm")
            self.assertEqual((code, err), (0, ""))
            data = json.loads(out)
            self.assertEqual(data["state"], "healthy")
            self.assertEqual([p["id"] for p in data["providers"]], ["npm"])

            code, out, err = run_cli("status", "--json", "no-such-provider")
            self.assertEqual((code, err), (1, ""))
            self.assertEqual(json.loads(out), {"state": "error", "providers": []})

    def test_fast_hook_path_skips_heavy_imports_on_noops(self) -> None:
        from agent_outage_guard.cli import _can_skip_hook_fast, _fast_cache_dir
        from agent_outage_guard.storage import default_cache_dir

        self.assertEqual(_fast_cache_dir(), default_cache_dir())
        self.assertTrue(
            _can_skip_hook_fast(
                {
                    "hook_event_name": "PostToolUse",
                    "tool_name": "Bash",
                    "tool_input": {"command": "ls -la"},
                    "tool_response": "README.md\n",
                },
                "codex",
            )
        )
        self.assertTrue(
            _can_skip_hook_fast(
                {
                    "hook_event_name": "PostToolUse",
                    "tool_name": "Bash",
                    "tool_input": {"command": "git push"},
                    "tool_response": {"exitCode": 0, "stdout": "HTTP 503"},
                },
                "codex",
            )
        )
        self.assertFalse(
            _can_skip_hook_fast(
                {
                    "hook_event_name": "PostToolUse",
                    "tool_name": "Bash",
                    "tool_input": {"command": "git push"},
                    "tool_response": "fatal: The requested URL returned error:  507",
                },
                "codex",
            )
        )
        # Malformed unhashable event types must fail open with {}.
        with patch("sys.stdin", StringIO('{"hookEventName": ["bad"]}')):
            self.assertEqual(run_cli("hook", "--client", "auto"), (0, "{}\n", ""))

        # Antigravity PostToolUse fast-skips simple local-only shell commands but not watched/chained ones.
        self.assertTrue(
            _can_skip_hook_fast(
                {
                    "hookEventName": "PostToolUse",
                    "toolCall": {"name": "run_command", "args": {"CommandLine": "ls -la"}},
                },
                "antigravity",
            )
        )
        self.assertFalse(
            _can_skip_hook_fast(
                {
                    "hookEventName": "PostToolUse",
                    "toolCall": {
                        "name": "run_command",
                        "args": {"CommandLine": "ls -la && git push"},
                    },
                },
                "antigravity",
            )
        )

    def test_doctor_warns_on_unsupported_user_provider_format(self) -> None:
        with TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "providers.json"
            cfg.write_text(
                json.dumps(
                    {
                        "providers": [
                            {
                                "id": "stripe-custom",
                                "name": "Stripe",
                                "status_url": "https://status.stripe.com",
                                "format": "stripe",
                                "commands": ["stripe"],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            with (
                patch.dict(
                    os.environ,
                    {
                        "AGENT_OUTAGE_GUARD_CONFIG": str(cfg),
                        "CODEX_HOME": tmp,
                    },
                ),
                patch("agent_outage_guard.installer._is_windows", return_value=False),
            ):
                install_codex(base_command=f'"{sys.executable}" -m agent_outage_guard.cli')
                code, out, _ = run_cli("doctor", "--client", "codex")
                self.assertEqual(code, 1)
                self.assertIn("unsupported format 'stripe'", out)
                self.assertIn("statuspage_v2", out)

    def test_doctor_warns_when_disabled_env_is_set(self) -> None:
        with (
            TemporaryDirectory() as tmp,
            patch.dict(
                os.environ,
                {"CODEX_HOME": tmp, "AGENT_OUTAGE_GUARD_DISABLED": "1"},
            ),
            patch("agent_outage_guard.installer._is_windows", return_value=False),
        ):
            install_codex(base_command=f'"{sys.executable}" -m agent_outage_guard.cli')
            code, out, _ = run_cli("doctor", "--client", "codex")
            self.assertEqual(code, 1)
            self.assertIn("AGENT_OUTAGE_GUARD_DISABLED is set", out)

    def test_cache_clear_removes_owned_cache_without_uninstalling(self) -> None:
        from agent_outage_guard.storage import ensure_cache_root, record_provider_failure

        with (
            TemporaryDirectory() as tmp,
            patch.dict(os.environ, {"AGENT_OUTAGE_GUARD_CACHE_DIR": str(Path(tmp) / "cache")}),
        ):
            cache = Path(tmp) / "cache"
            self.assertTrue(ensure_cache_root(cache))
            record_provider_failure(cache, "github:api.github.com")
            code, out, err = run_cli("cache", "clear", "--dry-run")
            self.assertEqual((code, err), (0, ""))
            self.assertIn("Would clear", out)
            self.assertTrue(cache.exists())
            code, out, err = run_cli("cache", "clear")
            self.assertEqual((code, err), (0, ""))
            self.assertIn("Cleared", out)
            self.assertFalse(cache.exists())

    def test_run_wraps_command_preserves_exit_code_and_prints_notice(self) -> None:
        code, out, err = run_cli("run", "--", sys.executable, "-c", "print('hello')")
        self.assertEqual((code, out.replace("\r\n", "\n"), err), (0, "hello\n", ""))

        with patch(
            "agent_outage_guard.hooks.evaluate_command_failure",
            return_value="[agent-outage-guard] Active external outage reported on GitHub",
        ) as eval_mock:
            code, out, err = run_cli(
                "run",
                "--",
                sys.executable,
                "-c",
                "import sys; print('HTTP 503', file=sys.stderr); sys.exit(7)",
            )
            self.assertEqual(code, 7)
            self.assertIn("HTTP 503", err)
            self.assertIn("Active external outage reported on GitHub", err)
            eval_mock.assert_called_once()

        code, _, err = run_cli("run", "--", "definitely-missing-binary-aog-xyz")
        self.assertEqual(code, 127)
        self.assertIn("command not found", err)

    def test_wait_recovers_after_outage_and_times_out_with_exit_2(self) -> None:
        outage = {
            "status": {"indicator": "minor"},
            "components": [{"name": "API Requests", "status": "degraded_performance"}],
            "incidents": [
                {
                    "id": "inc-1",
                    "name": "API issues",
                    "status": "investigating",
                    "impact": "minor",
                    "updated_at": "2026-12-08T00:00:00Z",
                    "components": [{"name": "API Requests", "status": "degraded_performance"}],
                }
            ],
        }
        healthy = {"status": {"indicator": "none"}, "components": [], "incidents": []}
        seq = iter([outage, healthy])

        with (
            patch(
                "agent_outage_guard.status.fetch_provider_feed",
                side_effect=lambda *_a, **_k: next(seq),
            ),
            patch("time.sleep"),
        ):
            code, out, err = run_cli("wait", "--timeout", "10", "--interval", "1", "github")
            self.assertEqual(code, 0)
            self.assertIn("OK: GitHub clear", out)
            self.assertIn("Waiting for GitHub", err)

        with patch("agent_outage_guard.status.fetch_provider_feed", return_value=outage):
            code, out, err = run_cli("wait", "--timeout", "0", "--json", "github")
            self.assertEqual((code, err), (2, ""))
            data = json.loads(out)
            self.assertEqual(data["state"], "outage")
            self.assertEqual(data["providers"][0]["id"], "github")

        # Misspelled provider IDs fail with exit 1 instead of silently returning healthy.
        code, out, err = run_cli("wait", "github", "cloudflre")
        self.assertEqual(code, 1)
        self.assertIn("Unknown provider", err)
        code, out, err = run_cli("wait", "--json", "githbu")
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(json.loads(out), {"state": "error", "providers": []})
