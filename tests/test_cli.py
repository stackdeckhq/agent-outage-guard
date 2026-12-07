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
