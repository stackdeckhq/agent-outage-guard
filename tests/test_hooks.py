"""Tests for Claude Code, Codex, and Antigravity hook adapters."""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from agent_outage_guard.hooks import handle_hook_payload

GITHUB_OUTAGE_SUMMARY = {
    "status": {"indicator": "minor", "description": "Minor Service Outage"},
    "incidents": [
        {
            "id": "inc-gh-actions",
            "name": "Disruption with GitHub Actions",
            "status": "investigating",
            "impact": "minor",
            "updated_at": "2026-12-07T19:32:00Z",
            "components": [{"name": "Actions", "status": "degraded_performance"}],
        }
    ],
    "components": [{"name": "Actions", "status": "degraded_performance"}],
}

NPM_OUTAGE_SUMMARY = {
    "status": {"indicator": "minor", "description": "Minor Service Outage"},
    "incidents": [
        {
            "id": "inc-npm-install",
            "name": "npm registry degraded",
            "status": "investigating",
            "impact": "minor",
            "updated_at": "2026-12-07T19:32:00Z",
            "components": [{"name": "Package installation", "status": "degraded_performance"}],
        }
    ],
    "components": [{"name": "Package installation", "status": "degraded_performance"}],
}

HEALTHY_SUMMARY = {
    "status": {"indicator": "none", "description": "All Systems Operational"},
    "incidents": [],
    "components": [],
}


class AgentCooldownTests(unittest.TestCase):
    def test_claude_cooldown_is_scoped_to_agent_when_present(self) -> None:
        payload = {
            "hook_event_name": "PostToolUseFailure",
            "session_id": "shared",
            "tool_name": "Bash",
            "tool_input": {"command": "gh run watch 42"},
            "error": "HTTP 503 Service Unavailable from api.github.com",
        }
        for summary in (GITHUB_OUTAGE_SUMMARY, HEALTHY_SUMMARY):
            with self.subTest(summary=summary["status"]), TemporaryDirectory() as tmp:
                for fields in ({"agent_id": "agent-a"}, {"agent_id": "agent-b"}, {}):
                    first = handle_hook_payload(
                        {**payload, **fields},
                        client="claude",
                        cache_dir=Path(tmp),
                        fetcher=lambda _url, _timeout, data=summary: data,
                    )
                    repeated = handle_hook_payload(
                        {**payload, **fields},
                        client="claude",
                        cache_dir=Path(tmp),
                        fetcher=lambda _url, _timeout, data=summary: data,
                    )
                    self.assertIn("hookSpecificOutput", first)
                    self.assertEqual(repeated, {})


class McpHookTests(unittest.TestCase):
    def test_known_mcp_failures_use_provider_status(self) -> None:
        message = "HTTP 503 Service Unavailable from api.github.com"
        summary = json.loads(json.dumps(GITHUB_OUTAGE_SUMMARY).replace("Actions", "API Requests"))
        for client, fields in (
            ("claude", {"hook_event_name": "PostToolUseFailure", "error": message}),
            (
                "codex",
                {
                    "hook_event_name": "PostToolUse",
                    "tool_response": {
                        "isError": True,
                        "content": [{"type": "text", "text": message}],
                    },
                },
            ),
        ):
            with self.subTest(client=client), TemporaryDirectory() as tmp:
                outcome = handle_hook_payload(
                    {**fields, "tool_name": "mcp__GitHub__search_repositories"},
                    client=client,
                    cache_dir=Path(tmp),
                    fetcher=lambda _url, _timeout: summary,
                )
                self.assertIn("GitHub", outcome["hookSpecificOutput"]["additionalContext"])

    def test_mcp_validation_errors_and_successful_responses_never_fetch(self) -> None:
        with TemporaryDirectory() as tmp:

            def unexpected_fetch(_url: str, _timeout: float) -> dict[str, object]:
                self.fail("MCP status check ran without a known upstream failure")

            for client, fields in (
                (
                    "claude",
                    {
                        "hook_event_name": "PostToolUseFailure",
                        "error": "Validation error: bad input",
                    },
                ),
                (
                    "claude",
                    {
                        "hook_event_name": "PostToolUseFailure",
                        "error": "Error: invalid arguments: HTTP 503",
                    },
                ),
                (
                    "codex",
                    {
                        "hook_event_name": "PostToolUse",
                        "tool_response": {
                            "isError": False,
                            "content": [{"type": "text", "text": "HTTP 503 Service Unavailable"}],
                        },
                    },
                ),
                (
                    "codex",
                    {
                        "hook_event_name": "PostToolUse",
                        "tool_response": {
                            "isError": True,
                            "content": [
                                {"type": "text", "text": "JSON-RPC -32602: Invalid params"}
                            ],
                        },
                    },
                ),
                (
                    "claude",
                    {
                        "hook_event_name": "PostToolUseFailure",
                        "tool_name": "mcp__unknown__search",
                        "error": "HTTP 503 Service Unavailable",
                    },
                ),
            ):
                with self.subTest(client=client, fields=fields):
                    self.assertEqual(
                        handle_hook_payload(
                            {"tool_name": "mcp__github__search", **fields},
                            client=client,
                            cache_dir=Path(tmp),
                            fetcher=unexpected_fetch,
                        ),
                        {},
                    )


class TestHookAdapters(unittest.TestCase):
    def test_local_push_and_install_failures_stay_quiet_during_incidents(self) -> None:
        git_summary = {
            "components": [{"name": "Git Operations", "status": "degraded_performance"}],
        }
        push_errors = (
            "husky - pre-push hook exited with code 1 (error)\n"
            "error: failed to push some refs to 'github.com:x/y.git'",
            " ! [rejected] main -> main (fetch first)\nerror: failed to push some refs to ...\n"
            "hint: Updates were rejected because the remote contains work that you do not have locally.",
            "remote: error: GH006: Protected branch update failed for refs/heads/main.\n"
            " ! [remote rejected] main -> main (protected branch hook declined)",
            "remote: error: GH013: Repository rule violations found for refs/heads/x.\n"
            "remote: - Push cannot contain secrets",
            "fatal: The current branch x has no upstream branch.",
        )
        install_errors = (
            ("pnpm install", "ERR_PNPM_OUTDATED_LOCKFILE"),
            ("pnpm install", "ERR_PNPM_PEER_DEP_ISSUES"),
            ("npm install", "npm error code ERESOLVE"),
            ("npm ci", "npm error code EUSAGE"),
            ("pnpm install", "ERR_PNPM_NO_MATCHING_VERSION"),
            ("npm install", "npm error code ETARGET"),
            ("npm install", "No matching version found"),
        )
        cases = [("git push", error, git_summary) for error in push_errors]
        cases.extend((cmd, error, NPM_OUTAGE_SUMMARY) for cmd, error in install_errors)
        with TemporaryDirectory() as tmp:
            for index, (command, error, summary) in enumerate(cases):
                with self.subTest(error=error):
                    result = handle_hook_payload(
                        {
                            "hook_event_name": "PostToolUseFailure",
                            "tool_name": "Bash",
                            "tool_input": {"command": command},
                            "cwd": tmp,
                            "error": error,
                        },
                        client="claude",
                        cache_dir=Path(tmp) / str(index),
                        fetcher=lambda _url, _t, data=summary: data,
                    )
                    self.assertEqual(result, {})

    def test_outage_notice_matches_impact_and_stderr_evidence(self) -> None:
        firm = "Do not edit code to work around this provider failure"
        upstream = (
            "remote: error: GH006: Protected branch update failed\n"
            "fatal: unable to access 'https://github.com/org/repo.git/': "
            "The requested URL returned error: 503"
        )
        cases = (
            ("degraded_performance", "Exit code 1", False, True),
            ("degraded_performance", upstream, True, False),
            ("partial_outage", "Exit code 1", True, True),
            ("major_outage", "Exit code 1", True, True),
        )
        with TemporaryDirectory() as tmp:
            for index, (status, error, expected_firm, uncertain) in enumerate(cases):
                with self.subTest(status=status, error=error):
                    summary = {
                        "status": {"indicator": "minor"},
                        "components": [{"name": "Git Operations", "status": status}],
                    }
                    result = handle_hook_payload(
                        {
                            "hook_event_name": "PostToolUseFailure",
                            "tool_name": "Bash",
                            "tool_input": {"command": "git push"},
                            "cwd": tmp,
                            "error": error,
                        },
                        client="claude",
                        cache_dir=Path(tmp) / str(index),
                        fetcher=lambda _url, _t, data=summary: data,
                    )
                    notice = result["hookSpecificOutput"]["additionalContext"]
                    headline = (
                        "Degraded service reported on GitHub"
                        if status == "degraded_performance"
                        else "Active external outage reported on GitHub"
                    )
                    self.assertIn(headline, notice)
                    self.assertEqual(firm in notice, expected_firm)
                    self.assertEqual("may or may not be the cause" in notice, uncertain)
                    self.assertEqual("Read the command error first" in notice, uncertain)

    def test_claude_post_tool_use_failure_emits_additional_context_and_dedupes_session(
        self,
    ) -> None:
        with TemporaryDirectory() as tmp:
            payload = {
                "hook_event_name": "PostToolUseFailure",
                "session_id": "sess-1",
                "tool_name": "Bash",
                "tool_use_id": "toolu_123",
                "tool_input": {"command": "gh run watch 42"},
                "error": "Exit code 1\nHTTP 503 Service Unavailable from api.github.com",
            }
            out = handle_hook_payload(
                payload,
                client="claude",
                cache_dir=Path(tmp),
                fetcher=lambda _url, _t: GITHUB_OUTAGE_SUMMARY,
            )
            specific = out.get("hookSpecificOutput")
            self.assertIsInstance(specific, dict)
            self.assertEqual(specific["hookEventName"], "PostToolUseFailure")
            self.assertIn("GitHub", specific["additionalContext"])
            self.assertIn("Affected components: Actions", specific["additionalContext"])

            # Same incident in same session is suppressed during cooldown.
            second = handle_hook_payload(
                {**payload, "tool_use_id": "toolu_124"},
                client="claude",
                cache_dir=Path(tmp),
                fetcher=lambda _url, _t: GITHUB_OUTAGE_SUMMARY,
            )
            self.assertEqual(second, {})

    def test_claude_skips_interrupts_and_local_errors(self) -> None:
        called = False

        def fail_if_called(_url: str, _t: float) -> dict[str, object]:
            nonlocal called
            called = True
            return GITHUB_OUTAGE_SUMMARY

        with TemporaryDirectory() as tmp:
            interrupted = handle_hook_payload(
                {
                    "hook_event_name": "PostToolUseFailure",
                    "tool_name": "Bash",
                    "is_interrupt": True,
                    "tool_input": {"command": "gh run watch 42"},
                    "error": "interrupted",
                },
                client="claude",
                cache_dir=Path(tmp),
                fetcher=fail_if_called,
            )
            self.assertEqual(interrupted, {})
            self.assertFalse(called)

            local_type_err = handle_hook_payload(
                {
                    "hook_event_name": "PostToolUseFailure",
                    "tool_name": "Bash",
                    "tool_input": {"command": "npx tsc --noEmit"},
                    "error": "src/app.ts(10,3): error TS2322: Type 'string' is not assignable",
                },
                client="claude",
                cache_dir=Path(tmp),
                fetcher=fail_if_called,
            )
            self.assertEqual(local_type_err, {})
            self.assertFalse(called)

            ambiguous_test_fail = handle_hook_payload(
                {
                    "hook_event_name": "PostToolUseFailure",
                    "tool_name": "Bash",
                    "tool_input": {"command": "pnpm install && pnpm test"},
                    "error": "FAIL src/app.test.ts: expected 1 to equal 2",
                },
                client="claude",
                cache_dir=Path(tmp),
                fetcher=fail_if_called,
            )
            self.assertEqual(ambiguous_test_fail, {})
            self.assertFalse(called)

            # CI test failure from `gh run watch --exit-status` must not blame GitHub Actions.
            ci_test_fail = handle_hook_payload(
                {
                    "hook_event_name": "PostToolUseFailure",
                    "tool_name": "Bash",
                    "tool_input": {"command": "gh run watch 42 --exit-status"},
                    "error": "Exit code 1\nX test-unit completed with failure",
                },
                client="claude",
                cache_dir=Path(tmp),
                fetcher=fail_if_called,
            )
            self.assertEqual(ci_test_fail, {})
            self.assertFalse(called)

    def test_offline_fetch_never_claims_status_page_is_green(self) -> None:
        def offline_fetch(_url: str, _t: float) -> dict[str, object]:
            raise TimeoutError("offline")

        with TemporaryDirectory() as tmp:
            out = handle_hook_payload(
                {
                    "hook_event_name": "PostToolUseFailure",
                    "session_id": "sess-offline",
                    "tool_name": "Bash",
                    "tool_input": {"command": "git push origin main"},
                    "error": "fatal: unable to access 'https://github.com/org/repo.git/': HTTP 503 Service Unavailable",
                },
                client="claude",
                cache_dir=Path(tmp),
                fetcher=offline_fetch,
            )
            self.assertEqual(out, {})

    def test_claude_emits_suspected_lag_advisory_on_host_5xx_when_status_green(self) -> None:
        with TemporaryDirectory() as tmp:
            payload = {
                "hook_event_name": "PostToolUseFailure",
                "session_id": "sess-lag",
                "tool_name": "Bash",
                "tool_input": {"command": "gh pr view 10"},
                "error": "HTTP 503 Service Unavailable from api.github.com",
            }
            out = handle_hook_payload(
                payload,
                client="claude",
                cache_dir=Path(tmp),
                fetcher=lambda _url, _t: HEALTHY_SUMMARY,
            )
            ctx = out["hookSpecificOutput"]["additionalContext"]
            self.assertIn("api.github.com", ctx)
            self.assertIn("unconfirmed", ctx)

    def test_codex_plain_string_requires_explicit_upstream_error(self) -> None:
        called = False

        def fail_if_called(_url: str, _t: float) -> dict[str, object]:
            nonlocal called
            called = True
            return GITHUB_OUTAGE_SUMMARY

        with TemporaryDirectory() as tmp:
            # Successful stdout (even if a PR title mentions ETIMEDOUT or HTTP 503 with api.github.com) must never trigger.
            for fake_pr_list in [
                "#123 Fix HTTP 503 handling on github.com webhook\n#124 Add tests",
                "#42 Fix ETIMEDOUT handling for api.github.com",
            ]:
                ok = handle_hook_payload(
                    {
                        "hook_event_name": "PostToolUse",
                        "tool_name": "Bash",
                        "tool_input": {"command": "gh pr list"},
                        "tool_response": fake_pr_list,
                    },
                    client="codex",
                    cache_dir=Path(tmp),
                    fetcher=fail_if_called,
                )
                self.assertEqual(ok, {}, f"false trigger on {fake_pr_list!r}")
                self.assertFalse(called)

            # Explicit upstream 502 triggers cleanly.
            err = handle_hook_payload(
                {
                    "hook_event_name": "PostToolUse",
                    "session_id": "codex-1",
                    "tool_name": "Bash",
                    "tool_input": {"command": "gh run watch 9"},
                    "tool_response": "HTTP 502 Bad Gateway (https://api.github.com/repos/a/b/actions/runs/9)",
                },
                client="codex",
                cache_dir=Path(tmp),
                fetcher=lambda _url, _t: GITHUB_OUTAGE_SUMMARY,
            )
            self.assertEqual(err["hookSpecificOutput"]["hookEventName"], "PostToolUse")
            self.assertIn(
                "Affected components: Actions", err["hookSpecificOutput"]["additionalContext"]
            )

    def test_antigravity_handoff_reads_large_transcript_and_never_stores_secrets(self) -> None:
        with TemporaryDirectory() as tmp:
            transcript = Path(tmp) / "transcript.jsonl"
            big_log = "x" * 70_000
            transcript.write_text(
                json.dumps(
                    {
                        "step_index": 83,
                        "source": "TOOL",
                        "type": "GENERIC",
                        "status": "DONE",
                        "content": (
                            "Created At: 2026-12-07T21:25:43+01:00\n"
                            "Command exited with code 1.\n\n"
                            "Command output:\n"
                            f"{big_log}\n"
                            "HTTP 503 Service Unavailable from api.github.com"
                        ),
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            post_out = handle_hook_payload(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": "conv-ag-1",
                    "stepIdx": 83,
                    "transcriptPath": str(transcript),
                    "toolCall": {
                        "id": "toolu_ag_1",
                        "name": "run_command",
                        "args": {"CommandLine": "GH_TOKEN=super_secret_tok gh run watch 10"},
                    },
                    "error": "",
                },
                client="antigravity",
                cache_dir=Path(tmp),
                fetcher=lambda _url, _t: GITHUB_OUTAGE_SUMMARY,
            )
            self.assertEqual(post_out, {})

            # Pending file on disk must never contain raw command or inline token.
            pending_files = list((Path(tmp) / "pending").rglob("*.json"))
            self.assertEqual(len(pending_files), 1)
            self.assertNotIn("super_secret_tok", pending_files[0].read_text(encoding="utf-8"))

            pre_out = handle_hook_payload(
                {"hookEventName": "PreInvocation", "conversationId": "conv-ag-1"},
                client="antigravity",
                cache_dir=Path(tmp),
                fetcher=lambda _url, _t: GITHUB_OUTAGE_SUMMARY,
            )
            steps = pre_out.get("injectSteps")
            self.assertIsInstance(steps, list)
            self.assertEqual(len(steps), 1)
            self.assertIn(
                "Affected components: Actions", steps[0]["systemMessage"]["systemMessage"]
            )

            # Drained once: second PreInvocation returns empty dict.
            self.assertEqual(
                handle_hook_payload(
                    {"hookEventName": "PreInvocation", "conversationId": "conv-ag-1"},
                    client="antigravity",
                    cache_dir=Path(tmp),
                    fetcher=lambda _url, _t: GITHUB_OUTAGE_SUMMARY,
                ),
                {},
            )

    def test_antigravity_ignores_exit_code_zero_in_transcript(self) -> None:
        called = False

        def fail_if_called(_url: str, _t: float) -> dict[str, object]:
            nonlocal called
            called = True
            return GITHUB_OUTAGE_SUMMARY

        with TemporaryDirectory() as tmp:
            transcript = Path(tmp) / "transcript.jsonl"
            transcript.write_text(
                json.dumps(
                    {
                        "step_index": 12,
                        "type": "GENERIC",
                        "status": "DONE",
                        "content": "Command exited with code 0.\n\nCommand output:\nOK",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            handle_hook_payload(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": "conv-ok",
                    "stepIdx": 12,
                    "transcriptPath": str(transcript),
                    "toolCall": {
                        "name": "run_command",
                        "args": {"CommandLine": "gh run list"},
                    },
                    "error": "",
                },
                client="antigravity",
                cache_dir=Path(tmp),
                fetcher=fail_if_called,
            )
            out = handle_hook_payload(
                {"hookEventName": "PreInvocation", "conversationId": "conv-ok"},
                client="antigravity",
                cache_dir=Path(tmp),
                fetcher=fail_if_called,
            )
            self.assertEqual(out, {})
            self.assertFalse(called)


if __name__ == "__main__":
    unittest.main()
