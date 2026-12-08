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

    def test_antigravity_mcp_failure_emits_outage_notice_on_pre_invocation(self) -> None:
        summary = json.loads(json.dumps(GITHUB_OUTAGE_SUMMARY).replace("Actions", "API Requests"))
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Successful MCP call writes nothing.
            handle_hook_payload(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": "ag-mcp",
                    "stepIdx": 3,
                    "toolCall": {"name": "mcp_github_search_repositories", "args": {}},
                },
                client="antigravity",
                cache_dir=root,
            )
            self.assertEqual(list((root / "pending").rglob("*.json")), [])

            # Upstream failure on known MCP server queues and emits on PreInvocation.
            handle_hook_payload(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": "ag-mcp",
                    "stepIdx": 4,
                    "error": "HTTP 503 Service Unavailable from api.github.com",
                    "toolCall": {"name": "mcp_github_search_repositories", "args": {}},
                },
                client="antigravity",
                cache_dir=root,
            )
            result = handle_hook_payload(
                {"hookEventName": "PreInvocation", "conversationId": "ag-mcp"},
                client="antigravity",
                cache_dir=root,
                fetcher=lambda _url, _timeout: summary,
            )
            self.assertIn("GitHub", result["injectSteps"][0]["systemMessage"]["systemMessage"])

            # Single-underscore prefix requires error host and ignores empty tool suffixes
            # so an unregistered mcp_github_enterprise_search cannot falsely blame public GitHub.
            for tool_name, err_text in (
                ("mcp_github_", "HTTP 503 Service Unavailable from api.github.com"),
                ("mcp_github_enterprise_search", "HTTP 503 Service Unavailable"),
                (
                    "mcp_github_enterprise_search",
                    "HTTP 503 Service Unavailable from ghe.corp.example",
                ),
            ):
                handle_hook_payload(
                    {
                        "hookEventName": "PostToolUse",
                        "conversationId": "ag-mcp-enterprise",
                        "stepIdx": 5,
                        "error": err_text,
                        "toolCall": {"name": tool_name, "args": {}},
                    },
                    client="antigravity",
                    cache_dir=root,
                )
            self.assertEqual(
                handle_hook_payload(
                    {"hookEventName": "PreInvocation", "conversationId": "ag-mcp-enterprise"},
                    client="antigravity",
                    cache_dir=root,
                    fetcher=lambda _url, _timeout: summary,
                ),
                {},
            )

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
            # Both timeouts and 5xx responses stay silent when the status feed is unreachable
            # (for example, offline or behind a broken HTTPS_PROXY returning 502/503).
            for sid, err in (
                (
                    "sess-offline-timeout",
                    "fatal: unable to access 'https://github.com/org/repo.git/': Connection timed out",
                ),
                (
                    "sess-offline-503",
                    "fatal: unable to access 'https://github.com/org/repo.git/': HTTP 503 Service Unavailable",
                ),
            ):
                out = handle_hook_payload(
                    {
                        "hook_event_name": "PostToolUseFailure",
                        "session_id": sid,
                        "tool_name": "Bash",
                        "tool_input": {"command": "git push origin main"},
                        "error": err,
                    },
                    client="claude",
                    cache_dir=Path(tmp),
                    fetcher=offline_fetch,
                )
                self.assertEqual(out, {})

    def test_repeated_upstream_failures_escalate_to_correlated_notice(self) -> None:
        with TemporaryDirectory() as tmp:
            payload = {
                "hook_event_name": "PostToolUseFailure",
                "session_id": "sess-cluster",
                "tool_name": "Bash",
                "tool_input": {"command": "gh pr view 10"},
                "error": "HTTP 503 Service Unavailable from api.github.com",
            }
            first = handle_hook_payload(
                payload,
                client="claude",
                cache_dir=Path(tmp),
                fetcher=lambda _u, _t: HEALTHY_SUMMARY,
            )
            self.assertIn(
                "Possible upstream transport or 5xx error",
                first["hookSpecificOutput"]["additionalContext"],
            )

            # Second failure respects cooldown (allows the one retry suggested above).
            second = handle_hook_payload(
                payload,
                client="claude",
                cache_dir=Path(tmp),
                fetcher=lambda _u, _t: HEALTHY_SUMMARY,
            )
            self.assertEqual(second, {})

            # Third failure within the window escalates once to a correlated notice.
            third = handle_hook_payload(
                payload,
                client="claude",
                cache_dir=Path(tmp),
                fetcher=lambda _u, _t: HEALTHY_SUMMARY,
            )
            ctx = third["hookSpecificOutput"]["additionalContext"]
            self.assertIn("Repeated upstream errors from api.github.com", ctx)
            self.assertIn("3 failures in the last 10 minutes", ctx)
            self.assertIn("possible unreported outage", ctx)

            # Fourth failure stays quiet under the escalated provider cluster cooldown.
            fourth = handle_hook_payload(
                payload,
                client="claude",
                cache_dir=Path(tmp),
                fetcher=lambda _u, _t: HEALTHY_SUMMARY,
            )
            self.assertEqual(fourth, {})

    def test_strict_upstream_lines_cover_git_remote_aws_and_pip_formats(self) -> None:
        from agent_outage_guard.providers import DEFAULT_PROVIDERS
        from agent_outage_guard.status import classify_error_evidence

        by_id = {p.id: p for p in DEFAULT_PROVIDERS}
        for pid, text in (
            ("github", "remote: Internal Server Error from github.com"),
            (
                "aws",
                "An error occurred (ServiceUnavailable) when calling S3 on s3.amazonaws.com: Service Unavailable",
            ),
            (
                "pypi",
                "WARNING: Retrying (Retry(total=1)) after connection broken by 'ReadTimeoutError': Connection timed out on pypi.org",
            ),
        ):
            with self.subTest(provider=pid):
                ev = classify_error_evidence(text, by_id[pid])
                self.assertEqual(ev.kind, "upstream")
                self.assertTrue(ev.strict_upstream)
                self.assertIsNotNone(ev.matched_host)

        # Non-GitHub providers also detect foreign-only error hosts.
        cf_ev = classify_error_evidence(
            "HTTP 503 Service Unavailable from https://private.corp.example/api",
            by_id["cloudflare"],
        )
        self.assertTrue(cf_ev.foreign_host_only)

    def test_antigravity_transcript_reader_caps_read_at_2_mib_and_skips_symlinks(self) -> None:
        from agent_outage_guard.hooks import (
            _TRANSCRIPT_MAX_TAIL_BYTES,
            _read_antigravity_step_from_transcript,
        )

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            transcript = root / "transcript.jsonl"
            filler = json.dumps({"step_index": 1, "content": "x" * 4096}) + "\n"
            repeats = (_TRANSCRIPT_MAX_TAIL_BYTES // len(filler)) + 32
            tail_row = (
                json.dumps(
                    {
                        "step_index": 999,
                        "content": "Command exited with code 1.\nHTTP 503 from api.github.com",
                    }
                )
                + "\n"
            )
            transcript.write_text(filler * repeats + tail_row, encoding="utf-8")
            failed, content = _read_antigravity_step_from_transcript(str(transcript), 999)
            self.assertTrue(failed)
            self.assertIn("HTTP 503 from api.github.com", content)

            link = root / "link.jsonl"
            try:
                link.symlink_to(transcript)
            except OSError:
                return
            self.assertEqual(_read_antigravity_step_from_transcript(str(link), 999), (False, ""))

    def test_severity_escalation_from_minor_to_major_bypasses_minor_cooldown(self) -> None:
        minor = json.loads(json.dumps(GITHUB_OUTAGE_SUMMARY))
        major = json.loads(json.dumps(GITHUB_OUTAGE_SUMMARY))
        major["status"]["indicator"] = "major"
        major["incidents"][0]["impact"] = "major"
        major["components"][0]["status"] = "partial_outage"
        payload = {
            "hook_event_name": "PostToolUseFailure",
            "session_id": "sess-escalate",
            "tool_name": "Bash",
            "tool_input": {"command": "gh run list"},
            "error": "HTTP 503 Service Unavailable from api.github.com",
        }
        with TemporaryDirectory() as tmp:
            first = handle_hook_payload(
                payload, client="claude", cache_dir=Path(tmp), fetcher=lambda _u, _t: minor
            )
            self.assertIn("Degraded service", first["hookSpecificOutput"]["additionalContext"])
            # Expire the 3-minute feed cache while keeping the 15-minute session cooldown intact.
            for cache_file in Path(tmp).glob("status-*.json"):
                cache_file.unlink()
            escalated = handle_hook_payload(
                payload, client="claude", cache_dir=Path(tmp), fetcher=lambda _u, _t: major
            )
            self.assertIn(
                "Active external outage", escalated["hookSpecificOutput"]["additionalContext"]
            )

    def test_codex_mcp_supports_camelcase_tool_response_and_extended_error_codes(self) -> None:
        summary = json.loads(json.dumps(GITHUB_OUTAGE_SUMMARY).replace("Actions", "API Requests"))
        with TemporaryDirectory() as tmp:
            out = handle_hook_payload(
                {
                    "hook_event_name": "PostToolUse",
                    "tool_name": "mcp__github__search_repositories",
                    "toolResponse": {
                        "isError": True,
                        "content": [{"type": "text", "text": "JSON-RPC -32603 internal error"}],
                    },
                },
                client="codex",
                cache_dir=Path(tmp),
                fetcher=lambda _u, _t: summary,
            )
            self.assertIn("GitHub", out["hookSpecificOutput"]["additionalContext"])

        from agent_outage_guard.providers import DEFAULT_PROVIDERS
        from agent_outage_guard.status import classify_error_evidence

        cf = next(p for p in DEFAULT_PROVIDERS if p.id == "cloudflare")
        for text in (
            "HTTP/2 522 Origin Connection Time-out from api.cloudflare.com",
            "HTTP 529 Overloaded from api.cloudflare.com",
            "TypeError: fetch failed: UND_ERR_CONNECT_TIMEOUT to api.cloudflare.com",
            'Get "https://api.cloudflare.com/client/v4": unexpected EOF',
        ):
            with self.subTest(text=text):
                self.assertEqual(classify_error_evidence(text, cf).kind, "upstream")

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
