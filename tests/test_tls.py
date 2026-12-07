import json
import os
import ssl
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.client import HTTPMessage
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

from agent_outage_guard.cli import main
from agent_outage_guard.providers import DEFAULT_PROVIDERS
from agent_outage_guard.status import check_provider_result, fetch_json, verify_provider_live

GITHUB = DEFAULT_PROVIDERS[0]


class TLSConfigurationTests(unittest.TestCase):
    def fake_https_response(self, connection: MagicMock) -> None:
        response = connection.return_value.getresponse.return_value
        response.status = 200
        response.code = 200
        response.reason = "OK"
        response.msg = HTTPMessage()
        response.info.return_value = response.msg
        response.__enter__.return_value = response
        response.geturl.return_value = GITHUB.summary_url
        response.read.return_value = b'{"status": {}, "components": [], "incidents": []}'

    def test_urllib_applies_https_proxy_and_no_proxy(self) -> None:
        for env, target, tunnel in (
            ({"HTTPS_PROXY": "http://upper.example:8123"}, "upper.example:8123", True),
            (
                {
                    "HTTPS_PROXY": "http://upper.example:8123",
                    "https_proxy": "http://lower.example:8124",
                },
                "lower.example:8124",
                True,
            ),
            (
                {"HTTPS_PROXY": "http://upper.example:8123", "NO_PROXY": ".githubstatus.com"},
                "www.githubstatus.com",
                False,
            ),
        ):
            with (
                self.subTest(env=env),
                patch.dict(os.environ, env, clear=True),
                patch("http.client.HTTPSConnection") as connection,
            ):
                self.fake_https_response(connection)
                fetch_json(GITHUB.summary_url)
                self.assertEqual(connection.call_args.args[0], target)
                self.assertEqual(connection.return_value.set_tunnel.called, tunnel)

    def test_tool_bundle_takes_precedence_and_standard_bundle_is_the_fallback(self) -> None:
        with TemporaryDirectory() as temp:
            standard = Path(temp) / "standard.pem"
            custom = Path(temp) / "custom.pem"
            standard.touch()
            custom.touch()
            for expected, env in (
                (
                    custom,
                    {"SSL_CERT_FILE": str(standard), "AGENT_OUTAGE_GUARD_CA_BUNDLE": str(custom)},
                ),
                (standard, {"SSL_CERT_FILE": str(standard)}),
            ):
                with (
                    patch.dict(os.environ, env, clear=True),
                    patch(
                        "ssl.create_default_context",
                        return_value=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT),
                    ) as context,
                    patch("http.client.HTTPSConnection") as connection,
                ):
                    self.fake_https_response(connection)
                    fetch_json(GITHUB.summary_url)
                    context.assert_called_once_with(cafile=str(expected))
                    used = connection.call_args.kwargs["context"]
                    self.assertEqual(used.verify_mode, ssl.CERT_REQUIRED)
                    self.assertTrue(used.check_hostname)

    def test_proxy_cannot_redirect_the_feed_outside_its_https_origin(self) -> None:
        for target in (
            "http://www.githubstatus.com/api/v2/summary.json",
            "https://fake-user:fake-pass@different.example/summary.json",
        ):
            with (
                self.subTest(target=target),
                patch.dict(os.environ, {"HTTPS_PROXY": "http://proxy.example:8123"}, clear=True),
                patch("http.client.HTTPSConnection") as connection,
            ):
                self.fake_https_response(connection)
                response = connection.return_value.getresponse.return_value
                response.status = response.code = 302
                response.msg["Location"] = target
                with self.assertRaisesRegex(ValueError, "outside trusted origin") as failure:
                    fetch_json(GITHUB.summary_url)
                self.assertNotIn("fake-pass", str(failure.exception))
                self.assertEqual(connection.call_count, 1)

    def test_bad_bundle_keeps_hook_silent_even_with_cached_outage(self) -> None:
        sample = Path(__file__).resolve().parent / "fixtures" / "github_summary_actions_outage.json"
        outage = json.loads(sample.read_text(encoding="utf-8"))
        with TemporaryDirectory() as temp:
            root = Path(temp)
            with patch.dict(os.environ, {"SSL_CERT_FILE": "", "AGENT_OUTAGE_GUARD_CA_BUNDLE": ""}):
                check_provider_result(GITHUB, cache_dir=root, fetcher=lambda _u, _t: outage)
            broken = root / "broken.pem"
            broken.write_text("no CA certificates", encoding="utf-8")
            for path in (root / "missing.pem", broken):
                out, err = StringIO(), StringIO()
                payload = json.dumps(
                    {
                        "hook_event_name": "PostToolUseFailure",
                        "tool_name": "Bash",
                        "tool_input": {"command": "gh run watch 5"},
                        "error": "HTTP 503 Service Unavailable from api.github.com",
                    }
                )
                with (
                    patch.dict(
                        os.environ,
                        {
                            "AGENT_OUTAGE_GUARD_CACHE_DIR": str(root),
                            "AGENT_OUTAGE_GUARD_CA_BUNDLE": str(path),
                            "AGENT_OUTAGE_GUARD_DEBUG": "1",
                            "CLAUDE_CONFIG_DIR": str(root / "claude"),
                        },
                    ),
                    patch("sys.stdin", StringIO(payload)),
                    patch("http.client.HTTPSConnection") as connection,
                    redirect_stdout(out),
                    redirect_stderr(err),
                ):
                    self.assertEqual(main(["hook", "--client", "claude"]), 0)
                    self.assertEqual(out.getvalue(), "{}\n")
                    self.assertIn("AGENT_OUTAGE_GUARD_CA_BUNDLE", err.getvalue())
                    connection.assert_not_called()
                    self.assertEqual(main(["doctor", "--client", "claude"]), 1)
                    self.assertIn("FAIL CA bundle", out.getvalue())

    def test_verification_errors_do_not_include_proxy_userinfo(self) -> None:
        def failed_fetch(_url: str, _timeout: float) -> object:
            raise ValueError("Unable to connect to https://proxy-user:proxy-pass@proxy.example:443")

        result = verify_provider_live(GITHUB, fetcher=failed_fetch)
        self.assertFalse(result.ok)
        self.assertIn("https://proxy.example:443", result.error)
        self.assertNotIn("proxy-user", result.error)
        self.assertNotIn("proxy-pass", result.error)
