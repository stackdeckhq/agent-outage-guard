import base64
import json
import os
import shlex
import sys
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from io import BytesIO, StringIO, TextIOWrapper
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from agent_outage_guard.cli import main
from agent_outage_guard.hooks import handle_hook_payload
from agent_outage_guard.installer import (
    default_claude_settings_path,
    default_codex_hooks_path,
    install_antigravity,
    install_claude,
    install_codex,
    resolve_hook_base_command,
    uninstall_antigravity,
    uninstall_claude,
    uninstall_codex,
)
from agent_outage_guard.providers import analyze_command, default_config_path
from agent_outage_guard.storage import default_cache_dir, ensure_cache_root, sweep_cooldowns


class WindowsSupportTests(unittest.TestCase):
    def test_powershell_quotes_all_single_quote_variants(self) -> None:
        quotes = "'\u2018\u2019\u201a\u201b"
        executable = f"C:\\Tools {quotes}\\agent-outage-guard.exe"
        with TemporaryDirectory() as tmp, patch("sys.platform", "win32"):
            path = Path(tmp) / "hooks.json"
            install_codex(path, shlex.quote(executable))
            hook = json.loads(path.read_text(encoding="utf-8"))["hooks"]["PostToolUse"][0]["hooks"][
                0
            ]
            script = base64.b64decode(hook["commandWindows"].split()[-1]).decode("utf-16-le")
            escaped = "".join(char * 2 for char in quotes)
            self.assertIn(f"'C:\\Tools {escaped}\\agent-outage-guard.exe'", script)

    def test_lookups_and_sweep_without_posix_open_flags(self) -> None:
        with TemporaryDirectory() as tmp, ExitStack() as flags:
            root = Path(tmp)
            (root / "package.json").write_text('{"scripts":{"deploy":"gh pr create"}}')
            (root / "deploy.sh").write_text("gh pr create\n")
            (root / ".npmrc").write_text("registry=https://registry.npmjs.org/\n")
            cache = root / "cache"
            self.assertTrue(ensure_cache_root(cache))
            (cache / "seen").mkdir()
            for flag in ("O_NONBLOCK", "O_NOFOLLOW", "O_DIRECTORY"):
                if hasattr(os, flag):
                    flags.enter_context(patch.object(os, flag))
                    delattr(os, flag)
            for command, providers in (
                ("npm install", ["npm"]),
                ("pnpm run deploy", ["github"]),
                ("gh pr create && npm run missing", ["github"]),
                ("./deploy.sh", ["github"]),
            ):
                with self.subTest(command=command):
                    analysis = analyze_command(command, cwd=str(root))
                    self.assertEqual([match.provider.id for match in analysis.matches], providers)
            sweep_cooldowns(cache)
            self.assertFalse((cache / "seen" / ".sweep").exists())

    def test_windows_hook_reads_utf8_even_with_a_different_console_encoding(self) -> None:
        payload = {"tool_input": {"command": "gh repo view café"}}
        encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        with (
            TextIOWrapper(BytesIO(encoded), encoding="ascii") as stdin,
            patch("sys.stdin", stdin),
            patch("sys.platform", "win32"),
            patch("agent_outage_guard.cli.handle_hook_payload", return_value={}) as adapter,
            redirect_stdout(StringIO()),
        ):
            self.assertEqual(main(["hook", "--client", "claude"]), 0)
        adapter.assert_called_once_with(payload, client="claude")

    def test_native_launcher_uses_the_current_interpreter(self) -> None:
        with patch("agent_outage_guard.installer._require_persistent_path"):
            tokens = shlex.split(resolve_hook_base_command())
        if Path(tokens[0]).name not in {"agent-outage-guard", "agent-outage-guard.exe"}:
            self.assertEqual(tokens[0], sys.executable)

    def test_windows_config_cache_and_client_settings_use_documented_locations(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            with (
                patch("sys.platform", "win32"),
                patch.dict(
                    os.environ,
                    {
                        "LOCALAPPDATA": str(root / "Local"),
                        "APPDATA": str(root / "Roaming"),
                        "USERPROFILE": str(root / "Profile"),
                        "AGENT_OUTAGE_GUARD_CACHE_DIR": "",
                        "AGENT_OUTAGE_GUARD_CONFIG": "",
                        "CLAUDE_CONFIG_DIR": "",
                        "CODEX_HOME": "",
                    },
                ),
            ):
                self.assertEqual(
                    default_config_path(), root / "Roaming/agent-outage-guard/providers.json"
                )
                self.assertEqual(default_cache_dir(), root / "Local/agent-outage-guard/cache")
                self.assertEqual(
                    default_claude_settings_path(), root / "Profile/.claude/settings.json"
                )
                self.assertEqual(default_codex_hooks_path(), root / "Profile/.codex/hooks.json")

    def test_windows_installer_upgrades_and_removes_legacy_registrations(self) -> None:
        executable = r"C:\Program Files\Luis' Tools\agent-outage-guard.exe"
        base = shlex.join([executable])
        for client, event, matcher, install, uninstall in (
            ("claude", "PostToolUseFailure", "Bash", install_claude, uninstall_claude),
            ("codex", "PostToolUse", "^Bash$", install_codex, uninstall_codex),
        ):
            with (
                self.subTest(client=client),
                TemporaryDirectory() as tmp,
                patch("sys.platform", "win32"),
            ):
                target = Path(tmp) / "hooks.json"
                sibling = {"type": "command", "command": "user-hook"}
                legacy = {
                    "type": "command",
                    "command": "python3 '/old dir/bin/agent-outage-guard' hook",
                }
                target.write_text(
                    json.dumps(
                        {
                            "hooks": {
                                event: [
                                    {"matcher": matcher, "hooks": [sibling, legacy]},
                                ]
                            }
                        }
                    ),
                    encoding="utf-8",
                )
                self.assertTrue(install(target, base).changed)
                groups = json.loads(target.read_text(encoding="utf-8"))["hooks"][event]
                self.assertEqual(groups[0]["hooks"][0], sibling)
                handler = groups[0]["hooks"][1]
                if client == "claude":
                    self.assertEqual(handler["command"], executable)
                    self.assertEqual(handler["args"], ["hook", "--client", "claude"])
                    self.assertIn("PowerShell", [group["matcher"] for group in groups])
                else:
                    override = handler["commandWindows"].split()
                    self.assertEqual(override[0], "powershell.exe")
                    self.assertIn("-EncodedCommand", override)
                    script = base64.b64decode(override[-1]).decode("utf-16-le")
                    self.assertIn(
                        "'C:\\Program Files\\Luis'' Tools\\agent-outage-guard.exe'", script
                    )
                    self.assertIn("'hook' '--client' 'codex'", script)
                self.assertFalse(install(target, base).changed)
                self.assertTrue(uninstall(target).changed)
                self.assertEqual(
                    json.loads(target.read_text(encoding="utf-8"))["hooks"][event],
                    [{"matcher": matcher, "hooks": [sibling]}],
                )

    def test_windows_doctor_can_resolve_native_executable_and_launcher(self) -> None:
        exe = r"C:\Tools With Spaces\agent-outage-guard.exe"
        with (
            TemporaryDirectory() as tmp,
            patch("sys.platform", "win32"),
            patch.dict(
                os.environ,
                {
                    "CLAUDE_CONFIG_DIR": str(Path(tmp) / "claude"),
                    "CODEX_HOME": str(Path(tmp) / "codex"),
                },
            ),
            patch(
                "agent_outage_guard.installer.shutil.which",
                side_effect=lambda name: name if name in {exe, "powershell.exe"} else None,
            ),
        ):
            install_claude(base_command=shlex.join([exe]))
            install_codex(base_command=shlex.join([exe]))
            out = StringIO()
            with redirect_stdout(out):
                self.assertEqual(main(["doctor"]), 0)
            self.assertIn("PASS Claude Code registered executable", out.getvalue())
            self.assertIn("PASS Codex registered executable", out.getvalue())

    def test_claude_powershell_failure_matches_windows_executable(self) -> None:
        path = Path(__file__).resolve().parent / "fixtures/github_summary_actions_outage.json"
        payload = json.loads(path.read_text(encoding="utf-8"))
        with TemporaryDirectory() as tmp, patch("sys.platform", "win32"):
            result = handle_hook_payload(
                {
                    "hook_event_name": "PostToolUseFailure",
                    "tool_name": "PowerShell",
                    "tool_input": {
                        "command": r"& 'C:\Program Files\GitHub CLI\gh.exe' run watch 5"
                    },
                    "error": "HTTP 503 Service Unavailable from api.github.com",
                },
                client="claude",
                cache_dir=Path(tmp),
                fetcher=lambda _u, _t: payload,
            )
            self.assertIn("GitHub", result["hookSpecificOutput"]["additionalContext"])

    def test_antigravity_install_refuses_unconfirmed_windows_hook_contract(self) -> None:
        with (
            TemporaryDirectory() as tmp,
            patch("sys.platform", "win32"),
            patch(
                "agent_outage_guard.cli._CLIENTS",
                {
                    "antigravity": (
                        "Antigravity",
                        lambda: Path(tmp) / "hooks.json",
                        install_antigravity,
                        uninstall_antigravity,
                    )
                },
            ),
            redirect_stderr(StringIO()) as stderr,
        ):
            self.assertEqual(main(["install", "--client", "antigravity"]), 1)
            self.assertIn("Windows", stderr.getvalue())
            self.assertFalse((Path(tmp) / "hooks.json").exists())
