"""Tests for idempotent hook installation, symlink safety, and uninstallation."""

from __future__ import annotations

import json
import os
import sys
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from agent_outage_guard.cli import main
from agent_outage_guard.installer import (
    TemporaryHookPathError,
    install_antigravity,
    install_claude,
    install_codex,
    resolve_hook_base_command,
    uninstall_antigravity,
    uninstall_claude,
    uninstall_codex,
)

HOOK_CMD = "python3 /opt/agent-outage-guard/bin/agent-outage-guard"


class TestInstaller(unittest.TestCase):
    def setUp(self) -> None:
        platform = patch("agent_outage_guard.installer._is_windows", return_value=False)
        platform.start()
        self.addCleanup(platform.stop)

    def test_install_adds_one_mcp_matcher_to_a_legacy_install(self) -> None:
        for client, event, shell_matcher, install, uninstall in (
            ("claude", "PostToolUseFailure", "Bash", install_claude, uninstall_claude),
            ("codex", "PostToolUse", "^Bash$", install_codex, uninstall_codex),
        ):
            with self.subTest(client=client), TemporaryDirectory() as tmp:
                config = Path(tmp) / "hooks.json"
                sibling = {"type": "command", "command": "local-check"}
                legacy = {
                    "type": "command",
                    "command": f"{HOOK_CMD} hook --client {client}",
                    "timeout": 8,
                }
                config.write_text(
                    json.dumps(
                        {
                            "hooks": {
                                event: [
                                    {"matcher": shell_matcher, "hooks": [sibling, legacy]},
                                ]
                            }
                        }
                    ),
                    encoding="utf-8",
                )
                self.assertTrue(install(config, HOOK_CMD).changed)
                groups = json.loads(config.read_text(encoding="utf-8"))["hooks"][event]
                self.assertEqual(
                    groups,
                    [
                        {"matcher": shell_matcher, "hooks": [sibling, legacy]},
                        {"matcher": "^mcp__.*$", "hooks": [legacy]},
                    ],
                )
                self.assertFalse(install(config, HOOK_CMD).changed)
                self.assertTrue(uninstall(config).changed)
                groups = json.loads(config.read_text(encoding="utf-8"))["hooks"][event]
                self.assertEqual(groups, [{"matcher": shell_matcher, "hooks": [sibling]}])

    def test_invalid_configs_are_reported_and_other_clients_still_change(self) -> None:
        with TemporaryDirectory() as tmp:
            home = Path(tmp)
            claude = home / ".claude/settings.json"
            gemini = home / ".gemini/config/hooks.json"
            codex = home / ".codex/hooks.json"
            for path in (claude, gemini, codex):
                path.parent.mkdir(parents=True)
            claude.write_text("{", encoding="utf-8")
            gemini.write_text("[]", encoding="utf-8")
            with ExitStack() as stack:
                stack.enter_context(
                    patch.dict(os.environ, {"HOME": tmp, "USERPROFILE": tmp, "CODEX_HOME": ""})
                )
                stack.enter_context(
                    patch(
                        "agent_outage_guard.installer.resolve_hook_base_command",
                        return_value=HOOK_CMD,
                    )
                )
                stack.enter_context(redirect_stdout(StringIO()))
                for operation in ("install", "uninstall"):
                    with self.subTest(operation=operation):
                        errors = StringIO()
                        with redirect_stderr(errors):
                            self.assertEqual(main([operation]), 1)
                        lines = errors.getvalue().splitlines()
                        self.assertEqual(len(lines), 2)
                        self.assertIn(str(claude.resolve()), lines[0])
                        self.assertIn(str(gemini.resolve()), lines[1])
                        self.assertEqual(claude.read_text(encoding="utf-8"), "{")
                        self.assertEqual(gemini.read_text(encoding="utf-8"), "[]")
                        data = json.loads(codex.read_text(encoding="utf-8"))
                        self.assertEqual(bool(data["hooks"]), operation == "install")

    def test_install_all_skips_missing_client_roots_and_explicit_install_creates_them(self) -> None:
        with TemporaryDirectory() as tmp, ExitStack() as stack:
            home = Path(tmp)
            codex_home = home / "custom-codex"
            stack.enter_context(
                patch.dict(
                    os.environ, {"HOME": tmp, "USERPROFILE": tmp, "CODEX_HOME": str(codex_home)}
                )
            )
            stack.enter_context(
                patch(
                    "agent_outage_guard.installer.resolve_hook_base_command", return_value=HOOK_CMD
                )
            )
            output = stack.enter_context(redirect_stdout(StringIO()))
            (home / ".gemini").mkdir()
            self.assertEqual(main(["install"]), 0)
            self.assertIn("Skipped Codex: ~/custom-codex not found", output.getvalue())
            self.assertIn("Skipped Claude Code: ~/.claude not found", output.getvalue())
            self.assertFalse(codex_home.exists())
            self.assertFalse((home / ".claude").exists())
            self.assertTrue((home / ".gemini/config/hooks.json").is_file())
            self.assertEqual(main(["install", "--client", "codex"]), 0)
            self.assertTrue((codex_home / "hooks.json").is_file())
            self.assertFalse((home / ".codex").exists())

    def test_dry_run_and_real_install_show_the_hook_commands(self) -> None:
        with TemporaryDirectory() as tmp, ExitStack() as stack:
            home = Path(tmp)
            stack.enter_context(
                patch.dict(os.environ, {"HOME": tmp, "USERPROFILE": tmp, "CODEX_HOME": ""})
            )
            stack.enter_context(
                patch(
                    "agent_outage_guard.installer.resolve_hook_base_command", return_value=HOOK_CMD
                )
            )
            clients = (
                ("claude", ".claude/settings.json", ("PostToolUseFailure (matcher: Bash)",)),
                (
                    "antigravity",
                    ".gemini/config/hooks.json",
                    ("PostToolUse (matcher: run_command)", "PreInvocation"),
                ),
                ("codex", ".codex/hooks.json", ("PostToolUse (matcher: ^Bash$)",)),
            )
            for client, relative_path, events in clients:
                with self.subTest(client=client):
                    config = home / relative_path
                    command = f"{HOOK_CMD} hook --client {client}"
                    for operation, flags in (
                        ("install", ["--dry-run"]),
                        ("install", []),
                        ("uninstall", ["--dry-run"]),
                    ):
                        output = StringIO()
                        before = config.read_bytes() if config.exists() else None
                        with redirect_stdout(output):
                            self.assertEqual(main([operation, "--client", client, *flags]), 0)
                        for event in events:
                            self.assertIn(f"{event}: {command}", output.getvalue())
                        after = config.read_bytes() if config.exists() else None
                        if flags:
                            self.assertEqual(before, after)
                        else:
                            self.assertIsNotNone(after)
                            self.assertIn(command.encode(), after)

    def test_dry_run_uninstall_shows_stored_command_and_matcher(self) -> None:
        with TemporaryDirectory() as tmp:
            config = Path(tmp) / "settings.json"
            command = "python3 /opt/old/agent-outage-guard hook --client claude"
            module_command = "/opt/guard/bin/python -m agent_outage_guard.cli hook --client claude"
            raw = json.dumps(
                {
                    "hooks": {
                        "PostToolUse": [
                            {
                                "matcher": "OldMatcher",
                                "hooks": [
                                    {"command": command},
                                    {"command": module_command},
                                    {"command": "unrelated-hook"},
                                ],
                            }
                        ]
                    },
                }
            )
            config.write_text(raw, encoding="utf-8")
            result = uninstall_claude(config, dry_run=True)
            self.assertIn(f"PostToolUse (matcher: OldMatcher): {command}", result.message)
            self.assertIn(f"PostToolUse (matcher: OldMatcher): {module_command}", result.message)
            self.assertNotIn("unrelated-hook", result.message)
            self.assertEqual(config.read_text(encoding="utf-8"), raw)

    def test_install_preserves_literal_unicode_in_settings(self) -> None:
        with TemporaryDirectory() as tmp:
            config = Path(tmp) / "settings.json"
            original = '{"label": "café ✓"}'
            config.write_text(original, encoding="utf-8")
            install_claude(config, HOOK_CMD)
            result = config.read_text(encoding="utf-8")
            self.assertIn('"label": "café ✓"', result)
            self.assertEqual(json.loads(result)["label"], "café ✓")
            self.assertEqual(config.with_suffix(".json.bak").read_text(encoding="utf-8"), original)

    def test_temporary_hook_executable_is_refused(self) -> None:
        module = "agent_outage_guard.installer"
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for folder, temp_dir in (
                ("tools", root),
                ("cache/uv/archive-v1/abc/bin", root / "other-temp"),
                (".cache/uv/builds-v0/abc/bin", root / "other-temp"),
            ):
                with self.subTest(folder=folder):
                    exe = root / folder / "agent-outage-guard"
                    exe.parent.mkdir(parents=True)
                    exe.touch()
                    with ExitStack() as stack:
                        stack.enter_context(
                            patch(f"{module}.__file__", str(root / "pkg/installer.py"))
                        )
                        stack.enter_context(
                            patch(f"{module}.tempfile.gettempdir", return_value=str(temp_dir))
                        )
                        stack.enter_context(patch.object(sys, "argv", [str(exe)]))
                        with self.assertRaisesRegex(TemporaryHookPathError, "temporary path"):
                            resolve_hook_base_command()
                        err = StringIO()
                        with (
                            patch.dict(os.environ, {"CODEX_HOME": str(root / "codex")}),
                            redirect_stderr(err),
                        ):
                            self.assertEqual(main(["install", "--client", "codex"]), 1)
                        self.assertEqual(len(err.getvalue().splitlines()), 1)
                        self.assertIn("uv tool install", err.getvalue())
                        self.assertFalse((root / "codex").exists())

        with TemporaryDirectory() as tmp:
            real_exe = Path(tmp) / "agent-outage-guard.exe"
            real_exe.write_text("", encoding="utf-8")
            with patch("agent_outage_guard.installer._is_windows", return_value=True):
                from agent_outage_guard.installer import _command_handler, hook_executable_exists

                handler = _command_handler(f'"{real_exe.as_posix()}" hook --client codex', "codex")
                encoded = str(handler["commandWindows"])
            with patch(
                "shutil.which",
                side_effect=lambda name: "powershell.exe" if "powershell" in name.lower() else None,
            ):
                self.assertTrue(hook_executable_exists(encoded))
                real_exe.unlink()
                self.assertFalse(hook_executable_exists(encoded))

    def test_claude_install_and_uninstall_preserve_siblings_and_private_backups(self) -> None:
        import stat

        with TemporaryDirectory() as tmp:
            settings = Path(tmp) / "settings.json"
            original = {
                "env": {"SECRET_KEY": "do-not-leak"},
                "hooks": {
                    "PreToolUse": [
                        {"matcher": "Bash", "hooks": [{"type": "command", "command": "guard.py"}]}
                    ],
                    "PostToolUseFailure": [
                        {
                            "matcher": "Bash",
                            "hooks": [
                                {"type": "command", "command": "custom-logger.py"},
                                {"type": "command", "command": "/old/path/agent-outage-guard hook"},
                            ],
                        }
                    ],
                },
            }
            settings.write_text(json.dumps(original, indent=2), encoding="utf-8")
            os.chmod(settings, 0o600)

            res = install_claude(settings, HOOK_CMD)
            self.assertTrue(res.changed)
            data = json.loads(settings.read_text(encoding="utf-8"))
            self.assertEqual(data["env"], {"SECRET_KEY": "do-not-leak"})
            self.assertIn("PreToolUse", data["hooks"])
            # Sibling handler sharing the Bash matcher must be preserved!
            handlers = data["hooks"]["PostToolUseFailure"][0]["hooks"]
            self.assertEqual(len(handlers), 2)
            self.assertEqual(handlers[0]["command"], "custom-logger.py")
            self.assertIn("--client claude", handlers[1]["command"])

            bak = settings.with_suffix(".json.bak")
            self.assertTrue(bak.is_file())
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.lstat(bak).st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(os.lstat(settings).st_mode), 0o600)

            # Second install is idempotent.
            res2 = install_claude(settings, HOOK_CMD)
            self.assertFalse(res2.changed)

            # Uninstall removes ONLY agent-outage-guard and keeps sibling custom-logger.py.
            un = uninstall_claude(settings)
            self.assertTrue(un.changed)
            after = json.loads(settings.read_text(encoding="utf-8"))
            remaining = after["hooks"]["PostToolUseFailure"][0]["hooks"]
            self.assertEqual(len(remaining), 1)
            self.assertEqual(remaining[0]["command"], "custom-logger.py")
            self.assertIn("PreToolUse", after["hooks"])

    def test_installer_does_not_touch_unrelated_hooks_containing_name_substring(self) -> None:
        with TemporaryDirectory() as tmp:
            settings = Path(tmp) / "settings.json"
            original = {
                "hooks": {
                    "PostToolUseFailure": [
                        {
                            "matcher": "Write",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": "/opt/hooks/agent-outage-guard-metrics",
                                }
                            ],
                        }
                    ]
                }
            }
            settings.write_text(json.dumps(original, indent=2), encoding="utf-8")

            res = install_claude(settings, HOOK_CMD)
            self.assertTrue(res.changed)
            after_install = json.loads(settings.read_text(encoding="utf-8"))
            matchers = [g["matcher"] for g in after_install["hooks"]["PostToolUseFailure"]]
            self.assertEqual(matchers, ["Write", "Bash", "^mcp__.*$"])

            un = uninstall_claude(settings)
            self.assertTrue(un.changed)
            after_uninstall = json.loads(settings.read_text(encoding="utf-8"))
            self.assertEqual(
                after_uninstall["hooks"]["PostToolUseFailure"],
                original["hooks"]["PostToolUseFailure"],
            )

    def test_installer_accepts_empty_or_whitespace_config_file(self) -> None:
        with TemporaryDirectory() as tmp:
            settings = Path(tmp) / "settings.json"
            settings.write_text("   \n", encoding="utf-8")
            res = install_claude(settings, HOOK_CMD)
            self.assertTrue(res.changed)
            data = json.loads(settings.read_text(encoding="utf-8"))
            self.assertIn("PostToolUseFailure", data["hooks"])

    def test_antigravity_install_preserves_symlinks_and_existing_hooks(self) -> None:
        with TemporaryDirectory() as tmp:
            real_file = Path(tmp) / "real-hooks.json"
            real_file.write_text(
                json.dumps({"routing-policy": {"PreToolUse": []}}, indent=2),
                encoding="utf-8",
            )
            link_path = Path(tmp) / "hooks.json"
            try:
                link_path.symlink_to(real_file)
            except OSError:
                if os.name != "nt":
                    raise
                self.skipTest("symlink creation unavailable")

            res = install_antigravity(link_path, HOOK_CMD)
            self.assertTrue(res.changed)
            # Symlink must remain a symlink!
            self.assertTrue(link_path.is_symlink())
            self.assertEqual(link_path.resolve(), real_file.resolve())

            data = json.loads(real_file.read_text(encoding="utf-8"))
            self.assertIn("routing-policy", data)
            self.assertIn("agent-outage-guard", data)
            entry = data["agent-outage-guard"]
            self.assertEqual(entry["PostToolUse"][0]["matcher"], "run_command")
            # PreInvocation must be flat (list of handler objects, not matcher groups).
            self.assertEqual(entry["PreInvocation"][0]["type"], "command")

            un = uninstall_antigravity(link_path)
            self.assertTrue(un.changed)
            self.assertTrue(link_path.is_symlink())
            after = json.loads(real_file.read_text(encoding="utf-8"))
            self.assertIn("routing-policy", after)
            self.assertNotIn("agent-outage-guard", after)

    def test_codex_install_dry_run_and_uninstall(self) -> None:
        with TemporaryDirectory() as tmp:
            hooks_file = Path(tmp) / "hooks.json"
            dry = install_codex(hooks_file, HOOK_CMD, dry_run=True)
            self.assertTrue(dry.changed)
            self.assertFalse(hooks_file.exists())

            real = install_codex(hooks_file, HOOK_CMD)
            self.assertTrue(real.changed)
            data = json.loads(hooks_file.read_text(encoding="utf-8"))
            self.assertEqual(data["hooks"]["PostToolUse"][0]["matcher"], "^Bash$")

            un = uninstall_codex(hooks_file)
            self.assertTrue(un.changed)
            after = json.loads(hooks_file.read_text(encoding="utf-8"))
            self.assertEqual(after["hooks"], {})


if __name__ == "__main__":
    unittest.main()
