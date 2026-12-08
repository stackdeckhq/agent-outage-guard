import os
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from agent_outage_guard.cli import main
from agent_outage_guard.storage import ensure_cache_root, record_provider_failure, sweep_cooldowns


class CooldownSweepTests(unittest.TestCase):
    @unittest.skipUnless(os.scandir in os.supports_fd, "directory descriptor support required")
    def test_sweep_is_bounded_and_gated_and_keeps_fresh_markers(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "cache"
            self.assertTrue(ensure_cache_root(root))
            session = root / "seen" / ("0" * 16)
            session.mkdir(parents=True)
            now = time.time()
            old = now - 8 * 86400
            expired = []
            for i in range(100):
                marker = session / f"{i:016x}.seen"
                marker.touch()
                os.utime(marker, (old, old))
                expired.append(marker)
            fresh = session / "ffffffffffffffff.seen"
            fresh.touch()
            cutoff = session / "eeeeeeeeeeeeeeee.seen"
            cutoff.touch()
            os.utime(cutoff, (now - 7 * 86400, now - 7 * 86400))
            sweep_cooldowns(root, now=now)
            removed = sum(not path.exists() for path in expired)
            self.assertGreater(removed, 0)
            self.assertLessEqual(removed, 64)
            self.assertTrue(fresh.exists())
            self.assertTrue(cutoff.exists())
            sweep_cooldowns(root, now=now + 10)
            self.assertEqual(sum(not path.exists() for path in expired), removed)

    @unittest.skipUnless(os.scandir in os.supports_fd, "directory descriptor support required")
    def test_sweep_never_follows_symlinked_state_or_markers(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "cache"
            self.assertTrue(ensure_cache_root(root))
            outside = Path(tmp) / "outside"
            outside.mkdir()
            recent = time.time()
            old = recent - 8 * 86400
            target = outside / "1111111111111111.seen"
            target.touch()
            os.utime(target, (old, old))
            seen = root / "seen"
            seen.mkdir()
            (seen / "0000000000000000").symlink_to(outside, target_is_directory=True)
            session = seen / "2222222222222222"
            session.mkdir()
            link = session / target.name
            link.symlink_to(target)
            sweep_cooldowns(root, now=recent)
            self.assertTrue(link.is_symlink())
            self.assertTrue(target.exists())

    @unittest.skipUnless(os.name == "posix", "POSIX permissions required")
    def test_record_provider_failure_never_chmods_symlink_target(self) -> None:
        import stat

        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "cache"
            self.assertTrue(ensure_cache_root(root))
            outside = Path(tmp) / "outside"
            outside.mkdir(mode=0o755)
            os.chmod(outside, 0o755)
            (root / "failures").symlink_to(outside, target_is_directory=True)
            self.assertEqual(record_provider_failure(root, "github:api.github.com"), 1)
            self.assertEqual(stat.S_IMODE(outside.lstat().st_mode), 0o755)
            self.assertEqual(list(outside.iterdir()), [])


class PurgeTests(unittest.TestCase):
    def run_purge(self, root: Path, *args: str) -> tuple[int, str]:
        output = StringIO()
        with (
            patch.dict(
                os.environ,
                {
                    "AGENT_OUTAGE_GUARD_CACHE_DIR": str(root),
                    "CLAUDE_CONFIG_DIR": str(root.parent / "isolated-claude"),
                },
            ),
            redirect_stdout(output),
            redirect_stderr(output),
        ):
            code = main(["uninstall", "--client", "claude", "--purge", *args])
        return code, output.getvalue()

    def test_dry_run_lists_an_owned_cache_and_purge_removes_its_state(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "custom"
            self.assertTrue(ensure_cache_root(root))
            session = root / "seen" / "0123456789abcdef"
            session.mkdir(parents=True)
            (session / "0123456789abcdef.seen").touch()
            (root / "pending").mkdir()
            self.assertEqual(record_provider_failure(root, "github"), 1)
            code, out = self.run_purge(root, "--dry-run")
            self.assertEqual(code, 0, out)
            self.assertIn(str(root), out)
            self.assertTrue(root.exists())
            code, out = self.run_purge(root)
            self.assertEqual(code, 0, out)
            self.assertFalse(root.exists())

    def test_purge_refuses_unowned_or_mixed_content_and_symlinks(self) -> None:
        with TemporaryDirectory() as tmp:
            outside = Path(tmp) / "existing"
            outside.mkdir()
            self.assertEqual(self.run_purge(outside)[0], 1)
            self.assertTrue(outside.exists())
            root = Path(tmp) / "owned"
            self.assertTrue(ensure_cache_root(root))
            personal = root / "notes.txt"
            personal.write_text("keep", encoding="utf-8")
            self.assertEqual(self.run_purge(root)[0], 1)
            self.assertEqual(personal.read_text(encoding="utf-8"), "keep")
            personal.unlink()
            try:
                (root / "seen").symlink_to(outside, target_is_directory=True)
            except OSError:
                self.skipTest("symlink creation unavailable")
            self.assertEqual(self.run_purge(root)[0], 1)
            self.assertTrue(outside.exists())
            self.assertTrue((root / "seen").is_symlink())
