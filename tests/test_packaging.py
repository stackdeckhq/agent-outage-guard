import json
import os
import re
import subprocess
import sys
import tarfile
import textwrap
import unittest
import zipfile
from importlib.resources import files
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from agent_outage_guard import __version__
from agent_outage_guard.installer import install_claude

ROOT = Path(__file__).resolve().parents[1]


class PackagingTests(unittest.TestCase):
    def test_inline_types_marker_is_shipped(self) -> None:
        self.assertTrue(files("agent_outage_guard").joinpath("py.typed").is_file())
        if dist_path := os.environ.get("AOG_TEST_DIST"):
            dist = Path(dist_path)
            (wheel,) = dist.glob("agent_outage_guard-*.whl")
            (sdist,) = dist.glob("agent_outage_guard-*.tar.gz")
            with zipfile.ZipFile(wheel) as archive:
                self.assertIn("agent_outage_guard/py.typed", archive.namelist())
            with tarfile.open(sdist) as archive:
                self.assertIn(
                    f"agent_outage_guard-{__version__}/src/agent_outage_guard/py.typed",
                    archive.getnames(),
                )

    def test_claude_plugin_uses_the_same_hooks_as_the_installer(self) -> None:
        manifest = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["name"], "agent-outage-guard")
        plugin = json.loads((ROOT / "hooks" / "hooks.json").read_text(encoding="utf-8"))
        with (
            TemporaryDirectory() as tmp,
            patch("agent_outage_guard.installer._is_windows", return_value=False),
        ):
            target = Path(tmp) / "settings.json"
            base = 'python3 "${CLAUDE_PLUGIN_ROOT}/bin/agent-outage-guard"'
            install_claude(target, base_command=base)
            self.assertEqual(plugin, json.loads(target.read_text(encoding="utf-8")))
        self.assertTrue((ROOT / "bin" / "agent-outage-guard").is_file())

    def test_metadata_uses_the_package_version(self) -> None:
        project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('dynamic = ["version"]', project)
        self.assertIn('version = {attr = "agent_outage_guard.__version__"}', project)
        self.assertNotRegex(project, r'(?m)^version\s*=\s*"')

    def test_release_tag_uses_the_package_version(self) -> None:
        workflow = ROOT / ".github" / "workflows" / "release.yml"
        if not workflow.is_file():
            self.skipTest("Release workflow is only available in a Git checkout")
        source = workflow.read_text(encoding="utf-8")
        script = re.search(r"python - <<'PY'\n(.*?)\n          PY", source, re.S)
        self.assertIsNotNone(script)
        assert script is not None
        script_text = textwrap.dedent(script[1])
        self.assertIn("version = __version__", script_text)
        for tag, expected in ((f"v{__version__}", 0), ("v0.0.0", 1)):
            with self.subTest(tag=tag):
                proc = subprocess.run(
                    [sys.executable, "-c", script_text],
                    cwd=ROOT,
                    env={**os.environ, "TAG": tag, "PYTHONPATH": str(ROOT / "src")},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, expected, proc.stderr)
