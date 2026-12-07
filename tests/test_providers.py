"""Tests for provider registry, safe shell parsing, and command matching."""

from __future__ import annotations

import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from agent_outage_guard.providers import (
    DEFAULT_PROVIDERS,
    SUPPORTED_FORMATS,
    analyze_command,
    derive_summary_url,
    is_valid_https_url,
    load_bundled_providers,
    load_providers,
    match_command,
)


class TestProviderMatching(unittest.TestCase):
    def test_package_and_python_wrappers_match_the_delegated_cli(self) -> None:
        for command, expected in (
            ("pnpm wrangler deploy", "cloudflare"),
            ("pnpm exec wrangler deploy", "cloudflare"),
            ("pnpm dlx wrangler deploy", "cloudflare"),
            ("npx vercel deploy", "vercel"),
            ("bunx vercel deploy", "vercel"),
            ("uv run --no-sync vercel deploy", "vercel"),
            ("uvx --from vercel vercel deploy", "vercel"),
            ("poetry run vercel deploy", "vercel"),
        ):
            with self.subTest(command=command):
                self.assertIn(expected, {m.provider.id for m in match_command(command)})

    def test_package_scripts_support_one_nested_lookup_and_preserve_ambiguity(self) -> None:
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "package.json"
            path.write_text(
                json.dumps(
                    {
                        "scripts": {
                            "ship": "pnpm run deploy",
                            "deploy": "wrangler deploy",
                            "deep": "pnpm run ship",
                            "loop": "pnpm run loop",
                            "mixed": "pnpm test && wrangler deploy",
                            "install": "vercel deploy",
                        }
                    }
                ),
                encoding="utf-8",
            )
            for command in (
                "pnpm ship",
                "pnpm run ship",
                "npm run ship",
                "yarn run ship",
                "bun run ship",
            ):
                with self.subTest(command=command):
                    self.assertEqual(
                        [m.provider.id for m in match_command(command, cwd=tmp)], ["cloudflare"]
                    )
            for command in ("pnpm run loop", "pnpm run deep", "npm run missing"):
                self.assertEqual(match_command(command, cwd=tmp), [])
            self.assertEqual(
                [m.provider.id for m in match_command("pnpm install", cwd=tmp)], ["npm"]
            )
            self.assertTrue(analyze_command("npm run mixed", cwd=tmp).is_ambiguous_chain)
            path.unlink()
            self.assertEqual(match_command("pnpm ship", cwd=tmp), [])
            for invalid in ("{", " " * 70_000 + '{"scripts":{"ship":"wrangler deploy"}}'):
                path.write_text(invalid, encoding="utf-8")
                self.assertEqual(match_command("pnpm ship", cwd=tmp), [])

    def test_make_and_shell_scripts_use_bounded_static_reads(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            root.joinpath("Makefile").write_text(
                "ship: prep\n\t@wrangler deploy\nother:\n\tvercel deploy\n",
                encoding="utf-8",
            )
            self.assertEqual(
                [m.provider.id for m in match_command("make ship", cwd=tmp)], ["cloudflare"]
            )
            self.assertEqual(match_command("make prep", cwd=tmp), [])
            scripts = root / "scripts"
            scripts.mkdir()
            script = scripts / "ship.sh"
            script.write_text("#!/bin/sh\nwrangler deploy\n", encoding="utf-8")
            for command in ("./scripts/ship.sh", "bash scripts/ship.sh", "sh ./scripts/ship.sh"):
                self.assertEqual(
                    [m.provider.id for m in match_command(command, cwd=tmp)], ["cloudflare"]
                )
            script.write_text("#" + " " * 70_000 + "\nwrangler deploy\n", encoding="utf-8")
            self.assertEqual(match_command("./scripts/ship.sh", cwd=tmp), [])
            root.joinpath("Makefile").write_text(
                "#" * 70_000 + "\nship:\n\twrangler deploy\n", encoding="utf-8"
            )
            self.assertEqual(match_command("make ship", cwd=tmp), [])
            self.assertEqual(match_command("bash missing.sh", cwd=tmp), [])

    def test_custom_docker_registries_are_not_docker_hub(self) -> None:
        for command in (
            "docker pull registry.example.com/org/app",
            "docker push localhost:5000/app",
            "docker manifest inspect registry.example.com/org/app",
            "docker manifest create docker.io/org/app registry.example.com/org/base",
            "docker buildx imagetools inspect registry.example.com/org/app",
            "docker login registry.example.com",
        ):
            with self.subTest(command=command):
                self.assertEqual(match_command(command), [])
        self.assertEqual(
            [m.provider.id for m in match_command("docker pull docker.io/org/app")], ["docker"]
        )

    def test_gh_host_in_process_and_inline(self) -> None:
        with patch.dict(os.environ, {"GH_HOST": "ghe.example.com"}):
            self.assertEqual(match_command("gh pr view 7"), [])
            public = match_command("GH_HOST=github.com gh pr view 7")
            self.assertEqual([m.provider.id for m in public], ["github"])
        self.assertEqual(match_command("env GH_HOST=ghe.example.com gh pr view 7"), [])
        self.assertEqual(match_command("GH_HOST=ghe.example.com bash -c 'gh pr view 7'"), [])

    def test_package_registry_sources_and_precedence(self) -> None:
        with TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            project = Path(tmp) / "project"
            home.mkdir()
            project.mkdir()
            with (
                patch("agent_outage_guard.providers.Path.home", return_value=home),
                patch.dict(os.environ, clear=True),
            ):
                for binary in ("npm", "pnpm", "yarn"):
                    with self.subTest(binary=binary):
                        for form in (
                            "--registry https://private.example.com",
                            "--registry=https://private.example.com",
                        ):
                            self.assertEqual(match_command(f"{binary} {form} install", cwd=tmp), [])
                        self.assertEqual(match_command(f"{binary} install {form}", cwd=tmp), [])
                        for key in ("npm_config_registry", "NPM_CONFIG_REGISTRY"):
                            with patch.dict(os.environ, {key: "https://private.example.com"}):
                                self.assertEqual(match_command(f"{binary} install", cwd=tmp), [])
                            self.assertEqual(
                                match_command(
                                    f"{key}=https://private.example.com {binary} install", cwd=tmp
                                ),
                                [],
                            )
                home.joinpath(".npmrc").write_text(
                    "registry=https://private.example.com\n", encoding="utf-8"
                )
                self.assertEqual(match_command("yarn install", cwd=str(project)), [])
                project.joinpath(".npmrc").write_text(
                    " registry = https://registry.npmjs.org/\n", encoding="utf-8"
                )
                self.assertEqual(
                    [m.provider.id for m in match_command("pnpm install", cwd=str(project))],
                    ["npm"],
                )
                project.joinpath(".npmrc").write_text(
                    "registry=https://private2.example.com\n", encoding="utf-8"
                )
                self.assertEqual(match_command("npm install", cwd=str(project)), [])
                public = match_command(
                    "npm install --registry=https://registry.npmjs.org/", cwd=str(project)
                )
                self.assertEqual([m.provider.id for m in public], ["npm"])

    def test_git_network_subcommands_match_github_git_operations(self) -> None:
        matches = match_command("cd /tmp/repo && git push origin main")
        self.assertEqual([m.provider.id for m in matches], ["github"])
        self.assertIn("Git Operations", matches[0].component_hints)

    def test_git_local_subcommands_do_not_match(self) -> None:
        for cmd in [
            "git status",
            "git diff --stat",
            "git commit -m 'fix && git push'",
            'echo "foo; wrangler deploy"',
            "git log --oneline -5",
            "git checkout -b feat/test",
        ]:
            self.assertEqual(match_command(cmd), [], f"unexpected match for {cmd}")

    def test_git_remote_check_skips_non_github_repos(self) -> None:
        with TemporaryDirectory() as tmp:
            git_dir = Path(tmp) / ".git"
            git_dir.mkdir()
            (git_dir / "config").write_text(
                '[remote "origin"]\n\turl = git@gitlab.com:acme/app.git\n'
                '[remote "upstream"]\n\turl = git@github.com:acme/app.git\n',
                encoding="utf-8",
            )
            # origin is GitLab even though upstream is GitHub.
            self.assertEqual(match_command("git push origin main", cwd=tmp), [])
            # explicit upstream push targets GitHub.
            self.assertEqual(
                [m.provider.id for m in match_command("git push upstream main", cwd=tmp)],
                ["github"],
            )
            # git -C honors the target repo's config, not the parent cwd.
            self.assertEqual(
                match_command(f'git -C "{Path(tmp).as_posix()}" push origin main', cwd="/tmp"), []
            )

        # GitHub Enterprise Server domains must not match github.com.
        self.assertEqual(match_command("git clone https://github.acme-corp.com/org/repo.git"), [])
        self.assertEqual(match_command("git clone https://gitlab.com/acme/app.git"), [])

    def test_redirections_multiline_vercel_default_and_ci_status_evidence(self) -> None:
        redir = analyze_command("git push origin main 2>&1")
        self.assertEqual([m.provider.id for m in redir.matches], ["github"])
        self.assertFalse(redir.is_ambiguous_chain)

        multiline_clean = analyze_command("cd /tmp/repo\ngh pr view 12")
        self.assertEqual([m.provider.id for m in multiline_clean.matches], ["github"])
        self.assertFalse(multiline_clean.is_ambiguous_chain)

        multiline_mixed = analyze_command("pnpm install\npnpm test")
        self.assertEqual([m.provider.id for m in multiline_mixed.matches], ["npm"])
        self.assertTrue(multiline_mixed.is_ambiguous_chain)

        vercel_default = match_command("vercel --prod")
        self.assertEqual([m.provider.id for m in vercel_default], ["vercel"])

        ci_watch = match_command("gh run watch 42 --exit-status")
        self.assertEqual([m.provider.id for m in ci_watch], ["github"])
        self.assertTrue(ci_watch[0].require_error_evidence)

        pr_checks = match_command("gh pr checks 99")
        self.assertEqual([m.provider.id for m in pr_checks], ["github"])
        self.assertTrue(pr_checks[0].require_error_evidence)

        # Multiline compound commands, blank lines, and line continuations.
        self.assertEqual([m.provider.id for m in match_command("cd /tmp &&\ngit push")], ["github"])
        self.assertEqual([m.provider.id for m in match_command("cd /tmp\n\ngit push")], ["github"])
        cont = analyze_command("git push \\\n  origin main")
        self.assertEqual([m.provider.id for m in cont.matches], ["github"])
        self.assertFalse(cont.is_ambiguous_chain)

        # Output filter pipes like `tail -5` do not make a command ambiguous.
        piped = analyze_command("git push 2>&1 | tail -5")
        self.assertEqual([m.provider.id for m in piped.matches], ["github"])
        self.assertFalse(piped.is_ambiguous_chain)

        # Boolean flag `pnpm --workspace-root install` still matches npm.
        self.assertEqual(
            [m.provider.id for m in match_command("pnpm --workspace-root install")], ["npm"]
        )

        # `pnpm dlx` and `gh run -R org/repo watch` require error evidence.
        dlx = match_command("pnpm dlx tsx script.ts")
        self.assertEqual([m.provider.id for m in dlx], ["npm"])
        self.assertTrue(dlx[0].require_error_evidence)

        gh_r_watch = match_command("gh run -R org/repo watch 123")
        self.assertEqual([m.provider.id for m in gh_r_watch], ["github"])
        self.assertTrue(gh_r_watch[0].require_error_evidence)

        # Non-Docker-Hub registries skip Docker Hub.
        self.assertEqual(match_command("docker pull ghcr.io/org/app:latest"), [])
        self.assertEqual(
            [m.provider.id for m in match_command("docker pull alpine:3.20")], ["docker"]
        )

        # Heredoc body with apostrophe does not break parsing of a preceding command.
        heredoc = "git push origin main && cat <<'EOF'\nit's fine\nEOF\n"
        self.assertEqual([m.provider.id for m in match_command(heredoc)], ["github"])

        # `cd <gitlab-repo> && git push` honors the `cd` target's git remote.
        with TemporaryDirectory() as tmp:
            git_dir = Path(tmp) / ".git"
            git_dir.mkdir()
            (git_dir / "config").write_text(
                '[remote "origin"]\n\turl = git@gitlab.com:acme/app.git\n',
                encoding="utf-8",
            )
            self.assertEqual(
                match_command(f'cd "{Path(tmp).as_posix()}" && git push origin main', cwd="/tmp"),
                [],
            )

    def test_wrappers_subshells_and_value_flags(self) -> None:
        cases = [
            ("(cd repo && git push origin main)", "github"),
            ('bash -c "gh pr create --fill"', "github"),
            ("timeout 60 gh run watch 42", "github"),
            ("sudo -u deploy git fetch origin", "github"),
            ("env -u CI corepack pnpm --filter web install", "npm"),
            ("pnpm -C apps/worker exec wrangler deploy", "cloudflare"),
            ("python3 -m pip install requests", "pypi"),
            ("yarn", "npm"),
        ]
        for cmd, expected in cases:
            ids = [m.provider.id for m in match_command(cmd)]
            self.assertIn(expected, ids, f"expected {expected} for {cmd}, got {ids}")

    def test_npx_local_tool_marks_npm_as_requiring_error_evidence(self) -> None:
        matches = match_command("npx tsc --noEmit")
        self.assertEqual([m.provider.id for m in matches], ["npm"])
        self.assertTrue(matches[0].require_error_evidence)

    def test_local_supabase_and_vercel_commands_are_ignored(self) -> None:
        for cmd in [
            "supabase start",
            "supabase db reset --local",
            "vercel dev",
            "wrangler dev",
        ]:
            self.assertEqual(match_command(cmd), [], f"unexpected match for {cmd}")

    def test_ambiguous_compound_chain_is_flagged(self) -> None:
        analysis = analyze_command("pnpm install && pnpm test")
        self.assertEqual([m.provider.id for m in analysis.matches], ["npm"])
        self.assertTrue(analysis.is_ambiguous_chain)

        clean = analyze_command("cd /tmp && git fetch && git push")
        self.assertEqual([m.provider.id for m in clean.matches], ["github"])
        self.assertFalse(clean.is_ambiguous_chain)

    def test_gh_help_and_version_do_not_match(self) -> None:
        self.assertEqual(match_command("gh --version"), [])
        self.assertEqual(match_command("gh pr --help"), [])

    def test_bundled_providers_json_loads_cleanly_with_valid_urls_and_regexes(self) -> None:
        import re

        bundled = load_bundled_providers()
        self.assertGreaterEqual(len(bundled), 25)
        self.assertEqual(bundled, DEFAULT_PROVIDERS)
        seen_ids: set[str] = set()
        for provider in bundled:
            self.assertNotIn(provider.id, seen_ids)
            seen_ids.add(provider.id)
            self.assertIn(provider.format, SUPPORTED_FORMATS)
            self.assertTrue(is_valid_https_url(provider.status_url), provider.status_url)
            self.assertTrue(is_valid_https_url(provider.summary_url), provider.summary_url)
            self.assertEqual(
                provider.summary_url,
                derive_summary_url(provider.status_url, provider.format),
            )
            self.assertTrue(provider.commands)
            for pattern in provider.ignore_component_patterns:
                re.compile(pattern)

    def test_shorthand_provider_auto_derives_summary_url_and_overrides_by_id(self) -> None:
        with TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "providers.json"
            cfg.write_text(
                json.dumps(
                    {
                        "providers": [
                            {
                                "id": "linear",
                                "name": "Linear",
                                "status_url": "https://linearstatus.com/",
                                "commands": ["linear"],
                            },
                            {
                                "id": "custom_inc",
                                "name": "Custom IncidentIO",
                                "status_url": "https://status.example.com/",
                                "format": "incident_io",
                                "commands": ["mycli"],
                            },
                            {
                                "id": "vercel",
                                "name": "Vercel Custom",
                                "status_url": "https://www.vercel-status.com",
                                "commands": ["vercel"],
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
            providers = load_providers(config_path=cfg)
            by_id = {p.id: p for p in providers}
            self.assertEqual(
                by_id["linear"].summary_url,
                "https://linearstatus.com/api/v2/summary.json",
            )
            self.assertEqual(
                by_id["custom_inc"].summary_url,
                "https://status.example.com/api/v1/summary",
            )
            self.assertEqual(by_id["vercel"].name, "Vercel Custom")

    def test_custom_providers_reject_non_https_urls_and_invalid_regexes(self) -> None:
        with TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "providers.json"
            cfg.write_text(
                json.dumps(
                    {
                        "providers": [
                            {
                                "id": "bad",
                                "name": "Bad",
                                "status_url": "file:///etc/passwd",
                                "summary_url": "http://example.com/summary.json",
                                "commands": ["badcli"],
                            },
                            {
                                "id": "stripe",
                                "name": "Stripe",
                                "status_url": "https://status.stripe.com",
                                "summary_url": "https://status.stripe.com/api/v2/summary.json",
                                "commands": ["stripe"],
                                "default_components": ["API"],
                                "ignore_component_patterns": ["[invalid-regex"],
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
            providers = load_providers(config_path=cfg)
            ids = [p.id for p in providers]
            self.assertNotIn("bad", ids)
            self.assertIn("stripe", ids)
            matches = match_command("stripe listen", providers=providers)
            self.assertEqual([m.provider.id for m in matches], ["stripe"])


if __name__ == "__main__":
    unittest.main()
