# Changelog

## 0.2.0 (2026-12-08)

- Added `agent-outage-guard run -- <cmd>` to guard background jobs, headless Codex, CI pipelines, and unsupported coding agents, `agent-outage-guard wait` to block until outages clear, and `agent-outage-guard cache clear` to reset cached feeds and cooldowns without uninstalling hooks.
- Added a lightweight fast-path hook entrypoint and lazy imports, cutting no-op Codex and Antigravity hook latency from ~83ms to ~30ms.
- Added 10-minute local upstream failure clustering per host (3+ errors while the status feed is verified green escalate once during status-page lag), with POSIX file locking and symlink-safe directory checks.
- Added GitLab (`git`/`glab`/`registry.gitlab.com`) and Bitbucket (`git`) with generic git-remote host routing, Docker custom-registry host routing (`ghcr.io`, `pkg.dev`, `registry.gitlab.com`), PyPI private index detection (`--index-url`, `PIP_INDEX_URL`, `UV_INDEX_URL`), `uv tool`/`uvx`, `gem` for RubyGems, and monorepo `package.json`/`Makefile` flag expansion (`--prefix`, `-C`, `--cwd`, `yarn`/`bun` shorthand, `GNUmakefile`).
- Added additive `"extend"` and `"disabled"` support to user `providers.json` plus user-config and `AGENT_OUTAGE_GUARD_DISABLED` diagnostics in `doctor` and decoded binary checks for Windows Codex hooks.
- Made `agent-outage-guard status` and `verify-providers` concurrent with bounded workers, and added `status --json` (matching `check --json` without untrusted incident titles) and `--degraded-only`.
- Added Antigravity MCP tool failure coverage (`^mcp_.*$`), longest-prefix server matching, bounded `O_NOFOLLOW` 2 MiB transcript reading, symlink-safe pending sweeps, and transcript format drift debug diagnostics.
- Fixed cooldown deduplication to include impact severity (so `minor` to `major`/`critical` escalations are not silenced), Codex MCP camelCase `toolResponse`, non-GitHub `foreign_host_only`, GCP `--zone`/`CLOUDSDK_COMPUTE_ZONE` parent-region mapping, and expanded upstream error signatures (Cloudflare 520-526/529, Node `UND_ERR_*`, Go `unexpected EOF`, MCP `-32603`, `remote:`, AWS, and `pip` retries).
- Breaking: removed the unused legacy `stripe` feed format (use `statuspage_v2`), `azure_rss` (previously skipped in hooks), and the 3 self-referential demo entries (`instatus`, `statusio`, `betterstack`) from built-in defaults while keeping the `instatus`, `status_io`, and `better_stack` adapters for custom configs.
- Unified `incident_io` normalization into `feeds.py`.
- Updated the release workflow to share built distributions from `publish` and automatically create GitHub Releases with changelog notes on `v*` tags.

## 0.1.0 (2026-12-07)

Initial release.

- Checks public status feeds after watched commands fail in Claude Code, Codex, and Antigravity.
- Matches incidents to the affected service and skips common local errors.
- Shows active scheduled maintenance separately from outages.
- Deduplicates notices per session and per Claude Code subagent when identified.
- Expires old cooldown markers and can purge its own cache and state on uninstall.
- Skips public status feeds when commands target private GitHub or package registries.
- Finds watched commands in package scripts, Makefile recipes, shell scripts, and runner wrappers.
- Checks upstream errors from known MCP servers in Claude Code and Codex.
- Includes installation diagnostics, offline notice previews, optional debug logging, and JSON status checks.
- Honors HTTPS proxy settings and accepts a custom certificate bundle.
- Can be loaded as a Claude Code plugin from a checkout.
- Installs native Windows hooks for Claude Code and Codex.
- Includes 32 providers and supports user-configured feeds.
- Covers AWS, Google Cloud, Azure, RubyGems, and known hosts called through infrastructure and download tools.
- Reads Instatus, Status.io, Better Stack, Google Cloud Service Health, AWS Health, and Azure RSS feeds.
- Runs on Python 3.9 and newer with no runtime dependencies.
- Ships inline types and checks Python code with Ruff and strict mypy.
